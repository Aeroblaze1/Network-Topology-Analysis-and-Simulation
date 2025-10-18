"""
Load analyzer (Step D)

Usage:
    python -m network_tool.load_analyzer --parsed outputs/parsed.json --traffic traffic.json --out outputs/load_report.json

What it does (summary):
 - Loads parsed device data and builds topology (networkx graph).
 - Loads traffic.json (per-endpoint apps and Mbps).
 - For each source endpoint, selects destination(s):
     * If traffic.json includes explicit "dest" list for the source, use that.
     * Else, if any hostnames in traffic.json start with "Server" (case-insensitive), send to those servers (split evenly).
     * Else, treat traffic as "egress" to Internet and only traverse the LAN-uplink edge(s).
 - For each flow (src -> dst), finds shortest path, and increments per-edge load by the flow size.
 - Compares per-edge load vs capacity (Mbps) and flags overloaded edges.
 - Attempts a simple alternate-path recommendation: find a path that can carry the excess (based on edge capacities).
 - Outputs JSON report with per-edge usage and recommendations.

Traffic JSON format (simple):
{
  "PC1": {"apps": {"video": 20, "voip": 0.064}},
  "PC2": {"apps": {"file_transfer": 30}},
  "Server0": {"apps": {"db": 40}}
}

App units: Mbps. VoIP example uses 0.064 Mbps for 64 Kbps.
"""
import json
import os
import argparse
from collections import defaultdict
from typing import Dict, Any, List, Tuple

import networkx as nx

from network_tool import topology as topo_mod

# priority mapping (lower number => higher priority)
APP_PRIORITY = {
    "voip": 1,
    "voice": 1,
    "video": 2,
    "stream": 2,
    "db": 2,
    "file_transfer": 3,
    "backup": 3,
    "email": 3,
    # default
}

def load_json(p: str) -> Dict[str, Any]:
    with open(p, 'r') as fh:
        return json.load(fh)

def total_mbps_from_apps(apps: Dict[str, float]) -> float:
    return sum(float(v) for v in apps.values())

def classify_app_priority(app: str) -> int:
    key = app.lower()
    return APP_PRIORITY.get(key, 3)  # default low priority

def find_endpoint_lan_node(G: nx.Graph, endpoint: str) -> str:
    """
    Given endpoint node name in parsed, find connected LAN node in G.
    If endpoint is directly connected to a lan node, return it.
    Else, if endpoint has direct router neighbor, return the router neighbor name (for egress).
    """
    if endpoint not in G.nodes:
        return None
    for nbr in G.neighbors(endpoint):
        role = G.nodes[nbr].get("role")
        if role == "lan":
            return nbr
    # fallback: return neighbor router if no lan found
    for nbr in G.neighbors(endpoint):
        r = G.nodes[nbr].get("role")
        if r == "router":
            return nbr
    return None

def edge_capacity_mbps(edge_data: Dict[str, Any]) -> float:
    kbps = edge_data.get("bandwidth_kbps")
    if kbps is None:
        return 0.0
    return float(kbps) / 1000.0

def safe_shortest_path(G: nx.Graph, a: str, b: str) -> List[str]:
    try:
        return nx.shortest_path(G, a, b)
    except Exception:
        return []

def can_path_handle_flow(G: nx.Graph, path: List[str], flow_mbps: float, current_loads: Dict[Tuple[str,str], float]) -> bool:
    # check residual capacity on all edges along path
    for i in range(len(path)-1):
        u,v = path[i], path[i+1]
        data = G.get_edge_data(u,v) or {}
        cap = edge_capacity_mbps(data)
        used = current_loads.get((u,v), 0.0) + current_loads.get((v,u), 0.0)
        if (cap - used) + 1e-6 < flow_mbps:  # no capacity
            return False
    return True

def add_flow_to_loads(G: nx.Graph, path: List[str], flow_mbps: float, loads: Dict[Tuple[str,str], float]):
    for i in range(len(path)-1):
        u,v = path[i], path[i+1]
        loads[(u,v)] = loads.get((u,v), 0.0) + flow_mbps
        loads[(v,u)] = loads.get((v,u), 0.0) + flow_mbps  # keep symmetric for convenience

def pretty_edge(u: str, v: str) -> str:
    return f"{u}-{v}"

def analyze(parsed: Dict[str,Any], traffic: Dict[str,Any]) -> Dict[str,Any]:
    # 1) build graph from parsed
    G = topo_mod.build_topology_from_parsed(parsed)

    # 2) identify servers present in traffic keys (case-insensitive 'server' prefix) OR explicit "Server*" keys
    server_keys = [k for k in traffic.keys() if k.lower().startswith("server")]
    # if none, choose any traffic keys that appear in parsed and likely represent servers? keep empty

    # 3) prepare flows
    flows = []  # list of tuples (src, dst, mbps, breakdown_by_app)
    for src, entry in traffic.items():
        if src not in parsed:
            # ignore unknown
            continue
        apps = entry.get("apps", {})
        total = total_mbps_from_apps(apps)
        if total <= 0:
            continue
        # explicit dests?
        dests = entry.get("dest")  # optional list of hostnames
        if dests:
            valid_dests = [d for d in dests if d in parsed]
            if not valid_dests:
                # treat as egress to internet (LAN uplink only)
                flows.append((src, None, total, apps))
            else:
                # split equally among dests
                per = total / len(valid_dests)
                for d in valid_dests:
                    flows.append((src, d, per, apps))
        elif server_keys:
            # split equally among servers
            per = total / len(server_keys)
            for d in server_keys:
                if d in parsed:
                    flows.append((src, d, per, apps))
                else:
                    # server key not in parsed -> skip
                    pass
        else:
            # no explicit destination and no servers listed -> treat as egress (internet)
            flows.append((src, None, total, apps))

    # 4) compute loads per edge by routing flows
    loads = {}  # key (u,v) -> Mbps used
    edge_flow_details = defaultdict(list)  # edge-> list of flows contributing

    for src, dst, mbps, apps in flows:
        # find starting node: if endpoint exists as node, use it; else use inferred
        if src in G:
            src_node = src
        else:
            # try to find host by matching parsed host to graph nodes (rare)
            src_node = None
            for n,d in G.nodes(data=True):
                if n.lower() == src.lower():
                    src_node = n; break
            if not src_node:
                # skip
                continue

        if dst is None:
            # egress traffic: only traverse from endpoint to its LAN neighbor and then to its router neighbor(s)
            lan = find_endpoint_lan_node(G, src_node)
            if not lan:
                continue
            # find path from src_node to the upstream router (prefer first router neighbor of lan)
            # path: src_node -> lan -> router
            # find router neighbor
            router_neighbors = [n for n in G.neighbors(lan) if G.nodes[n].get("role") == "router"]
            if not router_neighbors:
                # no upstream router -> only count lan uplink if any
                # add load on src_node - lan edge
                path = [src_node, lan]
                add_flow_to_loads(G, path, mbps, loads)
                edge_flow_details[tuple(path)].append({"src":src,"dst":"egress","mbps":mbps,"apps":apps})
            else:
                # choose first router
                router = router_neighbors[0]
                path = safe_shortest_path(G, src_node, router)
                if not path:
                    continue
                add_flow_to_loads(G, path, mbps, loads)
                # annotate flow contributions per edge
                for i in range(len(path)-1):
                    edge_flow_details[(path[i], path[i+1])].append({"src":src,"dst":"egress","mbps":mbps,"apps":apps})
        else:
            # dst specified and present in parsed
            if dst not in G:
                continue
            # normal path between src_node and dst_node
            path = safe_shortest_path(G, src_node, dst)
            if not path:
                continue
            add_flow_to_loads(G, path, mbps, loads)
            for i in range(len(path)-1):
                edge_flow_details[(path[i], path[i+1])].append({"src":src,"dst":dst,"mbps":mbps,"apps":apps})

    # 5) summarize per-edge usage and check capacity
    edge_reports = []
    for u,v,d in G.edges(data=True):
        cap_mbps = edge_capacity_mbps(d)
        used = loads.get((u,v), 0.0)
        overload = used - cap_mbps if cap_mbps > 0 else 0.0
        overloaded = overload > 1e-6
        edge_reports.append({
            "edge": f"{u}-{v}",
            "u": u, "v": v,
            "capacity_mbps": round(cap_mbps,3),
            "used_mbps": round(used,3),
            "overloaded": bool(overloaded),
            "excess_mbps": round(max(0.0, overload),3),
            "members_count": len(d.get("members",[])),
            "link_type": d.get("link_type"),
            "network": d.get("network"),
            "flows": edge_flow_details.get((u,v), [])  # flows that traversed u->v
        })

    # 6) recommendations for overloaded edges
    recommendations = []
    # Precompute loads as symmetric (we already stored both directions)
    for rep in [r for r in edge_reports if r["overloaded"]]:
        u,v = rep["u"], rep["v"]
        excess = rep["excess_mbps"]
        # For each flow that contributed on this edge, try to find alternate path avoiding this edge
        contributing = rep["flows"]
        recommendations_for_edge = []
        for flow in contributing:
            src = flow["src"]; dst = flow["dst"]
            flow_mbps = flow["mbps"]
            # find alt path avoiding this edge
            try:
                alt_paths = list(nx.all_simple_paths(G, source=src, target=(dst if dst!="egress" else rep["u"]), cutoff=6))
            except Exception:
                alt_paths = []
            # filter out paths that include the overloaded edge (u,v)
            filtered = []
            for p in alt_paths:
                # does p include u->v consecutive?
                bad = False
                for i in range(len(p)-1):
                    if (p[i]==u and p[i+1]==v) or (p[i]==v and p[i+1]==u):
                        bad = True; break
                if bad:
                    continue
                # check capacity available along path
                if can_path_handle_flow(G, p, flow_mbps, loads):
                    filtered.append(p)
            if filtered:
                # pick shortest viable alternate
                alt = filtered[0]
                recommendations_for_edge.append({
                    "flow": flow,
                    "recommendation": f"Reroute {flow_mbps} Mbps from {flow['src']} to {flow['dst']} via {'->'.join(alt)}"
                })
        if recommendations_for_edge:
            recommendations.append({
                "edge": rep["edge"],
                "excess_mbps": excess,
                "actions": recommendations_for_edge
            })
        else:
            recommendations.append({
                "edge": rep["edge"],
                "excess_mbps": excess,
                "actions": [],
                "note": "No alternate path found with enough spare capacity; consider upgrading link or shifting schedule."
            })

    report = {
        "summary": {
            "total_edges": G.number_of_edges(),
            "total_nodes": G.number_of_nodes(),
            "total_flows": len(flows)
        },
        "edges": edge_reports,
        "recommendations": recommendations
    }
    return report

def run_main(parsed_path: str, traffic_path: str, out_path: str):
    parsed = load_json(parsed_path)
    traffic = load_json(traffic_path)
    report = analyze(parsed, traffic)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as fh:
        json.dump(report, fh, indent=2)
    # print short summary
    overloaded = [e for e in report["edges"] if e["overloaded"]]
    print(f"Analyzed topology: {report['summary']['total_nodes']} nodes, {report['summary']['total_edges']} edges")
    if not overloaded:
        print("No overloaded links detected.")
    else:
        print("Overloaded links:")
        for e in overloaded:
            print(f" - {e['edge']}: used {e['used_mbps']} Mbps / cap {e['capacity_mbps']} Mbps (excess {e['excess_mbps']} Mbps)")
    print(f"Wrote load report to {out_path}")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--parsed", required=False, default="outputs/parsed.json")
    ap.add_argument("--traffic", required=False, default="traffic.json")
    ap.add_argument("--out", required=False, default="outputs/load_report.json")
    args = ap.parse_args()
    run_main(args.parsed, args.traffic, args.out)
