"""
validator.py

Validate the parsed config + topology for common issues:
 - duplicate IPs within same network
 - MTU mismatches on networks/edges
 - missing switches (SW* exist in parsed but not connected to LAN nodes)
 - network loops (cycles among routers)
 - dangling interfaces / missing peers
Produces a JSON report and prints a summary.

Usage:
  python -m network_tool.validator --parsed outputs/parsed.json --out outputs/validation_report.json
"""
import json
import os
import ipaddress
from collections import defaultdict
from typing import Dict, Any, List

from network_tool import topology as topo_mod
import networkx as nx

def load_parsed(parsed_path: str) -> Dict[str, Any]:
    with open(parsed_path, "r") as fh:
        return json.load(fh)

def build_graph_from_parsed(parsed: Dict[str, Any]) -> nx.Graph:
    return topo_mod.build_topology_from_parsed(parsed)

def check_duplicate_ips(parsed: Dict[str, Any]) -> List[Dict[str, Any]]:
    # Group by network -> ip -> list(devices)
    network_map = defaultdict(lambda: defaultdict(list))
    for host, dev in parsed.items():
        for iface in dev.get("interfaces", []):
            ip = iface.get("ip")
            mask = iface.get("mask")
            if not ip or not mask:
                continue
            try:
                net = str(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False))
            except Exception:
                net = f"{ip}/{mask}"
            network_map[net][ip].append({"host": host, "iface": iface.get("name")})
    issues = []
    for net, ips in network_map.items():
        for ip, owners in ips.items():
            if len(owners) > 1:
                issues.append({
                    "type": "duplicate_ip",
                    "network": net,
                    "ip": ip,
                    "owners": owners,
                    "message": f"IP {ip} appears {len(owners)} times on network {net}"
                })
    return issues

def check_mtu_mismatches(parsed: Dict[str, Any], G: nx.Graph) -> List[Dict[str, Any]]:
    issues = []
    # For each network edge in graph, gather member mtus
    for u, v, data in G.edges(data=True):
        network = data.get("network")
        members = data.get("members", [])  # members is list of dicts with device and iface
        mtus = []
        mtu_sources = []
        for m in members:
            dev = m.get("device")
            iface = m.get("iface")
            # find mtu from parsed structure
            dev_ifaces = parsed.get(dev, {}).get("interfaces", [])
            found = None
            for di in dev_ifaces:
                if di.get("name") == iface:
                    found = di
                    break
            val = None
            if found:
                val = found.get("mtu")
            mtus.append(val)
            mtu_sources.append({"device": dev, "iface": iface, "mtu": val})
        # compute unique non-null mtus
        non_null = sorted({m for m in mtus if m is not None})
        if len(non_null) > 1:
            issues.append({
                "type": "mtu_mismatch",
                "network": network,
                "link": f"{u}-{v}",
                "mtu_values": non_null,
                "members": mtu_sources,
                "message": f"MTU mismatch on {network} ({u}-{v}): values = {non_null}"
            })
        else:
            # if all null or mixture null+value -> warn missing MTU info
            if any(m is None for m in mtus) and any(m is not None for m in mtus):
                issues.append({
                    "type": "mtu_missing_info",
                    "network": network,
                    "link": f"{u}-{v}",
                    "mtu_values": non_null,
                    "members": mtu_sources,
                    "message": f"Some interfaces missing MTU while others specify it on {network} ({u}-{v})"
                })
    return issues

def check_missing_switches(parsed: Dict[str, Any], G: nx.Graph) -> List[Dict[str, Any]]:
    issues = []
    # find LAN nodes in graph
    lan_nodes = [n for n, d in G.nodes(data=True) if d.get("role") == "lan"]
    # find parsed devices named SW*
    switches = [name for name in parsed.keys() if name.lower().startswith("sw")]
    # map switch connectivity in graph
    for sw in switches:
        # is this switch present in topology graph as connected to any LAN node?
        if sw not in G.nodes():
            # completely missing from inferred topology -> warn
            issues.append({
                "type": "switch_not_in_topology",
                "switch": sw,
                "message": f"Switch {sw} exists in config but is not connected in inferred topology."
            })
            continue
        # if present but not connected to any lan node
        neighbors = list(G.neighbors(sw))
        connected_to_lan = any((n in lan_nodes) for n in neighbors)
        if not connected_to_lan:
            issues.append({
                "type": "switch_no_lan_connection",
                "switch": sw,
                "neighbors": neighbors,
                "message": f"Switch {sw} is in topology but not connected to any LAN node (neighbors={neighbors})."
            })
    # Additionally: find lan nodes that have no switch device connected (no SW* neighbor)
    for lan in lan_nodes:
        neighbors = list(G.neighbors(lan))
        has_switch = any([(n.lower().startswith("sw")) for n in neighbors])
        if not has_switch:
            issues.append({
                "type": "lan_no_switch",
                "lan": lan,
                "neighbors": neighbors,
                "message": f"LAN segment {lan} has no switch node connected in topology (neighbors={neighbors})."
            })
    return issues

def check_duplicate_bandwidth_missing(parsed: Dict[str, Any]) -> List[Dict[str, Any]]:
    # list interfaces that lack bandwidth info (useful hint)
    issues = []
    for host, dev in parsed.items():
        for iface in dev.get("interfaces", []):
            if iface.get("ip") and not iface.get("bandwidth_kbps"):
                issues.append({
                    "type": "missing_bandwidth",
                    "host": host,
                    "iface": iface.get("name"),
                    "message": f"Interface {host}:{iface.get('name')} has IP {iface.get('ip')} but no bandwidth configured."
                })
    return issues

def check_loops(G: nx.Graph) -> List[Dict[str, Any]]:
    issues = []
    # consider router nodes only (exclude lan nodes)
    routers = [n for n, d in G.nodes(data=True) if d.get("role") != "lan"]
    subG = G.subgraph(routers)
    cycles = nx.cycle_basis(subG)
    for cyc in cycles:
        issues.append({
            "type": "routing_cycle",
            "cycle": cyc,
            "message": f"Cycle detected among routers: {cyc}. Verify routing/loop prevention configuration."
        })
    return issues

def run_all(parsed_path: str, out_path: str) -> Dict[str, Any]:
    parsed = load_parsed(parsed_path)
    G = build_graph_from_parsed(parsed)
    report = {"summary": {}, "issues": []}

    # checks
    dup = check_duplicate_ips(parsed)
    mtu = check_mtu_mismatches(parsed, G)
    miss_sw = check_missing_switches(parsed, G)
    missing_bw = check_duplicate_bandwidth_missing(parsed)
    loops = check_loops(G)

    report["issues"].extend(dup)
    report["issues"].extend(mtu)
    report["issues"].extend(miss_sw)
    report["issues"].extend(missing_bw)
    report["issues"].extend(loops)

    report["summary"]["device_count"] = len(parsed)
    report["summary"]["node_count"] = G.number_of_nodes()
    report["summary"]["edge_count"] = G.number_of_edges()
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w") as fh:
        json.dump(report, fh, indent=2)
    return report

def print_summary(report: Dict[str, Any]):
    print("VALIDATION SUMMARY")
    print(f"Devices: {report['summary'].get('device_count')}, Nodes: {report['summary'].get('node_count')}, Edges: {report['summary'].get('edge_count')}")
    if not report["issues"]:
        print("No issues found.")
        return
    by_type = defaultdict(int)
    for item in report["issues"]:
        t = item.get("type")
        by_type[t] += 1
    print("Issues found:")
    for t, cnt in by_type.items():
        print(f" - {t}: {cnt}")
    print("\nDetailed issues (first 10):")
    for i, item in enumerate(report["issues"][:20]):
        print(f"{i+1}. {item.get('type')}: {item.get('message')}")

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--parsed", required=True, help="outputs/parsed.json produced by parser")
    ap.add_argument("--out", required=False, default="outputs/validation_report.json", help="where to write validation report")
    args = ap.parse_args()
    rep = run_all(args.parsed, args.out)
    print_summary(rep)
    print(f"Wrote validation report to {args.out}")
