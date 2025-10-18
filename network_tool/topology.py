"""
topology.py

Build a networkx graph from the parsed config output (parser.parse_directory or outputs/parsed.json)

Heuristics:
 - Interfaces with IP -> compute network (ip/prefix) using ipaddress.IPv4Network(strict=False)
 - Group by network:
    * if exactly 2 endpoints on a network and prefix >= 30 -> treat as point-to-point link (router-router)
    * otherwise -> treat as multi-access LAN and create a virtual "LAN_x" node (represents a switch or L2 segment)
 - Edge attributes:
    * bandwidth_kbps: min(bandwidth on both interfaces) if present else default by interface type
    * mtu: min(mtu values) if present
    * members: list of tuples (device, interface_name, ip, prefix)
    * link_type: "p2p" or "multi-access"
 - Node attributes:
    * role: "router"/"switch"/"endpoint"/"lan"
    * interfaces: list of interface dicts (copied from parser output)
 - Output: saves JSON summary and optional topology PNG image

Usage:
    python -m network_tool.topology --parsed outputs/parsed.json --out outputs/topology.json --image outputs/topology.png
"""
import json
import os
import argparse
import ipaddress
from collections import defaultdict
from typing import Dict, Any, List, Tuple

import networkx as nx
import matplotlib.pyplot as plt

# Defaults (bandwidth units: Kbps)
DEFAULT_BANDWIDTH_KBPS = {
    "GigabitEthernet": 1000000,  # 1 Gbps
    "FastEthernet": 100000,      # 100 Mbps
    "Ethernet": 100000,
    "Serial": 64000,             # common serial default
    "Loopback": 1000
}

def iface_type_from_name(ifname: str) -> str:
    # picks root type from interface name
    if ifname.lower().startswith("gig") or "gigabit" in ifname.lower():
        return "GigabitEthernet"
    if ifname.lower().startswith("fa") or "fastethernet" in ifname.lower():
        return "FastEthernet"
    if ifname.lower().startswith("se") or ifname.lower().startswith("serial"):
        return "Serial"
    if "loop" in ifname.lower():
        return "Loopback"
    return "Ethernet"

def choose_default_bandwidth_kbps(ifname: str) -> int:
    t = iface_type_from_name(ifname)
    return DEFAULT_BANDWIDTH_KBPS.get(t, 100000)

def network_from_iface(ip: str, mask: str) -> str:
    try:
        net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
        return str(net)  # e.g., '192.168.1.0/24'
    except Exception:
        # fallback naive
        return f"{ip}/{mask}"

def build_topology_from_parsed(parsed: Dict[str, Dict]) -> nx.Graph:
    """
    parsed: {hostname: device_dict} where device_dict has 'interfaces' with ip/mask/bandwidth_kbps/mtu
    """
    G = nx.Graph()

    # Add nodes for devices with basic attributes
    for host, dev in parsed.items():
        role = dev.get("role") or "router"  # default to router unless explicitly defined elsewhere
        G.add_node(host, role=role, interfaces=dev.get("interfaces", []), raw=dev)

    # Map network -> list of (device, iface dict)
    network_members: Dict[str, List[Tuple[str, Dict[str, Any]]]] = defaultdict(list)

    for host, dev in parsed.items():
        for iface in dev.get("interfaces", []):
            if iface.get("ip") and iface.get("mask"):
                net = network_from_iface(iface["ip"], iface["mask"])
                # Normalize network to ipaddress style (str)
                try:
                    net = str(ipaddress.IPv4Network(net, strict=False))
                except Exception:
                    pass
                network_members[net].append((host, iface))

    # Create edges from network membership
    lan_counter = 0
    for net, members in network_members.items():
        # determine prefix length
        try:
            prefix_len = ipaddress.IPv4Network(net).prefixlen
        except Exception:
            # fallback: try to parse / after slash
            try:
                prefix_len = int(net.split('/')[-1])
            except:
                prefix_len = None

        if len(members) == 2 and prefix_len is not None and prefix_len >= 30:
            # point-to-point: create direct edge between the two devices
            (a_host, a_if), (b_host, b_if) = members[0], members[1]
            # compute bandwidth_kbps: prefer explicit bandwidth, else default by iface type
            a_bw = a_if.get("bandwidth_kbps") or choose_default_bandwidth_kbps(a_if.get("name", ""))
            b_bw = b_if.get("bandwidth_kbps") or choose_default_bandwidth_kbps(b_if.get("name", ""))
            bw = min(a_bw, b_bw)
            a_mtu = a_if.get("mtu")
            b_mtu = b_if.get("mtu")
            mtu = min([v for v in (a_mtu, b_mtu) if v is not None], default=None)
            members_info = [
                {"device": a_host, "iface": a_if.get("name"), "ip": a_if.get("ip"), "prefix": a_if.get("prefix")},
                {"device": b_host, "iface": b_if.get("name"), "ip": b_if.get("ip"), "prefix": b_if.get("prefix")},
            ]
            # add edge (if exists, append multipart)
            if G.has_edge(a_host, b_host):
                # append members to existing edge
                existing = G[a_host][b_host].setdefault("members", [])
                existing.extend(members_info)
            else:
                G.add_edge(a_host, b_host,
                           bandwidth_kbps=bw,
                           mtu=mtu,
                           link_type="p2p",
                           network=net,
                           members=members_info)
        else:
            # multi-access LAN: create a virtual LAN node (representing L2 switch)
            lan_name = f"LAN_{lan_counter}"
            lan_counter += 1
            G.add_node(lan_name, role="lan", network=net)
            # connect each member to the LAN node
            # compute edge attributes per member->lan using iface attributes
            for (host, iface) in members:
                bw = iface.get("bandwidth_kbps") or choose_default_bandwidth_kbps(iface.get("name", ""))
                mtu = iface.get("mtu")
                member_info = {"device": host, "iface": iface.get("name"), "ip": iface.get("ip"), "prefix": iface.get("prefix")}
                G.add_edge(host, lan_name,
                           bandwidth_kbps=bw,
                           mtu=mtu,
                           link_type="multi-access",
                           network=net,
                           members=[member_info])

    return G

def graph_summary(G: nx.Graph) -> Dict[str, Any]:
    nodes = []
    for n, data in G.nodes(data=True):
        nodes.append({"name": n, "role": data.get("role"), "interfaces_count": len(data.get("interfaces", [])) if data.get("interfaces") else None})
    edges = []
    for a, b, data in G.edges(data=True):
        edges.append({
            "a": a, "b": b,
            "bandwidth_kbps": data.get("bandwidth_kbps"),
            "mtu": data.get("mtu"),
            "link_type": data.get("link_type"),
            "network": data.get("network"),
            "members_count": len(data.get("members", []))
        })
    return {"nodes": nodes, "edges": edges, "node_count": G.number_of_nodes(), "edge_count": G.number_of_edges()}

def draw_graph(G: nx.Graph, path: str = None):
    # Simple drawing: label nodes and edges with bandwidth(Mbps)
    pos = nx.spring_layout(G, seed=42)
    plt.figure(figsize=(10, 7))
    node_colors = []
    labels = {}
    for n, data in G.nodes(data=True):
        role = data.get("role", "device")
        if role == "lan":
            node_colors.append("lightgray")
        elif role == "router":
            node_colors.append("skyblue")
        else:
            node_colors.append("lightgreen")
        labels[n] = n

    nx.draw_networkx_nodes(G, pos, node_color=node_colors, node_size=800)
    nx.draw_networkx_labels(G, pos, labels, font_size=9)

    # draw edges
    nx.draw_networkx_edges(G, pos)
    # edge labels: bandwidth in Mbps
    edge_labels = {}
    for u, v, d in G.edges(data=True):
        bw = d.get("bandwidth_kbps")
        if bw:
            mb = round(bw / 1000.0, 2)
            edge_labels[(u, v)] = f"{mb} Mbps"
        else:
            edge_labels[(u, v)] = ""
    nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, font_size=8)

    plt.axis('off')
    if path:
        plt.savefig(path, bbox_inches='tight', dpi=150)
        print(f"Saved topology image to {path}")
    else:
        plt.show()
    plt.close()

def save_topology_json(G: nx.Graph, outpath: str):
    summary = graph_summary(G)
    os.makedirs(os.path.dirname(outpath), exist_ok=True)
    with open(outpath, "w") as fh:
        json.dump(summary, fh, indent=2)
    print(f"Wrote topology summary to {outpath}")

def load_parsed(parsed_path: str) -> Dict[str, Any]:
    with open(parsed_path, "r") as fh:
        return json.load(fh)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parsed", required=True, help="parsed JSON file produced by parser (e.g. outputs/parsed.json)")
    ap.add_argument("--out", required=False, default="outputs/topology.json", help="where to write topology summary JSON")
    ap.add_argument("--image", required=False, default="outputs/topology.png", help="optional PNG image of topology")
    args = ap.parse_args()

    parsed = load_parsed(args.parsed)
    G = build_topology_from_parsed(parsed)
    save_topology_json(G, args.out)
    if args.image:
        os.makedirs(os.path.dirname(args.image), exist_ok=True)
        draw_graph(G, args.image)
    # also print short summary
    summary = graph_summary(G)
    print(f"Nodes: {summary['node_count']}, Edges: {summary['edge_count']}")
    for e in summary['edges']:
        print(f"{e['a']} - {e['b']}  {e['link_type']}  {e.get('bandwidth_kbps')} kbps  members:{e['members_count']}")

if __name__ == "__main__":
    main()
