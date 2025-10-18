"""
Load and capacity analyzer with application-aware recommendations + rerouting.
- Reads topology.json and traffic.json
- Computes traffic load across links
- Compares against bandwidth
- Reports warnings and recommendations
"""

import json
import argparse
import networkx as nx

# Priority levels: lower = more important
APP_PRIORITIES = {
    "voip": 1,          # latency-sensitive
    "video": 2,         # high throughput
    "database": 2,      # critical but not ultra-latency
    "email": 3,         # low priority
    "file_transfer": 3  # best-effort, can be moved
}

def load_traffic(traffic_file: str) -> dict:
    with open(traffic_file, "r") as f:
        return json.load(f)

def build_graph(topology_file: str):
    with open(topology_file, "r") as f:
        topo = json.load(f)

    G = nx.Graph()
    for node in topo["nodes"]:
        G.add_node(node["name"], role=node["role"])

    for edge in topo["edges"]:
        G.add_edge(edge["a"], edge["b"],
                   bandwidth=edge.get("bandwidth_kbps", None),
                   mtu=edge.get("mtu", None),
                   link_type=edge.get("link_type"),
                   network=edge.get("network"))
    return G

def find_alternate_path(G, src, dst, avoid_edge):
    """Find alternate path that avoids the overloaded edge."""
    tempG = G.copy()
    if tempG.has_edge(*avoid_edge):
        tempG.remove_edge(*avoid_edge)
    try:
        path = nx.shortest_path(tempG, src, dst)
        return path
    except nx.NetworkXNoPath:
        return None

def reroute_traffic(G, link_loads, src, dst, app, demand, avoid_edge):
    """Reroute one app’s traffic away from avoid_edge."""
    alt_path = find_alternate_path(G, src, dst, avoid_edge)
    if not alt_path:
        return False

    # Deduct from original link
    e = frozenset(avoid_edge)
    if app in link_loads[e]:
        link_loads[e][app] -= demand
        if link_loads[e][app] <= 0:
            del link_loads[e][app]

    # Add to alternate path edges
    for i in range(len(alt_path) - 1):
        ae = frozenset({alt_path[i], alt_path[i+1]})
        link_loads[ae][app] = link_loads[ae].get(app, 0) + demand

    print(f"   [REROUTE] {app} ({demand} kbps) via {' -> '.join(alt_path)}")
    return True



def analyze_load(topology_file: str, traffic_file: str, reroute: bool = False):
    traffic = load_traffic(traffic_file)
    G = build_graph(topology_file)

    # Find servers
    servers = [n for n, d in G.nodes(data=True) if "server" in n.lower()]
    if not servers:
        print("[Info] No servers found, assuming endpoints talk to each other.")
        servers = list(traffic.keys())

    # Track load per link, broken down by app
    link_loads = {frozenset(e): {} for e in G.edges}

    # Compute path loads
    flow_paths = []
    for src, tinfo in traffic.items():
        for app, demand in tinfo["apps"].items():
            for dst in servers:
                if src == dst:
                    continue
                try:
                    path = nx.shortest_path(G, src, dst)
                except nx.NetworkXNoPath:
                    continue
                flow_paths.append((src, dst, app, demand, path))

    # First allocation
    for src, dst, app, demand, path in flow_paths:
        for i in range(len(path) - 1):
            e = frozenset({path[i], path[i+1]})
            link_loads[e][app] = link_loads[e].get(app, 0) + demand * 1000

    # Reporting
    print("=== Load Analysis (App-Aware) ===")
    for e, apps in list(link_loads.items()):
        a, b = tuple(e)
        bw = G[a][b].get("bandwidth", None)
        if bw is None or not apps:
            continue
        total_load = sum(apps.values())

        if total_load > bw:
            print(f"[WARNING] Link {a}-{b} overloaded: {total_load} kbps > {bw} kbps")
            sorted_apps = sorted(apps.items(), key=lambda kv: APP_PRIORITIES.get(kv[0], 99))
            must_keep = [app for app, _ in sorted_apps if APP_PRIORITIES.get(app, 99) <= 2]
            move_away = [app for app, _ in sorted_apps if APP_PRIORITIES.get(app, 99) >= 3]

            if must_keep:
                print(f"   Keep {', '.join(must_keep)} on {a}-{b}")

            if move_away:
                alt_path = find_alternate_path(G, a, b, (a, b))
                if alt_path:
                    if reroute:
                        for src, dst, app, demand, path in flow_paths:
                            if app in move_away and (a in path and b in path):
                                # subtract from old path
                                for i in range(len(path) - 1):
                                    e_old = frozenset({path[i], path[i+1]})
                                    link_loads[e_old][app] -= demand * 1000
                                # add to new path
                                for i in range(len(alt_path) - 1):
                                    e_new = frozenset({alt_path[i], alt_path[i+1]})
                                    link_loads[e_new][app] = link_loads[e_new].get(app, 0) + demand * 1000
                                print(f"   [REROUTE] {app} ({demand*1000} kbps) via {' -> '.join(alt_path)}")
                    else:
                        print(f"   Recommendation: Move {', '.join(move_away)} via {' -> '.join(alt_path)}")
                else:
                    print(f"   Recommendation: Move {', '.join(move_away)} if alternate path available")
        else:
            print(f"[OK] Link {a}-{b}: {total_load} kbps / {bw} kbps")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Load and capacity analyzer")
    parser.add_argument("--topology", required=True, help="Path to topology.json")
    parser.add_argument("--traffic", required=True, help="Path to traffic.json")
    parser.add_argument("--reroute", action="store_true", help="Apply rerouting and recompute loads")
    args = parser.parse_args()

    analyze_load(args.topology, args.traffic, apply_reroute=args.reroute)
