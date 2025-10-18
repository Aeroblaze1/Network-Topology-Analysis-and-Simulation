#!/usr/bin/env python3
"""
Demo entrypoint:
1) Parse Conf/ into outputs/parsed.json
2) Build topology into outputs/topology.json (+ optional PNG)
3) Optionally run load checker with traffic.json (with --reroute to try rerouting)
"""
import argparse, os, json
from network_tool import parser, topology, load_checker

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--conf", default="Conf", help="folder with config dumps (default: Conf)")
    ap.add_argument("--parsed", default="outputs/parsed.json", help="output path for parsed.json")
    ap.add_argument("--topology", default="outputs/topology.json", help="output path for topology.json")
    ap.add_argument("--image", default="outputs/topology.png", help="output PNG for topology diagram")
    ap.add_argument("--traffic", default="traffic.json", help="traffic.json with endpoint loads")
    ap.add_argument("--reroute", action="store_true", help="Apply rerouting and recompute loads")
    args = ap.parse_args()

    # 1) Parse configs -> parsed.json
    os.makedirs(os.path.dirname(args.parsed), exist_ok=True)
    parsed = parser.parse_directory(args.conf)
    with open(args.parsed, "w") as fh:
        json.dump(parsed, fh, indent=2)
    print(f"Wrote parsed output for {len(parsed)} devices to {args.parsed}")

    # 2) Build topology -> topology.json (+ optional PNG)
    G = topology.build_topology_from_parsed(parsed)
    topology.save_topology_json(G, args.topology)
    if args.image:
        topology.draw_graph(G, args.image)

    # 3) load analysis
    if args.traffic and os.path.exists(args.traffic):
        load_checker.analyze_load(args.topology, args.traffic, reroute=args.reroute)

if __name__ == "__main__":
    main()
