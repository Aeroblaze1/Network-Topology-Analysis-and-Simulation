# network_tool/simulator.py
"""
Simulator (complete runnable)

- Multithreaded node threads for routers, switches, endpoints, LAN nodes
- IPC via per-node queue.Queue inboxes
- Day-1: endpoints send ARP to gateway; routers send OSPF_HELLOs
- Day-2: interactive commands to bring links down/up, pause/resume
- MTU checks and buffer-drop heuristics
- Logs in logs/<node>.log
"""
import argparse
import json
import os
import threading
import queue
import time
import logging
from typing import Dict, Any, Tuple
from collections import defaultdict

import networkx as nx

from network_tool import topology as topo_mod
from network_tool.packet import Packet

# ------------------------------------------------------------
# helpers
# ------------------------------------------------------------
def setup_logger(name: str, path: str):
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fh = logging.FileHandler(path)
        fh.setLevel(logging.INFO)
        fmt = logging.Formatter('[%(asctime)s][%(name)s] %(message)s')
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger

# ------------------------------------------------------------
# Link model
# ------------------------------------------------------------
class Link:
    def __init__(self, u: str, v: str, bandwidth_kbps: int = None, mtu: int = None):
        self.u = u; self.v = v
        self.bandwidth_kbps = bandwidth_kbps
        self.mtu = mtu
        self.up = True
        cap_mbps = (bandwidth_kbps or 100000) / 1000.0
        self.buffer_depth = max(10, min(500, int(cap_mbps * 2)))
    def __repr__(self):
        return f"<Link {self.u}-{self.v} up={self.up} cap={self.bandwidth_kbps}kbps mtu={self.mtu} buf={self.buffer_depth}>"

# ------------------------------------------------------------
# Node thread
# ------------------------------------------------------------
class NodeThread(threading.Thread):
    def __init__(self, name: str, role: str, interfaces: list, neighbors: Dict[str, Link],
                 inbox: queue.Queue, parsed_devices: Dict[str, Any], global_state: Dict[str, Any], running_event: threading.Event):
        super().__init__(name=name)
        self.node = name
        self.role = role
        self.interfaces = interfaces or []
        self.neighbors = neighbors  # neighbor name -> Link object
        self.inbox = inbox
        self.parsed_devices = parsed_devices
        self.global_state = global_state
        self.running_event = running_event  # global running (stop) flag
        self.packets_sent = 0
        self.packets_received = 0
        self.packets_dropped = 0
        self.logger = setup_logger(self.node, os.path.join("logs", f"{self.node}.log"))

        self.hello_tracker = {}

    def log(self, msg: str):
        # Avoid flooding the console. Keep detailed logs in per-node log files.
        # If you want console output, use logger.info explicitly in a few places.
        try:
            self.logger.info(msg)
        except Exception:
            # fallback to console if logger fails
            print(f"[{self.node}] {msg}")


    def send_packet(self, dst_node: str, packet: Packet) -> bool:
        """
        Sends packet to dst_node (one hop or forwarded to next hop).
        Performs link.up, MTU and buffer checks.
        """
        G = self.global_state['graph']
        if dst_node == self.node:
            return False
        if not G.has_node(self.node) or not G.has_node(dst_node):
            self.log(f"Cannot send to unknown node {dst_node}")
            return False

        # direct neighbor
        if dst_node in self.neighbors:
            link = self.neighbors[dst_node]
            if not link.up:
                self.log(f"DROPPED (link down) {packet.proto} -> {dst_node}")
                self.packets_dropped += 1
                return False
            # MTU check
            if link.mtu and packet.size_bytes > link.mtu:
                self.log(f"DROPPED (MTU {link.mtu}) pkt size {packet.size_bytes}B proto={packet.proto} -> {dst_node}")
                self.packets_dropped += 1
                return False
            # check inbox exists for dst
            inbox_map = self.global_state['inboxes']
            dst_inbox = inbox_map.get(dst_node)
            if dst_inbox is None:
                self.log(f"DROPPED (no inbox) -> {dst_node}")
                self.packets_dropped += 1
                return False
            if dst_inbox.qsize() >= link.buffer_depth:
                self.log(f"DROPPED (buffer full) on {self.node}-{dst_node} proto={packet.proto}")
                self.packets_dropped += 1
                return False
            dst_inbox.put((self.node, packet))
            self.packets_sent += 1
            self.log(f"SENT {packet.proto} -> {dst_node} size={packet.size_bytes}B")
            return True

        # not direct neighbor: compute shortest path and forward to next hop
        try:
            path = nx.shortest_path(G, self.node, dst_node)
        except Exception:
            self.log(f"No path to {dst_node}")
            return False
        if len(path) < 2:
            self.log(f"Invalid path to {dst_node}: {path}")
            return False
        next_hop = path[1]
        return self.send_packet(next_hop, packet)

    def periodic_tasks(self):
        # Routers send OSPF_HELLO to neighbor routers — rate-limited per neighbor.
        if self.role == "router":
            now = time.time()
            # configurable hello interval (seconds) from global_state, default 30s
            hello_interval = float(self.global_state.get('hello_interval', 30))
            for nbr, link in self.neighbors.items():
                if not link.up:
                    continue
                if self.global_state['roles'].get(nbr) != 'router':
                    continue
                last = self.hello_tracker.get(nbr, 0.0)
                if (now - last) < hello_interval:
                    # skip sending too-frequent hello to this neighbor
                    continue
                src_ip = None
                for it in self.interfaces:
                    if it.get("ip"):
                        src_ip = it.get("ip")
                        break
                pkt = Packet(src_ip=src_ip, dst_ip=None, proto="OSPF_HELLO", size_bytes=64, payload={"from": self.node, "to": nbr})
                sent = self.send_packet(nbr, pkt)
                if sent:
                    self.hello_tracker[nbr] = now


    def process_packet(self, src_name: str, packet: Packet):
        self.packets_received += 1
        # LAN behavior: forward arriving frames to all other neighbors except source
        if self.role == "lan":
            # forward broadcast/unknown-dest to all neighbors except src_name
            for nbr, link in self.neighbors.items():
                if nbr == src_name:
                    continue
                if not link.up:
                    continue
                # clone packet minimally
                newpkt = Packet(src_ip=packet.src_ip, dst_ip=packet.dst_ip, proto=packet.proto, size_bytes=packet.size_bytes, payload=packet.payload)
                self.send_packet(nbr, newpkt)
            self.log(f"FORWARDED {packet.proto} from {src_name} to {len(self.neighbors)-1} neighbors")
            return

        # ARP handling at routers/endpoints
        if packet.proto == "ARP_REQUEST":
            for iface in self.interfaces:
                if iface.get("ip") == packet.dst_ip:
                    reply = Packet(src_ip=iface.get("ip"), dst_ip=packet.src_ip, proto="ARP_REPLY", size_bytes=64, payload={"responder": self.node})
                    self.send_packet(src_name, reply)
                    self.log(f"RESPONDED ARP for {packet.dst_ip} to {src_name}")
                    return
            return

        if packet.proto == "ARP_REPLY":
            self.log(f"Received ARP_REPLY from {src_name} for {packet.src_ip}")
            return

        if packet.proto == "OSPF_HELLO":
            self.log(f"Received OSPF_HELLO from {src_name}")
            return

        if packet.proto == "IP":
            self.log(f"Received IP from {src_name} to {packet.dst_ip} size={packet.size_bytes}B")
            return

        self.log(f"Received {packet.proto} from {src_name}")

    def run(self):
        time.sleep(0.1)  # let everything start
        # Day-1: endpoints send ARP for gateway; routers send initial hello
        if self.role == "endpoint":
            dev = self.parsed_devices.get(self.node, {})
            gw = dev.get("gateway")
            if gw:
                # find owner device name for gw (simple search)
                gw_owner = None
                for dn, dd in self.parsed_devices.items():
                    for it in dd.get("interfaces", []):
                        if it.get("ip") == gw:
                            gw_owner = dn; break
                    if gw_owner: break
                pkt = Packet(src_ip=dev.get("interfaces", [{}])[0].get("ip"), dst_ip=gw, proto="ARP_REQUEST", size_bytes=64, payload={"who": self.node})
                if gw_owner:
                    self.send_packet(gw_owner, pkt)
                    self.log(f"Sent ARP_REQUEST for gateway {gw} -> {gw_owner}")

        if self.role == "router":
            # initial hellos
            for nbr, link in self.neighbors.items():
                if not link.up:
                    continue
                if self.global_state['roles'].get(nbr) == 'router':
                    src_ip = None
                    for it in self.interfaces:
                        if it.get("ip"):
                            src_ip = it.get("ip"); break
                    pkt = Packet(src_ip=src_ip, dst_ip=None, proto="OSPF_HELLO", size_bytes=64, payload={"from": self.node, "to": nbr})
                    sent = self.send_packet(nbr, pkt)
                    if sent:
                        self.hello_tracker[nbr] = time.time()

        last_periodic = time.time()
        while self.running_event.is_set():
            # pause support: running_flag clears to pause
            if not self.global_state['running_flag'].is_set():
                time.sleep(0.2)
                continue
            try:
                src, pkt = self.inbox.get(timeout=0.5)
                self.process_packet(src, pkt)
            except queue.Empty:
                pass
            # periodic tasks
            if time.time() - last_periodic >= self.global_state.get("periodic_interval", 5):
                try:
                    self.periodic_tasks()
                except Exception as e:
                    self.log(f"Periodic error: {e}")
                last_periodic = time.time()
        self.log("Thread exiting")

    def stop(self):
        self.log("Stop requested")

# ------------------------------------------------------------
# Main runner
# ------------------------------------------------------------
def build_links_from_graph(G: nx.Graph) -> Dict[frozenset, Link]:
    links = {}
    for u, v, data in G.edges(data=True):
        key = frozenset((u, v))
        bw = data.get("bandwidth_kbps")
        mtu = data.get("mtu")
        links[key] = Link(u, v, bandwidth_kbps=bw, mtu=mtu)
    return links

def node_role_map(G: nx.Graph) -> Dict[str, str]:
    return {n: (d.get("role") or "router") for n, d in G.nodes(data=True)}

def create_neighbors_map_for_node(node: str, G: nx.Graph, links: Dict[frozenset, Link]) -> Dict[str, Link]:
    neighbors = {}
    for nbr in G.neighbors(node):
        key = frozenset((node, nbr))
        if key in links:
            neighbors[nbr] = links[key]
    return neighbors

def start_simulation(parsed_path: str, periodic_interval: int = 5):
    parsed = json.load(open(parsed_path))
    G = topo_mod.build_topology_from_parsed(parsed)

    links = build_links_from_graph(G)
    roles = node_role_map(G)

    # create inboxes for every node (including LAN nodes)
    inboxes = {}
    for n in G.nodes():
        inboxes[n] = queue.Queue()

    global_state = {
        "graph": G,
        "inboxes": inboxes,
        "roles": roles,
        "running_flag": threading.Event(),
        "periodic_interval": periodic_interval
    }
    global_state['running_flag'].set()  # not paused

    running_event = threading.Event()
    running_event.set()

    # create node threads
    threads = {}
    for n, data in G.nodes(data=True):
        role = data.get("role", "router")
        # interfaces are in parsed devices if available; lan nodes don't exist in parsed, but fine
        if n in parsed:
            interfaces = parsed[n].get("interfaces", [])
        else:
            interfaces = []
        nbr_map = create_neighbors_map_for_node(n, G, links)
        t = NodeThread(name=n, role=role, interfaces=interfaces, neighbors=nbr_map,
                       inbox=inboxes[n], parsed_devices=parsed, global_state=global_state, running_event=running_event)
        t.daemon = True
        threads[n] = t

    # start threads
    for t in threads.values():
        t.start()

    print("Simulator started. Type 'help' for commands.")
    try:
        while True:
            cmd = input("> ").strip()
            if not cmd:
                time.sleep(0.1); continue
            parts = cmd.split()
            if parts[0] in ("quit", "exit"):
                break
            if parts[0] == "help":
                print("Commands: pause, resume, down A-B, up A-B, show links, stats, help, quit")
                continue
            if parts[0] == "pause":
                global_state['running_flag'].clear()
                print("Simulation paused.")
                continue
            if parts[0] == "resume":
                global_state['running_flag'].set()
                print("Simulation resumed.")
                continue
            if parts[0] == "show" and len(parts) > 1 and parts[1] == "links":
                for key, link in links.items():
                    print(link)
                continue
            if parts[0] == "down" and len(parts) == 2:
                pair = parts[1]
                if "-" not in pair:
                    print("format: down A-B")
                    continue
                a, b = pair.split("-", 1)
                key = frozenset((a, b))
                if key in links:
                    links[key].up = False
                    print(f"Link {a}-{b} set DOWN")
                else:
                    print("Link not found.")
                continue
            if parts[0] == "up" and len(parts) == 2:
                pair = parts[1]
                if "-" not in pair:
                    print("format: up A-B")
                    continue
                a, b = pair.split("-", 1)
                key = frozenset((a, b))
                if key in links:
                    links[key].up = True
                    print(f"Link {a}-{b} set UP")
                else:
                    print("Link not found.")
                continue
            if parts[0] == "stats":
                for n, t in threads.items():
                    print(f"{n}: sent={t.packets_sent}, recv={t.packets_received}, dropped={t.packets_dropped}")
                continue
            print("Unknown command. Type 'help' for commands.")
    except KeyboardInterrupt:
        print("Interrupted, shutting down.")
    # stop threads
    running_event.clear()
    # give threads time to exit
    time.sleep(0.5)
    print("Stopping threads...")
    for t in threads.values():
        t.join(timeout=1.0)
    print("Simulator stopped.")
    return

# ------------------------------------------------------------
# CLI entry
# ------------------------------------------------------------
if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--parsed", default="outputs/parsed.json", help="parsed JSON (from parser)")
    ap.add_argument("--periodic", type=int, default=5, help="periodic interval seconds")
    args = ap.parse_args()
    start_simulation(args.parsed, periodic_interval=args.periodic)
