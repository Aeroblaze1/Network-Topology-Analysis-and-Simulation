"""
Improved parser for Cisco-style configuration dumps.

Enhancements:
 - Capture VLAN definitions (vlan <id> / name <name>)
 - Capture switchport configuration per interface:
     - switchport mode (access/trunk)
     - switchport access vlan <id>
 - Capture gateway lines in host configs (device-level 'gateway')
 - Infer device role: "switch" if switchport/vlan seen, "router" if ospf/ip on multiple interfaces,
   otherwise "endpoint"
 - Recursive directory walk supports Conf/R1/config.dump layout

Output structure per device (keys):
{
  "hostname": "R1",
  "role": "router" | "switch" | "endpoint",
  "gateway": "192.168.1.1",            # optional (for endpoints)
  "vlans": { "1": "DEFAULT_VLAN", ...},# optional (for switches)
  "interfaces": [ { ... interface dict ... } ],
  "ospf": { "process": 1, "networks": [...] }
}
Interface dict includes:
{
  "name": "GigabitEthernet0/0",
  "ip": "10.0.0.1",
  "mask": "255.255.255.252",
  "prefix": 30,
  "bandwidth_kbps": 100000,
  "mtu": 1500,
  "shutdown": False,
  "description": "to-R2",
  "switchport_mode": "access"|"trunk"|None,
  "access_vlan": 1|None
}
"""
import re
import os
import ipaddress
from typing import Dict, Any

# Regexes
INTERFACE_RE = re.compile(r'^\s*interface\s+(\S+)', re.IGNORECASE)
HOSTNAME_RE = re.compile(r'^\s*hostname\s+(\S+)', re.IGNORECASE)
IPADDR_RE = re.compile(r'^\s*ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)', re.IGNORECASE)
BANDWIDTH_RE = re.compile(r'^\s*bandwidth\s+(\d+)', re.IGNORECASE)
MTU_RE = re.compile(r'^\s*mtu\s+(\d+)', re.IGNORECASE)
SHUTDOWN_RE = re.compile(r'^\s*shutdown\b', re.IGNORECASE)
DESC_RE = re.compile(r'^\s*description\s+(.+)', re.IGNORECASE)
ROUTER_OSPF_RE = re.compile(r'^\s*router ospf\s+(\d+)', re.IGNORECASE)
OSPF_NETWORK_RE = re.compile(r'^\s*network\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+area\s+(\d+)', re.IGNORECASE)

# Switch/vlan/switchport regexes
VLAN_RE = re.compile(r'^\s*vlan\s+(\d+)', re.IGNORECASE)
VLAN_NAME_RE = re.compile(r'^\s*name\s+(.+)', re.IGNORECASE)
SWITCHPORT_MODE_RE = re.compile(r'^\s*switchport mode\s+(\S+)', re.IGNORECASE)
SWITCHPORT_ACCESS_RE = re.compile(r'^\s*switchport access vlan\s+(\d+)', re.IGNORECASE)
SWITCHPORT_TRUNK_RE = re.compile(r'^\s*switchport trunk', re.IGNORECASE)

# Host gateway
GATEWAY_RE = re.compile(r'^\s*gateway\s+(\d+\.\d+\.\d+\.\d+)', re.IGNORECASE)

def mask_to_prefix(mask: str) -> int:
    return ipaddress.IPv4Network(f'0.0.0.0/{mask}').prefixlen

def normalize_network(ip: str, mask: str) -> str:
    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
    return str(net)

def parse_config_file(path: str) -> Dict[str, Any]:
    device: Dict[str, Any] = {
        "hostname": None,
        "role": None,
        "gateway": None,
        "vlans": {},
        "interfaces": [],
        "ospf": {"process": None, "networks": []}
    }

    current_if = None
    in_vlan_block = False
    active_vlan_id = None

    with open(path, 'r', encoding='utf-8', errors='ignore') as fh:
        for raw in fh:
            line = raw.rstrip('\n')

            # hostname
            m = HOSTNAME_RE.match(line)
            if m:
                device['hostname'] = m.group(1).strip()
                continue

            # VLAN block start
            m = VLAN_RE.match(line)
            if m:
                in_vlan_block = True
                active_vlan_id = m.group(1).strip()
                device['vlans'].setdefault(active_vlan_id, None)
                continue

            if in_vlan_block:
                m = VLAN_NAME_RE.match(line)
                if m and active_vlan_id:
                    device['vlans'][active_vlan_id] = m.group(1).strip()
                    continue
                # end of vlan block: we treat blank or '!' as block separator
                if line.strip() == '' or line.strip().startswith('!'):
                    in_vlan_block = False
                    active_vlan_id = None
                    continue

            # interface start
            m = INTERFACE_RE.match(line)
            if m:
                if current_if:
                    device['interfaces'].append(current_if)
                current_if = {
                    "name": m.group(1),
                    "ip": None,
                    "mask": None,
                    "prefix": None,
                    "bandwidth_kbps": None,
                    "mtu": None,
                    "shutdown": False,
                    "description": None,
                    "switchport_mode": None,
                    "access_vlan": None
                }
                continue

            # inside interface block
            if current_if is not None:
                m = DESC_RE.match(line)
                if m:
                    current_if['description'] = m.group(1).strip()
                    continue

                m = IPADDR_RE.match(line)
                if m:
                    ip = m.group(1); mask = m.group(2)
                    current_if['ip'] = ip
                    current_if['mask'] = mask
                    try:
                        current_if['prefix'] = mask_to_prefix(mask)
                    except Exception:
                        current_if['prefix'] = None
                    continue

                m = BANDWIDTH_RE.match(line)
                if m:
                    try:
                        current_if['bandwidth_kbps'] = int(m.group(1))
                    except:
                        current_if['bandwidth_kbps'] = None
                    continue

                m = MTU_RE.match(line)
                if m:
                    try:
                        current_if['mtu'] = int(m.group(1))
                    except:
                        current_if['mtu'] = None
                    continue

                m = SHUTDOWN_RE.match(line)
                if m:
                    current_if['shutdown'] = True
                    continue

                # switchport details (switch interfaces)
                m = SWITCHPORT_MODE_RE.match(line)
                if m:
                    current_if['switchport_mode'] = m.group(1).strip().lower()  # access/trunk
                    continue

                m = SWITCHPORT_ACCESS_RE.match(line)
                if m:
                    try:
                        current_if['access_vlan'] = int(m.group(1))
                    except:
                        current_if['access_vlan'] = None
                    continue

                m = SWITCHPORT_TRUNK_RE.match(line)
                if m:
                    # mark trunk
                    current_if['switchport_mode'] = current_if.get('switchport_mode') or 'trunk'
                    continue

            # router ospf process
            m = ROUTER_OSPF_RE.match(line)
            if m:
                try:
                    device['ospf']['process'] = int(m.group(1))
                except:
                    device['ospf']['process'] = None
                continue

            m = OSPF_NETWORK_RE.match(line)
            if m:
                net_ip = m.group(1); wildcard = m.group(2); area = m.group(3)
                try:
                    wild = ipaddress.IPv4Address(wildcard)
                    wild_int = int(wild)
                    mask_int = (~wild_int) & 0xffffffff
                    mask = ipaddress.IPv4Address(mask_int)
                    network = normalize_network(net_ip, str(mask))
                except Exception:
                    network = f"{net_ip} {wildcard}"
                device['ospf']['networks'].append(network)
                continue

            # host gateway lines
            m = GATEWAY_RE.match(line)
            if m:
                device['gateway'] = m.group(1).strip()
                continue

            # end of stanza
            if line.strip().startswith('!'):
                # close any active interface
                if current_if:
                    device['interfaces'].append(current_if)
                    current_if = None
                in_vlan_block = False
                active_vlan_id = None
                continue

    # push last interface if still open
    if current_if:
        device['interfaces'].append(current_if)

    # infer role if not provided
    role = device.get('role')
    if not role:
        # heuristic: switch if we saw vlans or any switchport on interfaces
        has_switchport = any((iface.get('switchport_mode') is not None or iface.get('access_vlan') is not None) for iface in device['interfaces'])
        has_vlans = bool(device.get('vlans'))
        if has_switchport or has_vlans:
            role = "switch"
        else:
            # if ospf process or multiple L3 interfaces, call it router
            has_ospf = device.get('ospf', {}).get('process') is not None
            l3_if_count = sum(1 for i in device['interfaces'] if i.get('ip'))
            if has_ospf or l3_if_count > 1:
                role = "router"
            else:
                role = "endpoint"
    device['role'] = role

    # If endpoint and gateway not specified, try to infer gateway from first interface network (gateway = .1 by convention)
    if device['role'] == 'endpoint' and not device.get('gateway'):
        for iface in device['interfaces']:
            ip = iface.get('ip'); mask = iface.get('mask')
            if ip and mask:
                try:
                    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    # use .1 as default gateway if available
                    gw = str(list(net.hosts())[0])
                    device['gateway'] = gw
                except Exception:
                    continue
                break

    # fallback hostname from filename if still missing
    if not device.get('hostname'):
        device['hostname'] = os.path.splitext(os.path.basename(path))[0]

    return device

def parse_directory(conf_dir: str) -> Dict[str, Dict]:
    """
    Recursively parse config files under conf_dir.
    Accepts Conf/R1/config.dump layout. Returns dict: {hostname: parsed_device_dict}
    """
    results = {}
    for root, dirs, files in os.walk(conf_dir):
        for fname in files:
            lower = fname.lower()
            if not (lower.endswith('.dump') or lower.endswith('.cfg') or lower.endswith('.conf') or 'config' in lower):
                continue
            path = os.path.join(root, fname)
            try:
                parsed = parse_config_file(path)
            except Exception as e:
                print(f"[parser] failed to parse {path}: {e}")
                continue

            hostname = parsed.get('hostname')
            if not hostname:
                parent = os.path.basename(os.path.dirname(path))
                hostname = parent or os.path.splitext(os.path.basename(path))[0]
                parsed['hostname'] = hostname

            # avoid duplicates
            if hostname in results:
                suffix = 1
                newname = f"{hostname}_{suffix}"
                while newname in results:
                    suffix += 1
                    newname = f"{hostname}_{suffix}"
                hostname = newname
                parsed['hostname'] = hostname

            results[hostname] = parsed
    return results

# lightweight CLI for manual testing
if __name__ == "__main__":
    import argparse, json
    p = argparse.ArgumentParser(description="Parse Cisco-style configs in a folder (improved)")
    p.add_argument("--conf", required=False, default="Conf", help="folder with config dumps")
    p.add_argument("--out", required=False, default="outputs/parsed.json", help="output JSON path")
    args = p.parse_args()
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    parsed = parse_directory(args.conf)
    with open(args.out, 'w') as fh:
        json.dump(parsed, fh, indent=2)
    print(f"Parsed {len(parsed)} devices. Output -> {args.out}")
