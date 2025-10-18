import os
from network_tool import parser

def test_parse_sample_conf(tmp_path):
    sample = tmp_path / "R1_config.dump"
    sample.write_text("""
hostname R1
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.252
 bandwidth 100000
 mtu 1500
!
router ospf 1
 network 10.0.0.0 0.0.0.3 area 0
""")
    res = parser.parse_directory(str(tmp_path))
    assert "R1" in res
    r1 = res["R1"]
    assert r1["hostname"] == "R1"
    assert len(r1["interfaces"]) >= 1
    ifaces = r1["interfaces"]
    assert any(i.get("ip") == "10.0.0.1" for i in ifaces)
