from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest
from scapy.layers.l2 import ARP, Ether

from analyzer.packet_parser import parse_packet


def test_ipv4_tcp_metadata():
    row = parse_packet(IP(src="192.0.2.1", dst="198.51.100.2") / TCP(sport=1234, dport=443))
    assert row["source_ip"] == "192.0.2.1"
    assert row["destination_ip"] == "198.51.100.2"
    assert row["protocol"] == "TCP"
    assert (row["source_port"], row["destination_port"]) == (1234, 443)
    assert row["packet_size"] == 40
    assert row["timestamp"].tzinfo is None


def test_udp_metadata():
    row = parse_packet(IP() / UDP(sport=53, dport=53000))
    assert row["protocol"] == "UDP"
    assert row["destination_port"] == 53000


def test_icmp_and_ipv6():
    assert parse_packet(IP() / ICMP())["protocol"] == "ICMP"
    assert parse_packet(IPv6() / ICMPv6EchoRequest())["protocol"] == "ICMPv6"
    row = parse_packet(IPv6(src="2001:db8::1", dst="2001:db8::2") / UDP())
    assert row["source_ip"] == "2001:db8::1"
    assert row["protocol"] == "UDP"


def test_arp_and_non_ip():
    arp = parse_packet(Ether() / ARP(psrc="192.0.2.4", pdst="192.0.2.5"))
    assert arp["protocol"] == "ARP"
    assert arp["source_ip"] == "192.0.2.4"
    other = parse_packet(Ether())
    assert other["protocol"] == "OTHER"
    assert other["source_ip"] is None
    assert other["source_port"] is None
