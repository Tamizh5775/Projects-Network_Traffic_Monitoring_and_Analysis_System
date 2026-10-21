"""Extract safe, payload-free metadata from Scapy packets."""
from datetime import datetime, timezone
from typing import Any

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6, ICMPv6Unknown
from scapy.layers.l2 import ARP
from scapy.packet import Packet


def parse_packet(packet: Packet) -> dict[str, Any]:
    """Return one metadata row; never retain packet payload bytes."""
    stamp = float(packet.time)
    timestamp = datetime.fromtimestamp(stamp, tz=timezone.utc).replace(tzinfo=None)
    source_ip = destination_ip = None
    source_port = destination_port = None
    protocol = "OTHER"

    if packet.haslayer(IP):
        layer = packet[IP]
        source_ip, destination_ip = layer.src, layer.dst
        protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(int(layer.proto), "OTHER")
    elif packet.haslayer(IPv6):
        layer = packet[IPv6]
        source_ip, destination_ip = layer.src, layer.dst
        protocol = {6: "TCP", 17: "UDP", 58: "ICMPv6"}.get(int(layer.nh), "OTHER")
    elif packet.haslayer(ARP):
        layer = packet[ARP]
        source_ip, destination_ip, protocol = layer.psrc or None, layer.pdst or None, "ARP"

    if packet.haslayer(TCP):
        protocol = "TCP"
        source_port, destination_port = int(packet[TCP].sport), int(packet[TCP].dport)
    elif packet.haslayer(UDP):
        protocol = "UDP"
        source_port, destination_port = int(packet[UDP].sport), int(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
    elif packet.haslayer(ICMPv6Unknown) or any(
        layer.__name__.startswith("ICMPv6") for layer in packet.layers()
    ):
        protocol = "ICMPv6"

    return {
        "timestamp": timestamp,
        "source_ip": source_ip or None,
        "destination_ip": destination_ip or None,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": destination_port,
        "packet_size": len(packet),
    }
