import datetime
from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from app.models.packet_model import PacketInfo
from app.analyzer.protocol_detector import detect_protocol


def parse_packet(packet: Packet, packet_id: int) -> PacketInfo:
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    source_mac = ""
    destination_mac = ""
    source_ip = ""
    destination_ip = ""
    source_port = None
    destination_port = None
    protocol = "OTHER"
    packet_length = len(packet)

    try:
        if packet.haslayer(Ether):
            ether = packet.getlayer(Ether)
            source_mac = ether.src or ""
            destination_mac = ether.dst or ""

        if packet.haslayer(ARP):
            arp = packet.getlayer(ARP)
            source_ip = arp.psrc or ""
            destination_ip = arp.pdst or ""
            protocol = "ARP"

        if packet.haslayer(IPv6):
            ipv6 = packet.getlayer(IPv6)
            source_ip = ipv6.src or source_ip
            destination_ip = ipv6.dst or destination_ip
            protocol = detect_protocol(packet)

        if packet.haslayer("IP"):
            ipv4 = packet.getlayer("IP")
            source_ip = ipv4.src or source_ip
            destination_ip = ipv4.dst or destination_ip
            protocol = detect_protocol(packet)

        if packet.haslayer(TCP):
            tcp = packet.getlayer(TCP)
            source_port = int(tcp.sport)
            destination_port = int(tcp.dport)
            if not protocol or protocol == "OTHER":
                protocol = detect_protocol(packet)

        elif packet.haslayer(UDP):
            udp = packet.getlayer(UDP)
            source_port = int(udp.sport)
            destination_port = int(udp.dport)
            if not protocol or protocol == "OTHER":
                protocol = detect_protocol(packet)

        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        if packet.haslayer(DNS) and packet.getlayer(DNS).qr == 0:
            protocol = "DNS"

    except Exception:
        protocol = protocol or "OTHER"

    return PacketInfo(
        packet_id=packet_id,
        timestamp=timestamp,
        source_mac=source_mac,
        destination_mac=destination_mac,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        packet_length=packet_length,
    )
