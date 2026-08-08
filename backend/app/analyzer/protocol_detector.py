from scapy.layers.dns import DNS
from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
from scapy.layers.inet import ICMP, TCP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Packet


def detect_protocol(packet: Packet) -> str:
    if packet.haslayer(ARP):
        return "ARP"

    if packet.haslayer(HTTP) or packet.haslayer(HTTPRequest) or packet.haslayer(HTTPResponse):
        return "HTTP"

    if packet.haslayer(DNS):
        return "DNS"

    if packet.haslayer(TCP):
        dport = getattr(packet.getlayer(TCP), "dport", None)
        sport = getattr(packet.getlayer(TCP), "sport", None)
        if dport == 443 or sport == 443:
            return "HTTPS"
        return "TCP"

    if packet.haslayer(UDP):
        return "UDP"

    if packet.haslayer(ICMP):
        return "ICMP"

    return "OTHER"
