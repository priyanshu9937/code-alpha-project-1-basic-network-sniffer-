import pytest
from scapy.all import Ether, IP, TCP, UDP, ICMP, ARP

from app.analyzer.packet_parser import parse_packet


def test_parse_tcp_packet():
    packet = Ether() / IP(src="192.168.1.2", dst="192.168.1.3") / TCP(sport=1234, dport=80)
    parsed = parse_packet(packet, packet_id=1)

    assert parsed.packet_id == 1
    assert parsed.source_ip == "192.168.1.2"
    assert parsed.destination_ip == "192.168.1.3"
    assert parsed.protocol == "TCP"
    assert parsed.source_port == 1234
    assert parsed.destination_port == 80
    assert parsed.packet_length > 0


def test_parse_udp_packet():
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=53, dport=5353)
    parsed = parse_packet(packet, packet_id=2)

    assert parsed.protocol == "UDP"
    assert parsed.source_port == 53
    assert parsed.destination_port == 5353


def test_parse_icmp_packet():
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
    parsed = parse_packet(packet, packet_id=3)

    assert parsed.protocol == "ICMP"
    assert parsed.source_ip == "10.0.0.1"
    assert parsed.destination_ip == "10.0.0.2"


def test_parse_arp_packet():
    packet = Ether() / ARP(psrc="192.168.1.1", pdst="192.168.1.2")
    parsed = parse_packet(packet, packet_id=4)

    assert parsed.protocol == "ARP"
    assert parsed.source_ip == "192.168.1.1"
    assert parsed.destination_ip == "192.168.1.2"


def test_parse_malformed_packet():
    packet = Ether()
    parsed = parse_packet(packet, packet_id=5)

    assert parsed.protocol in {"OTHER", "TCP", "UDP", "ICMP", "ARP", "DNS"}
