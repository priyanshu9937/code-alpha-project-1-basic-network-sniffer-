from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from app.models.packet_model import PacketInfo


@dataclass
class CaptureStatistics:
    total_packets: int = 0
    total_bytes: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    icmp_packets: int = 0
    dns_packets: int = 0
    arp_packets: int = 0
    other_packets: int = 0
    packet_timestamps: list[float] = field(default_factory=list)
    bytes_timestamps: list[tuple[float, int]] = field(default_factory=list)
    top_source_ips: Counter[str] = field(default_factory=Counter)
    top_destination_ips: Counter[str] = field(default_factory=Counter)
    top_source_ports: Counter[int] = field(default_factory=Counter)
    top_destination_ports: Counter[int] = field(default_factory=Counter)

    def update(self, packet: PacketInfo) -> None:
        self.total_packets += 1
        self.total_bytes += packet.packet_length
        self.packet_timestamps.append(packet.packet_length)

        if packet.protocol == "TCP":
            self.tcp_packets += 1
        elif packet.protocol == "UDP":
            self.udp_packets += 1
        elif packet.protocol == "ICMP":
            self.icmp_packets += 1
        elif packet.protocol == "DNS":
            self.dns_packets += 1
        elif packet.protocol == "ARP":
            self.arp_packets += 1
        else:
            self.other_packets += 1

        if packet.source_ip:
            self.top_source_ips[packet.source_ip] += 1
        if packet.destination_ip:
            self.top_destination_ips[packet.destination_ip] += 1
        if packet.source_port is not None:
            self.top_source_ports[packet.source_port] += 1
        if packet.destination_port is not None:
            self.top_destination_ports[packet.destination_port] += 1

    def snapshot(self) -> dict[str, Any]:
        packets_per_second = self.total_packets / max(len(self.packet_timestamps), 1)
        bytes_per_second = self.total_bytes / max(len(self.packet_timestamps), 1)

        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets,
            "dns_packets": self.dns_packets,
            "arp_packets": self.arp_packets,
            "other_packets": self.other_packets,
            "packets_per_second": round(packets_per_second, 2),
            "bytes_per_second": round(bytes_per_second, 2),
            "top_source_ips": self.top_source_ips.most_common(10),
            "top_destination_ips": self.top_destination_ips.most_common(10),
            "top_source_ports": self.top_source_ports.most_common(10),
            "top_destination_ports": self.top_destination_ports.most_common(10),
        }
