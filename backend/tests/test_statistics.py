from app.models.packet_model import PacketInfo
from app.services.statistics import CaptureStatistics


def make_packet(protocol="TCP", source_ip="10.0.0.1", destination_ip="10.0.0.2", source_port=1000, destination_port=80, packet_length=100):
    return PacketInfo(
        packet_id=1,
        timestamp="2024-01-01T00:00:00Z",
        source_mac="00:00:00:00:00:01",
        destination_mac="00:00:00:00:00:02",
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        source_port=source_port,
        destination_port=destination_port,
        packet_length=packet_length,
    )


def test_statistics_update_and_snapshot():
    stats = CaptureStatistics()
    stats.update(make_packet(protocol="TCP", packet_length=100))
    stats.update(make_packet(protocol="UDP", source_port=53, destination_port=5353, packet_length=200))
    snapshot = stats.snapshot()

    assert snapshot["total_packets"] == 2
    assert snapshot["total_bytes"] == 300
    assert snapshot["tcp_packets"] == 1
    assert snapshot["udp_packets"] == 1
    assert snapshot["top_source_ips"][0][0] == "10.0.0.1"
    assert snapshot["top_destination_ips"]
