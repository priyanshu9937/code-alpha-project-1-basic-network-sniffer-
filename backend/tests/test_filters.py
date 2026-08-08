from app.analyzer.packet_filter import PacketFilter
from app.models.packet_model import PacketInfo


def make_packet(protocol="TCP", source_ip="10.0.0.1", destination_ip="10.0.0.2", source_port=1000, destination_port=80, packet_length=128):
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


def test_filter_by_protocol():
    packet = make_packet(protocol="UDP")
    packet_filter = PacketFilter()
    packet_filter.set_filters(protocol="UDP")
    assert packet_filter.passes(packet)
    packet_filter.set_filters(protocol="TCP")
    assert not packet_filter.passes(packet)


def test_filter_by_ip():
    packet = make_packet(source_ip="192.168.0.10", destination_ip="192.168.0.20")
    packet_filter = PacketFilter()
    packet_filter.set_filters(source_ip="192.168.0.10")
    assert packet_filter.passes(packet)
    packet_filter.set_filters(destination_ip="192.168.0.99")
    assert not packet_filter.passes(packet)


def test_filter_by_size():
    packet = make_packet(packet_length=256)
    packet_filter = PacketFilter()
    packet_filter.set_filters(minimum_size=128, maximum_size=512)
    assert packet_filter.passes(packet)
    packet_filter.set_filters(minimum_size=512)
    assert not packet_filter.passes(packet)
