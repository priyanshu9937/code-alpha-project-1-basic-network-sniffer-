from typing import Any

from app.models.packet_model import PacketInfo


class PacketFilter:
    def __init__(self) -> None:
        self.criteria: dict[str, Any] = {}

    def set_filters(self, **filters: Any) -> None:
        self.criteria = {k: v for k, v in filters.items() if v is not None and v != ""}

    def passes(self, packet: PacketInfo) -> bool:
        if not self.criteria:
            return True

        if protocol := self.criteria.get("protocol"):
            if packet.protocol.upper() != str(protocol).upper():
                return False

        if source_ip := self.criteria.get("source_ip"):
            if packet.source_ip != source_ip:
                return False

        if destination_ip := self.criteria.get("destination_ip"):
            if packet.destination_ip != destination_ip:
                return False

        if source_port := self.criteria.get("source_port"):
            if packet.source_port != int(source_port):
                return False

        if destination_port := self.criteria.get("destination_port"):
            if packet.destination_port != int(destination_port):
                return False

        if minimum_size := self.criteria.get("minimum_size"):
            if packet.packet_length < int(minimum_size):
                return False

        if maximum_size := self.criteria.get("maximum_size"):
            if packet.packet_length > int(maximum_size):
                return False

        return True
