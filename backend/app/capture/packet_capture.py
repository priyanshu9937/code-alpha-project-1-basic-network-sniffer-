import datetime
import os
from queue import Queue
from threading import Event, Thread
from typing import Callable, Optional

from scapy.all import AsyncSniffer, wrpcap

from app.utils.logger import logger


def sanitize_filename(value: str) -> str:
    return "".join(ch for ch in value if ch.isalnum() or ch in ("-", "_", ".")).rstrip(".")


class PacketCapture:
    def __init__(
        self,
        interface: str,
        packet_handler: Callable,
        capture_directory: str,
        max_buffer: int = 1000,
    ) -> None:
        self.interface = interface
        self.packet_handler = packet_handler
        self.capture_directory = capture_directory
        self.max_buffer = max_buffer
        self.sniffer: Optional[AsyncSniffer] = None
        self._stop_event = Event()
        self._capture_file = None
        self._packet_queue: Queue = Queue(maxsize=max_buffer)

    def _safe_pcap_path(self) -> str:
        os.makedirs(self.capture_directory, exist_ok=True)
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = sanitize_filename(f"capture_{timestamp}.pcap")
        return os.path.join(self.capture_directory, filename)

    def _on_packet(self, packet) -> None:
        try:
            self.packet_handler(packet)
        except Exception as exc:
            logger.error("Packet handler failed: %s", exc)

    def start(self, record: bool = False) -> None:
        if self.sniffer and self.sniffer.running:
            raise RuntimeError("Capture already running")

        self._stop_event.clear()
        self.sniffer = AsyncSniffer(
            iface=self.interface,
            prn=self._on_packet,
            store=False,
            started_callback=lambda: logger.info("AsyncSniffer started on %s", self.interface),
        )
        self.sniffer.start()
        if record:
            self._capture_file = self._safe_pcap_path()
            logger.info("Recording PCAP to %s", self._capture_file)

    def stop(self) -> None:
        if not self.sniffer or not self.sniffer.running:
            raise RuntimeError("Capture not running")
        self.sniffer.stop()
        if self._capture_file:
            logger.info("Capture file generated at %s", self._capture_file)
            self._capture_file = None

    def is_running(self) -> bool:
        return bool(self.sniffer and self.sniffer.running)

    def list_capture_files(self) -> list[str]:
        try:
            os.makedirs(self.capture_directory, exist_ok=True)
            return sorted(
                [f for f in os.listdir(self.capture_directory) if f.lower().endswith(".pcap")],
                reverse=True,
            )
        except OSError:
            return []

    def save_packet(self, packet) -> None:
        if not self._capture_file:
            return
        wrpcap(self._capture_file, packet, append=True)
