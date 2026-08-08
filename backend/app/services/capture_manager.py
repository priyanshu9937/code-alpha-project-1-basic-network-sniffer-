import os
import threading
from collections import deque
from queue import Queue, Empty
from typing import Any

from app.analyzer.packet_filter import PacketFilter
from app.analyzer.packet_parser import parse_packet
from app.capture.packet_capture import PacketCapture
from app.models.packet_model import PacketInfo
from app.services.statistics import CaptureStatistics
from app.utils.logger import logger
from app.utils.config import settings


class CaptureManager:
    def __init__(self) -> None:
        self.interface: str | None = None
        self.current_packet_id = 0
        self.packet_buffer: deque[PacketInfo] = deque(maxlen=settings.MAX_PACKET_BUFFER)
        self.packet_filter = PacketFilter()
        self.statistics = CaptureStatistics()
        self.capture: PacketCapture | None = None
        self._lock = threading.Lock()
        self._background_thread: threading.Thread | None = None
        self._packet_queue: Queue[PacketInfo] = Queue(maxsize=settings.MAX_PACKET_BUFFER)
        self._capture_state = "stopped"
        self._record_pcap = False

    def initialize(self) -> None:
        os.makedirs(settings.CAPTURE_DIRECTORY, exist_ok=True)
        os.makedirs(settings.REPORT_DIRECTORY, exist_ok=True)

    def start_capture(self, interface: str, record: bool = False) -> None:
        with self._lock:
            if self._capture_state == "running":
                raise RuntimeError("Capture already running")
            self.interface = interface
            self._record_pcap = record
            self.capture = PacketCapture(
                interface=interface,
                packet_handler=self._enqueue_packet,
                capture_directory=settings.CAPTURE_DIRECTORY,
                max_buffer=settings.MAX_PACKET_BUFFER,
            )
            self.capture.start(record=record)
            self._capture_state = "running"
            self._background_thread = threading.Thread(target=self._process_packets, daemon=True)
            self._background_thread.start()
            logger.info("Capture started on interface %s", interface)

    def stop_capture(self) -> None:
        with self._lock:
            if self._capture_state != "running" or not self.capture:
                raise RuntimeError("Capture not running")
            self.capture.stop()
            self._capture_state = "stopped"
            logger.info("Capture stopped")

    def clear_capture(self) -> None:
        with self._lock:
            self.packet_buffer.clear()
            self.statistics = CaptureStatistics()
            self.current_packet_id = 0
            logger.info("Capture buffer cleared")

    def _enqueue_packet(self, packet: Any) -> None:
        try:
            self._packet_queue.put_nowait(packet)
            if self.capture and self._record_pcap:
                self.capture.save_packet(packet)
        except Exception as exc:
            logger.error("Failed to enqueue packet: %s", exc)

    def _process_packets(self) -> None:
        while self._capture_state == "running":
            try:
                packet = self._packet_queue.get(timeout=0.5)
            except Empty:
                continue

            self.current_packet_id += 1
            try:
                parsed = parse_packet(packet, self.current_packet_id)
            except Exception as exc:
                logger.error("Failed to parse packet: %s", exc)
                continue

            if self.packet_filter.passes(parsed):
                self.packet_buffer.append(parsed)
                self.statistics.update(parsed)

    def get_packets(self) -> list[PacketInfo]:
        return list(self.packet_buffer)

    def get_statistics(self) -> dict[str, Any]:
        return self.statistics.snapshot()

    def set_filter(self, **filters: Any) -> None:
        self.packet_filter.set_filters(**filters)
        logger.info("Packet filters updated: %s", self.packet_filter.criteria)

    def list_capture_files(self) -> list[str]:
        if not self.capture:
            return []
        return self.capture.list_capture_files()

    async def shutdown(self) -> None:
        if self._capture_state == "running" and self.capture:
            try:
                self.capture.stop()
            except Exception:
                pass
            self._capture_state = "stopped"

    def status(self) -> dict[str, Any]:
        return {
            "status": self._capture_state,
            "interface": self.interface,
            "buffer_size": len(self.packet_buffer),
            "capture_files": self.list_capture_files(),
        }


capture_manager = CaptureManager()
