import csv
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

from app.models.packet_model import PacketInfo
from app.utils.config import settings
from app.utils.logger import logger


def sanitize_filename(value: str) -> str:
    return "".join(ch for ch in value if ch.isalnum() or ch in ("-", "_", ".")).rstrip(".")


def ensure_directories() -> None:
    os.makedirs(settings.CAPTURE_DIRECTORY, exist_ok=True)
    os.makedirs(settings.REPORT_DIRECTORY, exist_ok=True)


def _report_path(extension: str) -> Path:
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    file_name = sanitize_filename(f"report_{timestamp}.{extension}")
    return Path(settings.REPORT_DIRECTORY) / file_name


def generate_csv_report(packets: list[PacketInfo], statistics: dict[str, Any]) -> str:
    if len(packets) > settings.MAX_REPORT_SIZE:
        raise ValueError("Report size exceeds maximum allowed records")

    report_path = _report_path("csv")
    rows = [
        {
            "packet_id": p.packet_id,
            "timestamp": p.timestamp,
            "source_mac": p.source_mac,
            "destination_mac": p.destination_mac,
            "source_ip": p.source_ip,
            "destination_ip": p.destination_ip,
            "protocol": p.protocol,
            "source_port": p.source_port,
            "destination_port": p.destination_port,
            "packet_length": p.packet_length,
        }
        for p in packets
    ]

    fieldnames = [
        "packet_id",
        "timestamp",
        "source_mac",
        "destination_mac",
        "source_ip",
        "destination_ip",
        "protocol",
        "source_port",
        "destination_port",
        "packet_length",
    ]

    with report_path.open(mode="w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    summary_path = report_path.with_name(report_path.stem + "_summary.json")
    with summary_path.open(mode="w", encoding="utf-8") as handle:
        json.dump(statistics, handle, indent=2)

    logger.info("CSV report generated at %s", report_path)
    return str(report_path)


def generate_json_report(packets: list[PacketInfo], statistics: dict[str, Any]) -> str:
    if len(packets) > settings.MAX_REPORT_SIZE:
        raise ValueError("Report size exceeds maximum allowed records")

    report_path = _report_path("json")
    payload = {
        "packets": [
            {
                "packet_id": p.packet_id,
                "timestamp": p.timestamp,
                "source_mac": p.source_mac,
                "destination_mac": p.destination_mac,
                "source_ip": p.source_ip,
                "destination_ip": p.destination_ip,
                "protocol": p.protocol,
                "source_port": p.source_port,
                "destination_port": p.destination_port,
                "packet_length": p.packet_length,
            }
            for p in packets
        ],
        "statistics": statistics,
    }

    with report_path.open(mode="w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)

    logger.info("JSON report generated at %s", report_path)
    return str(report_path)


def list_reports() -> list[str]:
    try:
        os.makedirs(settings.REPORT_DIRECTORY, exist_ok=True)
        return sorted(
            [f for f in os.listdir(settings.REPORT_DIRECTORY) if f.lower().endswith((".csv", ".json"))],
            reverse=True,
        )
    except OSError:
        return []
