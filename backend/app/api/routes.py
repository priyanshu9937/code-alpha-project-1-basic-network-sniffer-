from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.capture.interface_manager import list_interfaces
from app.services.capture_manager import capture_manager
from app.services.report_generator import generate_csv_report, generate_json_report, list_reports
from app.utils.config import settings
from app.utils.logger import logger

api_router = APIRouter()


class FilterRequest(BaseModel):
    protocol: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    minimum_size: int | None = None
    maximum_size: int | None = None


class CaptureRequest(BaseModel):
    interface: str
    record: bool = False


class ReportRequest(BaseModel):
    format: str = "json"


@api_router.get("/interfaces")
async def get_interfaces():
    return {"interfaces": list_interfaces()}


@api_router.get("/status")
async def get_status():
    return capture_manager.status()


@api_router.post("/capture/start")
async def start_capture(request: CaptureRequest):
    try:
        capture_manager.start_capture(interface=request.interface, record=request.record)
        return {"message": "Capture started", "status": capture_manager.status()}
    except Exception as exc:
        logger.error("Failed to start capture: %s", exc)
        raise HTTPException(status_code=400, detail=str(exc))


@api_router.post("/capture/stop")
async def stop_capture():
    try:
        capture_manager.stop_capture()
        return {"message": "Capture stopped", "status": capture_manager.status()}
    except Exception as exc:
        logger.error("Failed to stop capture: %s", exc)
        raise HTTPException(status_code=400, detail=str(exc))


@api_router.post("/capture/clear")
async def clear_capture():
    capture_manager.clear_capture()
    return {"message": "Capture buffer cleared"}


@api_router.get("/packets")
async def get_packets():
    packets = capture_manager.get_packets()
    return {"packets": [packet.dict() for packet in packets]}


@api_router.get("/statistics")
async def get_statistics():
    return capture_manager.get_statistics()


@api_router.post("/filter")
async def set_filter(request: FilterRequest):
    capture_manager.set_filter(**request.model_dump())
    return {"message": "Filter applied", "filter": capture_manager.packet_filter.criteria}


@api_router.get("/reports")
async def get_reports(format: str = "json"):
    packets = capture_manager.get_packets()
    statistics = capture_manager.get_statistics()
    try:
        if format.lower() == "csv":
            path = generate_csv_report(packets, statistics)
        else:
            path = generate_json_report(packets, statistics)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"message": "Report generated", "path": path}


@api_router.get("/reports/list")
async def reports_list():
    return {"reports": list_reports()}


@api_router.get("/captures")
async def captures_list():
    return {"captures": capture_manager.list_capture_files()}


@api_router.get("/health")
async def get_health():
    return {"status": "ok", "backend": "available"}
