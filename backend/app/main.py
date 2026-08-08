import asyncio
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from app.api.routes import api_router
from app.api.websocket import websocket_router
from app.utils.logger import configure_logging
from app.services.capture_manager import capture_manager
from app.services.report_generator import ensure_directories

configure_logging()
app = FastAPI(title="Basic Network Sniffer", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix="/api")
app.include_router(websocket_router)

FRONTEND_DIRECTORY = Path(__file__).resolve().parents[2] / "frontend"


@app.get("/", include_in_schema=False)
async def frontend_index() -> FileResponse:
    return FileResponse(FRONTEND_DIRECTORY / "index.html")


@app.get("/{file_name:path}", include_in_schema=False)
async def frontend_asset(file_name: str) -> FileResponse:
    file_path = (FRONTEND_DIRECTORY / file_name).resolve()
    if FRONTEND_DIRECTORY.resolve() not in file_path.parents or not file_path.is_file():
        return FileResponse(FRONTEND_DIRECTORY / "index.html")
    return FileResponse(file_path)

@app.on_event("startup")
async def startup_event() -> None:
    ensure_directories()
    capture_manager.initialize()

@app.on_event("shutdown")
async def shutdown_event() -> None:
    await capture_manager.shutdown()
