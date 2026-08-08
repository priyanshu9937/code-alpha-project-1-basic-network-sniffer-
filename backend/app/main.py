import asyncio

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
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

@app.on_event("startup")
async def startup_event() -> None:
    ensure_directories()
    capture_manager.initialize()

@app.on_event("shutdown")
async def shutdown_event() -> None:
    await capture_manager.shutdown()
