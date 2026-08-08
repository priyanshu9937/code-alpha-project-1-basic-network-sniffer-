import asyncio
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from app.services.capture_manager import capture_manager
from app.utils.logger import logger

websocket_router = APIRouter()


@websocket_router.websocket("/ws/packets")
async def websocket_packets(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            packets = [packet.dict() for packet in capture_manager.get_packets()]
            await websocket.send_json({"packets": packets, "statistics": capture_manager.get_statistics()})
            await asyncio.sleep(1)
    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected")
    except Exception as exc:
        logger.error("WebSocket error: %s", exc)
        await websocket.close(code=1011)
