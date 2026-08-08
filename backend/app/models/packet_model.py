from __future__ import annotations

from pydantic import BaseModel, Field
from typing import Optional


class PacketInfo(BaseModel):
    packet_id: int = Field(..., description="Sequential packet identifier")
    timestamp: str = Field(..., description="UTC timestamp for packet metadata")
    source_mac: str = Field("", description="Source MAC address")
    destination_mac: str = Field("", description="Destination MAC address")
    source_ip: str = Field("", description="Source IP address")
    destination_ip: str = Field("", description="Destination IP address")
    protocol: str = Field("OTHER", description="Detected network protocol")
    source_port: Optional[int] = Field(None, description="Source transport port")
    destination_port: Optional[int] = Field(None, description="Destination transport port")
    packet_length: int = Field(0, description="Packet length in bytes")

    class Config:
        orm_mode = True
