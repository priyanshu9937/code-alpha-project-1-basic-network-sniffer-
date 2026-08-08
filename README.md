# Basic Network Sniffer & Packet Analyzer

A production-quality network monitoring application for authorized cybersecurity labs, personal systems, network troubleshooting, and education.

## Overview

This project captures network packets from authorized interfaces, analyzes packet metadata, broadcasts live data to a modern dashboard, and generates safe reports and PCAP archives.

## Features

- Dynamic network interface detection
- Interface selection and capture control
- Live packet metadata and protocol detection
- Packet filtering by protocol, IP, port, and size
- Real-time WebSocket streaming
- Traffic and protocol charts
- Packet buffer with fixed memory usage
- Safe PCAP capture
- CSV/JSON report generation
- SQLite-compatible statistics design
- FastAPI REST API
- Dark dashboard UI with responsive controls
- Logging, error handling, and secure file handling

## Architecture

- `backend/` contains the Python FastAPI application, packet capture service, analyzer, models, and tests.
- `frontend/` contains the dashboard UI with real-time updates and charts.

## Technology Stack

- Python 3.12+
- Scapy
- FastAPI
- Uvicorn
- Pydantic
- WebSocket
- SQLite-compatible storage design
- HTML5/CSS3/JavaScript
- Chart.js
- Pytest

## Installation

1. Clone the project in an authorized environment.
2. Create a Python virtual environment.
3. Install dependencies from `backend/requirements.txt`.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements.txt
```

4. Copy `.env.example` to `.env` and customize values.

## Running Backend

```powershell
cd backend
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

## Running Frontend

Open `frontend/index.html` in a browser that can access the backend. For local testing, serve with a simple HTTP server if needed.

## API Documentation

- `GET /api/interfaces` - list available network interfaces
- `GET /api/status` - current capture state
- `POST /api/capture/start` - start capture
- `POST /api/capture/stop` - stop capture
- `POST /api/capture/clear` - clear buffer
- `GET /api/packets` - retrieve buffered packets
- `GET /api/statistics` - retrieve aggregate stats
- `POST /api/filter` - apply packet filter
- `GET /api/reports` - list or generate reports
- `GET /api/captures` - list PCAP capture files
- `GET /api/health` - health check
- `GET /ws/packets` - real-time packet stream

## Dashboard Usage

1. Select a network interface.
2. Start capture.
3. Watch live packet metadata and charts.
4. Apply filters and export safe reports.

## Testing

```powershell
cd backend
pytest
```

## Security Considerations

- Designed for authorized monitoring and analysis only.
- Does not perform packet injection or interception attacks.
- Does not decode HTTPS/TLS payload contents.
- Avoids storing sensitive application payloads.

## Troubleshooting

- Run with administrative privileges if packet capture requires it.
- Ensure Scapy dependencies are installed for your OS.
- Confirm interface names are valid and available.

## Authorized Use Notice

This tool is intended solely for authorized cybersecurity labs, personal systems, network troubleshooting, and education. Do not capture traffic without explicit permission.

## Future Improvements

- Add authentication and role-based access control
- Persist packet summaries in SQLite
- Export PCAP download endpoint
- Advanced protocol summaries and session reconstruction
