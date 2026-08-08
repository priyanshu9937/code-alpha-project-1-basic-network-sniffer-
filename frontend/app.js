const API_BASE = `${window.location.origin}/api`;
const WEBSOCKET_URL = `${window.location.protocol === "https:" ? "wss" : "ws"}://${window.location.host}/ws/packets`;
let websocket = null;
let paused = false;
let allPackets = [];
const ui = {
  interfaceSelect: document.getElementById("interface-select"),
  startButton: document.getElementById("start-button"),
  stopButton: document.getElementById("stop-button"),
  clearButton: document.getElementById("clear-button"),
  pauseButton: document.getElementById("pause-button"),
  refreshButton: document.getElementById("refresh-button"),
  applyFilterButton: document.getElementById("apply-filter-button"),
  exportCsv: document.getElementById("export-csv"),
  exportJson: document.getElementById("export-json"),
  connectionStatus: document.getElementById("connection-status"),
  captureState: document.getElementById("capture-state"),
  statPackets: document.getElementById("stat-packets"),
  statBytes: document.getElementById("stat-bytes"),
  statPps: document.getElementById("stat-pps"),
  statTcp: document.getElementById("stat-tcp"),
  statUdp: document.getElementById("stat-udp"),
  statIcmp: document.getElementById("stat-icmp"),
  packetTableBody: document.getElementById("packet-table-body"),
  topSourceIps: document.getElementById("top-source-ips"),
  topDestinationIps: document.getElementById("top-destination-ips"),
  topPorts: document.getElementById("top-ports"),
  searchPackets: document.getElementById("search-packets"),
};

const filterFields = {
  protocol: document.getElementById("filter-protocol"),
  source_ip: document.getElementById("filter-source-ip"),
  destination_ip: document.getElementById("filter-destination-ip"),
  source_port: document.getElementById("filter-source-port"),
  destination_port: document.getElementById("filter-destination-port"),
  minimum_size: document.getElementById("filter-min-size"),
  maximum_size: document.getElementById("filter-max-size"),
};

let protocolChart;
let trafficChart;

async function fetchJson(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, options);
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.detail || response.statusText);
  }
  return response.json();
}

async function loadInterfaces() {
  const data = await fetchJson("/interfaces");
  ui.interfaceSelect.innerHTML = data.interfaces
    .map((iface) => `<option value="${iface}">${iface}</option>`)
    .join("");
}

async function setFilter() {
  const payload = {};
  Object.entries(filterFields).forEach(([key, element]) => {
    if (!element) return;
    payload[key] = element.value || null;
  });

  await fetchJson("/filter", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

async function toggleCapture(start) {
  const path = start ? "/capture/start" : "/capture/stop";
  const body = start ? { interface: ui.interfaceSelect.value, record: false } : {};
  await fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: start ? JSON.stringify(body) : undefined,
  });
  ui.captureState.textContent = start ? "Running" : "Stopped";
}

async function clearCapture() {
  await fetchJson("/capture/clear", { method: "POST" });
  allPackets = [];
  renderPackets();
}

function updateStats(stats) {
  ui.statPackets.textContent = stats.total_packets;
  ui.statBytes.textContent = stats.total_bytes;
  ui.statPps.textContent = stats.packets_per_second;
  ui.statTcp.textContent = stats.tcp_packets;
  ui.statUdp.textContent = stats.udp_packets;
  ui.statIcmp.textContent = stats.icmp_packets;
  renderTopLists(stats);
  updateCharts(stats);
}

function renderTopLists(stats) {
  ui.topSourceIps.innerHTML = stats.top_source_ips
    .map(([ip, count]) => `<li>${ip} (${count})</li>`)
    .join("");
  ui.topDestinationIps.innerHTML = stats.top_destination_ips
    .map(([ip, count]) => `<li>${ip} (${count})</li>`)
    .join("");
  ui.topPorts.innerHTML = [
    ...stats.top_source_ports.map(([port, count]) => `${port} src (${count})`),
    ...stats.top_destination_ports.map(([port, count]) => `${port} dst (${count})`),
  ]
    .map((entry) => `<li>${entry}</li>`)
    .join("");
}

function renderPackets() {
  const query = ui.searchPackets.value.toLowerCase();
  const rows = allPackets
    .filter((packet) => {
      if (!query) return true;
      return [packet.source_ip, packet.destination_ip, packet.protocol]
        .join(" ")
        .toLowerCase()
        .includes(query);
    })
    .slice(-100);

  ui.packetTableBody.innerHTML = rows
    .map(
      (packet) => `
      <tr>
        <td>${packet.packet_id}</td>
        <td>${packet.timestamp}</td>
        <td>${packet.source_ip}</td>
        <td>${packet.destination_ip}</td>
        <td>${packet.protocol}</td>
        <td>${packet.source_port || ""}</td>
        <td>${packet.destination_port || ""}</td>
        <td>${packet.packet_length}</td>
      </tr>`,
    )
    .join("");
}

function createCharts() {
  protocolChart = new Chart(document.getElementById("protocol-chart"), {
    type: "doughnut",
    data: {
      labels: ["TCP", "UDP", "ICMP", "DNS", "ARP", "Other"],
      datasets: [
        {
          data: [0, 0, 0, 0, 0, 0],
          backgroundColor: ["#3b82f6", "#14b8a6", "#f97316", "#a855f7", "#f59e0b", "#64748b"],
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
    },
  });

  trafficChart = new Chart(document.getElementById("traffic-chart"), {
    type: "line",
    data: {
      labels: [],
      datasets: [
        {
          label: "Packets",
          data: [],
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56, 189, 248, 0.25)",
          fill: true,
          tension: 0.3,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { grid: { display: false } },
      },
    },
  });
}

function updateCharts(stats) {
  if (!protocolChart || !trafficChart) return;
  protocolChart.data.datasets[0].data = [
    stats.tcp_packets,
    stats.udp_packets,
    stats.icmp_packets,
    stats.dns_packets,
    stats.arp_packets,
    stats.other_packets,
  ];
  protocolChart.update();

  const label = new Date().toLocaleTimeString();
  trafficChart.data.labels.push(label);
  trafficChart.data.datasets[0].data.push(stats.total_packets);
  if (trafficChart.data.labels.length > 15) {
    trafficChart.data.labels.shift();
    trafficChart.data.datasets[0].data.shift();
  }
  trafficChart.update();
}

async function connectWebSocket() {
  if (websocket) {
    websocket.close();
  }

  websocket = new WebSocket(WEBSOCKET_URL);
  websocket.onopen = () => {
    ui.connectionStatus.textContent = "Connected";
  };
  websocket.onmessage = (event) => {
    if (paused) return;
    const payload = JSON.parse(event.data);
    allPackets = payload.packets;
    updateStats(payload.statistics);
    renderPackets();
  };
  websocket.onclose = () => {
    ui.connectionStatus.textContent = "Disconnected";
    setTimeout(connectWebSocket, 3000);
  };
  websocket.onerror = () => {
    ui.connectionStatus.textContent = "Error";
  };
}

async function exportReport(format) {
  await fetchJson(`/reports?format=${format}`);
  alert(`Report generated in ${format.toUpperCase()}`);
}

function togglePause() {
  paused = !paused;
  ui.pauseButton.textContent = paused ? "Resume" : "Pause";
}

function initialize() {
  createCharts();
  loadInterfaces();
  connectWebSocket();

  ui.startButton.addEventListener("click", () => toggleCapture(true));
  ui.stopButton.addEventListener("click", () => toggleCapture(false));
  ui.clearButton.addEventListener("click", clearCapture);
  ui.pauseButton.addEventListener("click", togglePause);
  ui.refreshButton.addEventListener("click", loadInterfaces);
  ui.applyFilterButton.addEventListener("click", setFilter);
  ui.exportCsv.addEventListener("click", () => exportReport("csv"));
  ui.exportJson.addEventListener("click", () => exportReport("json"));
  ui.searchPackets.addEventListener("input", renderPackets);
}

window.addEventListener("DOMContentLoaded", initialize);
