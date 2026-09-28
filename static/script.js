/**
 * TrafficCore - Real-Time SIEM SOC Dashboard Controller
 * Continuously polls Flask telemetry endpoints, updates Chart.js instances,
 * filters incident tables, and executes live AI diagnosis.
 */

let threatChartInstance = null;
let categoryChartInstance = null;
let cachedAlerts = [];
let isSimulatorActive = true;

document.addEventListener("DOMContentLoaded", function () {
    initCharts();
    fetchDashboardData();
    // Poll telemetry and stats every 3 seconds
    setInterval(fetchDashboardData, 3000);
});

// Initialize Chart.js objects
function initCharts() {
    const ctxBar = document.getElementById("threatChart");
    if (ctxBar) {
        threatChartInstance = new Chart(ctxBar, {
            type: "bar",
            data: {
                labels: [],
                datasets: [{
                    label: "Risk Score (%)",
                    data: [],
                    backgroundColor: "rgba(0, 242, 255, 0.4)",
                    borderColor: "#00f2ff",
                    borderWidth: 1.5,
                    borderRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: { display: false }
                },
                scales: {
                    y: {
                        beginAtZero: true,
                        max: 100,
                        grid: { color: "rgba(255, 255, 255, 0.05)" },
                        ticks: { color: "#94a3b8" }
                    },
                    x: {
                        grid: { display: false },
                        ticks: { color: "#94a3b8" }
                    }
                }
            }
        });
    }

    const ctxPie = document.getElementById("categoryChart");
    if (ctxPie) {
        categoryChartInstance = new Chart(ctxPie, {
            type: "doughnut",
            data: {
                labels: ["Spoofing", "Botnet", "Malware", "Auth Fail", "Normal"],
                datasets: [{
                    data: [1, 1, 1, 1, 3],
                    backgroundColor: [
                        "#00f2ff",
                        "#7000ff",
                        "#ff4757",
                        "#ffa502",
                        "#2ed573"
                    ],
                    borderWidth: 0
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "right",
                        labels: { color: "#cbd5e1", boxWidth: 12 }
                    }
                }
            }
        });
    }
}

// Fetch dynamic telemetry and stats from backend
async function fetchDashboardData() {
    try {
        const [alertsRes, statsRes] = await Promise.all([
            fetch("/alerts"),
            fetch("/api/stats")
        ]);

        if (alertsRes.ok) {
            cachedAlerts = await alertsRes.json();
            renderTable(cachedAlerts);
            updateBarChart(cachedAlerts);
            updatePieChart(cachedAlerts);
        }

        if (statsRes.ok) {
            const stats = await statsRes.json();
            updateStatsUI(stats);
        }
    } catch (err) {
        console.error("Telemetry fetch error:", err);
    }
}

// Update KPI cards and toolbar
function updateStatsUI(stats) {
    const totalEl = document.getElementById("totalAlerts");
    const highRiskEl = document.getElementById("highRisk");
    const anomalyEl = document.getElementById("anomalyRate");
    const blockCountEl = document.getElementById("blockCount");
    const activeSensorsEl = document.getElementById("activeSensors");
    const badgeEl = document.getElementById("blockchainStatusBadge");
    const simBtn = document.getElementById("simulatorBtnText");
    const simIcon = document.querySelector("#toggleSimulatorBtn i");

    if (totalEl) totalEl.innerText = stats.total_alerts;
    if (highRiskEl) highRiskEl.innerText = stats.high_risk;
    if (anomalyEl) anomalyEl.innerText = `${stats.anomaly_rate}%`;
    if (blockCountEl) blockCountEl.innerText = `${stats.blockchain_blocks} Blocks`;
    if (activeSensorsEl) activeSensorsEl.innerText = `${stats.active_sensors} / ${stats.active_sensors}`;

    if (badgeEl) {
        if (stats.blockchain_valid) {
            badgeEl.className = "status-badge";
            badgeEl.innerHTML = `<span class="pulse-dot"></span> Ledger Verified (${stats.blockchain_blocks} Blocks)`;
        } else {
            badgeEl.className = "status-badge";
            badgeEl.style.borderColor = "#ff4757";
            badgeEl.style.color = "#ff4757";
            badgeEl.innerHTML = `<i class="fas fa-triangle-exclamation"></i> Blockchain Tamper Detected!`;
        }
    }

    isSimulatorActive = stats.simulator_active;
    if (simBtn) {
        simBtn.innerText = isSimulatorActive ? "Pause Simulator" : "Resume Simulator";
    }
    if (simIcon) {
        simIcon.className = isSimulatorActive ? "fas fa-pause" : "fas fa-play";
    }
}

// Update Risk Bar Chart
function updateBarChart(alerts) {
    if (!threatChartInstance || !alerts.length) return;

    // Aggregate highest risk per device
    const deviceRisks = {};
    alerts.forEach(a => {
        const dev = a.device || "Unknown";
        const r = a.risk || 0;
        if (!deviceRisks[dev] || r > deviceRisks[dev]) {
            deviceRisks[dev] = r;
        }
    });

    const labels = Object.keys(deviceRisks);
    const data = Object.values(deviceRisks);

    threatChartInstance.data.labels = labels;
    threatChartInstance.data.datasets[0].data = data;
    threatChartInstance.update();
}

// Update Threat Doughnut Chart
function updatePieChart(alerts) {
    if (!categoryChartInstance || !alerts.length) return;

    const counts = {
        "Spoofing": 0,
        "Botnet": 0,
        "Malware": 0,
        "Auth Fail": 0,
        "Normal": 0
    };

    alerts.forEach(a => {
        const t = (a.threat || "").toLowerCase();
        if (t.includes("spoof")) counts["Spoofing"]++;
        else if (t.includes("botnet") || t.includes("ddos")) counts["Botnet"]++;
        else if (t.includes("malware")) counts["Malware"]++;
        else if (t.includes("auth") || t.includes("login")) counts["Auth Fail"]++;
        else counts["Normal"]++;
    });

    categoryChartInstance.data.datasets[0].data = [
        counts["Spoofing"],
        counts["Botnet"],
        counts["Malware"],
        counts["Auth Fail"],
        counts["Normal"]
    ];
    categoryChartInstance.update();
}

// Render Alert Stream Table
function renderTable(alerts) {
    const tbody = document.getElementById("alertTableBody");
    if (!tbody) return;

    const searchTerm = (document.getElementById("tableSearch")?.value || "").toLowerCase();
    const severityFilter = document.getElementById("severityFilter")?.value || "ALL";

    let filtered = alerts.filter(a => {
        const matchesSearch = !searchTerm ||
            (a.device && a.device.toLowerCase().includes(searchTerm)) ||
            (a.threat && a.threat.toLowerCase().includes(searchTerm)) ||
            (a.intersection && a.intersection.toLowerCase().includes(searchTerm));

        let matchesSeverity = true;
        if (severityFilter === "CRITICAL") matchesSeverity = a.risk >= 80 || a.ai_severity === "CRITICAL";
        else if (severityFilter === "HIGH") matchesSeverity = a.risk >= 60 && a.risk < 80;
        else if (severityFilter === "NORMAL") matchesSeverity = a.risk < 40;

        return matchesSearch && matchesSeverity;
    });

    if (filtered.length === 0) {
        tbody.innerHTML = `<tr><td colspan="8" style="text-align: center; color: #64748b; padding: 20px;">No incidents matching current criteria.</td></tr>`;
        return;
    }

    // Display newest alerts first
    const rows = filtered.slice().reverse().map(a => {
        let riskClass = "risk-low";
        if (a.risk >= 80) riskClass = "risk-critical";
        else if (a.risk >= 60) riskClass = "risk-high";
        else if (a.risk >= 40) riskClass = "risk-medium";

        const speed = a.speed ? `${a.speed} km/h` : "N/A";
        const volume = a.volume ? `${a.volume} vpm` : "N/A";
        const recommendation = a.ai_recommendation || "System stable. Continue routine monitoring.";
        const isAnomaly = a.ai_anomaly;

        return `
            <tr>
                <td><strong>${a.device || 'IoT Node'}</strong></td>
                <td><small style="color: #94a3b8;">${a.intersection || 'Metropolitan Grid'}</small></td>
                <td>${a.threat || 'Telemetry Heartbeat'}</td>
                <td><span style="font-size: 0.8rem; color: #38bdf8;">${speed}</span> / <span style="font-size: 0.8rem; color: #a0a0a0;">${volume}</span></td>
                <td><span class="risk-pill ${riskClass}">${a.risk || 0}%</span></td>
                <td>
                    <span style="color: ${isAnomaly ? '#ff4757' : '#2ed573'}; font-weight: 600; font-size: 0.8rem;">
                        <i class="fas fa-${isAnomaly ? 'triangle-exclamation' : 'circle-check'}"></i>
                        ${isAnomaly ? 'ANOMALY' : 'NORMAL'}
                    </span>
                </td>
                <td><small style="color: #64748b;">${a.timestamp_str || 'Recently'}</small></td>
                <td><small style="color: #cbd5e1; max-width: 250px; display: inline-block;">${recommendation}</small></td>
            </tr>
        `;
    }).join("");

    tbody.innerHTML = rows;
}

function filterTable() {
    renderTable(cachedAlerts);
}

// Action: Toggle background simulator
async function toggleSimulator() {
    try {
        const res = await fetch("/api/simulator/toggle", { method: "POST" });
        const data = await res.json();
        isSimulatorActive = data.simulator_active;
        fetchDashboardData();
    } catch (e) {
        console.error(e);
    }
}

// Action: Trigger a simulated cyber threat
async function triggerTestThreat() {
    try {
        const payload = {
            device: "Camera C",
            device_id: "CAM-C309",
            intersection: "Times Square Crossing",
            threat: "Malware Activity Injection",
            threat_type: "MALWARE",
            risk: 94,
            speed: 38.0,
            volume: 18,
            packet_rate: 680,
            auth_failures: 14
        };

        const res = await fetch("/api/alerts/add", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: jsonString = JSON.stringify(payload)
        });

        if (res.ok) {
            fetchDashboardData();
        }
    } catch (e) {
        console.error("Trigger threat error:", e);
    }
}

// Action: Mine a blockchain block on demand
async function mineBlock() {
    try {
        const res = await fetch("/api/blockchain/mine", { method: "POST" });
        const data = await res.json();
        alert(data.message || "Block mined!");
        fetchDashboardData();
    } catch (e) {
        console.error("Mining error:", e);
    }
}

// Action: Run custom parameters in the AI Sandbox
async function runAiPrediction() {
    const speed = parseFloat(document.getElementById("testSpeed").value) || 55;
    const volume = parseFloat(document.getElementById("testVolume").value) || 40;
    const packet_rate = parseFloat(document.getElementById("testPackets").value) || 60;
    const auth_failures = parseFloat(document.getElementById("testAuthFail").value) || 0;
    const risk = parseFloat(document.getElementById("testRisk").value) || 25;

    try {
        const res = await fetch("/api/ai/predict", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ speed, volume, packet_rate, auth_failures, risk })
        });

        const data = await res.json();
        const box = document.getElementById("aiResultBox");
        const badge = document.getElementById("aiVerdictBadge");
        const score = document.getElementById("aiScoreText");
        const pill = document.getElementById("aiSeverityPill");
        const rec = document.getElementById("aiRecommendationText");

        box.style.display = "block";
        badge.innerText = data.prediction_label;
        badge.style.background = data.is_anomaly ? "rgba(255, 71, 87, 0.2)" : "rgba(46, 213, 115, 0.2)";
        badge.style.color = data.severity_color;
        badge.style.border = `1px solid ${data.severity_color}`;

        score.innerText = `ML Confidence Score: ${data.threat_risk_score}% | Anomaly Index: ${data.anomaly_score}`;
        pill.innerText = `Severity: ${data.severity}`;
        pill.style.color = data.severity_color;
        rec.innerHTML = `<strong>Mitigation:</strong> ${data.recommendation}`;
    } catch (e) {
        console.error("AI Prediction error:", e);
    }
}