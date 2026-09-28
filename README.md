# 🚦 TrafficCore — Smart Traffic IoT Security & Intelligence Platform

> **A Next-Generation Security Operations Center (SOC) for metropolitan IoT traffic infrastructure, integrating real-time telemetry surveillance, Machine Learning anomaly detection, and a cryptographic Blockchain audit ledger.**

---

## 🌟 Key Architecture & Capabilities

```mermaid
flowchart TD
    subgraph IoT Infrastructure
        SIG[Traffic Signals]
        SEN[Flow & Speed Sensors]
        CAM[Surveillance CCTV]
        RAD[Radar Detectors]
    end

    subgraph Ingestion & Processing
        MQTT[Mosquitto MQTT Broker / In-Memory Queue]
        SIM[IoT Telemetry Simulator]
    end

    subgraph Intelligence & Security
        AI[AI Anomaly Detector<br/>Isolation Forest + Heuristics]
        BC[Cryptographic Blockchain Ledger<br/>SHA-256 Proof of Work]
    end

    subgraph Web Platform & SOC
        SOC[SIEM SOC Dashboard<br/>Chart.js Real-time Telemetry]
        MAP[Live Traffic & Cyber Map<br/>Leaflet.js Interactive Grid]
        EXP[Blockchain Explorer<br/>Tamper Defense & Audit]
        REP[Historical Reports<br/>CSV & JSON Exports]
    end

    SIG & SEN & CAM & RAD --> MQTT
    SIM --> MQTT
    MQTT --> AI
    AI --> BC
    BC --> SOC & MAP & EXP & REP
```

---

## 🚀 Features

### 1. 🤖 AI Machine Learning Anomaly Detection (`ai_module.py`)
- Powered by **Scikit-Learn Isolation Forest** trained on multi-dimensional traffic parameters:
  - `vehicle_speed` (km/h)
  - `traffic_volume` (vehicles/min)
  - `packet_rate` (requests/sec)
  - `auth_failures` (failed logins)
  - `risk_score` (0–100)
- Identifies critical cyber threats:
  - **GPS / ID Spoofing**
  - **Botnet DDoS Infiltration**
  - **Malware Activity & Reverse Shells**
  - **Sensor Jamming & Freezes**
- Automated response countermeasure generation based on attack signatures.
- Built-in **Interactive AI Sandbox** in the dashboard to test custom telemetry values in real time.

### 2. ⛓️ Cryptographic Blockchain Audit Ledger (`blockchain.py`)
- Full decentralized audit ledger implementing **SHA-256** hash chaining:
  - Each block seals: `index`, `timestamp`, `transactions` (traffic security alerts), `previous_hash`, `nonce`, `hash`.
  - **Proof of Work (PoW)** consensus with difficulty validation.
  - Continuous integrity verification (`is_chain_valid()`).
  - **Interactive Tamper-Defense Demo**: simulate an attacker altering historical records to observe instant cryptographic rejection.
  - Dedicated **Blockchain Explorer** interface (`/blockchain`).

### 3. 🗺️ Interactive Live Traffic Map (`/map`)
- Built with **Leaflet.js** and high-contrast dark cartography.
- Monitors 5 real-world city intersection nodes (`SIG-A101`, `SEN-B204`, `CAM-C309`, `RAD-D412`, `SIG-E515`).
- Pulsating glow markers indicate live status:
  - 🟢 **Normal Flow**
  - 🟠 **Warning / Flow Disruption**
  - 🔴 **Active Cyber Threat / Intrusion**
- Real-time popups with speed, vehicle flow, and AI mitigation advice.
- Interactive incident sidebar with click-to-fly map navigation.

### 4. 📊 Real-Time SIEM SOC Dashboard (`/dashboard`)
- Dynamic 3-second live polling without full page reload.
- Real-time KPIs: **Total Alerts**, **Critical Incidents**, **AI Anomaly Rate**, **Blockchain Height**, and **Active Sensors**.
- Live **Chart.js** visualizations:
  - Device Risk Score Distribution (Bar Chart)
  - Threat Category Classification (Doughnut Chart)
- Searchable & filterable incident stream with severity badges.
- One-click simulator control: **Pause / Resume** and **Trigger Test Incident**.

### 5. 📑 Historical Reports & Forensic Exports (`/reports`)
- One-click compliance downloads:
  - **CSV Spreadsheet Export** (`/reports/export/csv`)
  - **JSON Audit Ledger Export** (`/reports/export/json`)
  - **Print / PDF Formatted View**

### 6. 🔐 Authentication & Session Security
- User registration and login with **Werkzeug** password hashing (`pbkdf2:sha256`).
- Session management, flash alerts, and user profile management (`/user`).

---

## 🛠️ Tech Stack & Prerequisites

- **Language:** Python 3.10+
- **Backend:** Flask, Werkzeug
- **Machine Learning:** Scikit-Learn (`IsolationForest`), NumPy, SciPy
- **IoT & Networking:** Paho-MQTT, Mosquitto MQTT Broker
- **Frontend:** HTML5, CSS3 (Custom Cyber-Dark UI), Vanilla JS, Chart.js, Leaflet.js, FontAwesome

---

## ⚡ Quickstart & Local Setup

### 1. Clone the Repository
```bash
git clone https://github.com/Shrawani-wakchaure/traffic-flow.git
cd traffic-flow
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. (Optional) Start Mosquitto Broker
*Note: TrafficCore includes an automatic fallback event-bus, so the application runs fully even without Mosquitto.*
```bash
# On macOS (Homebrew):
brew services start mosquitto

# On Linux (Ubuntu/Debian):
sudo systemctl start mosquitto
```

### 4. Run the Application Locally
```bash
python app.py
```

The application will start on:
👉 **`http://127.0.0.1:5001`**

### 🔑 Default Credentials
- **Email:** `admin@gmail.com`
- **Password:** `1234`
*(Or register a new account on `/signup`)*

---

## 🧪 Running Automated Tests

Run the complete test suite:
```bash
python -m unittest tests/test_app.py
```
*(All 18 tests will verify web routes, authentication, API responses, Blockchain Proof-of-Work, and AI anomaly detection).*

---

## 📡 REST API Reference

| Endpoint | Method | Description |
| :--- | :--- | :--- |
| `/alerts` | `GET` | Retrieve latest telemetry logs & AI assessments |
| `/api/stats` | `GET` | Retrieve aggregated SOC metrics & blockchain status |
| `/api/alerts/add` | `POST` | Ingest new telemetry or manual alert event |
| `/api/ai/predict` | `POST` | Run ML anomaly inference on custom parameters |
| `/api/map/nodes` | `GET` | Retrieve real-time coordinates and status of traffic nodes |
| `/api/blockchain` | `GET` | View the entire cryptographic blockchain ledger |
| `/api/blockchain/mine` | `POST` | Manually mine unconfirmed transactions into a new block |
| `/api/blockchain/verify`| `GET` | Cryptographically verify all SHA-256 block hashes |
| `/api/blockchain/tamper`| `POST` | Educational simulation of ledger data tampering |
| `/api/blockchain/restore`| `POST` | Restore blockchain ledger integrity |
| `/api/simulator/toggle` | `POST` | Pause or resume background IoT telemetry stream |
| `/reports/export/csv` | `GET` | Download full forensic audit logs as CSV |
| `/reports/export/json`| `GET` | Download full forensic audit logs as JSON |

---

## 👨‍💻 Developer & License
Crafted for modern, intelligent metropolitan infrastructure defense. Licensed under the MIT License.
