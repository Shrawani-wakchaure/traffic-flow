"""
TrafficCore - Smart Traffic IoT Security System
Integrated Flask Application with AI Threat Detection, Cryptographic Blockchain Ledger,
Live SIEM Dashboard, Real-time Map, and Historical Audit Reports.
"""

from flask import Flask, render_template, request, redirect, url_for, jsonify, session, flash, Response
from werkzeug.security import generate_password_hash, check_password_hash
import json
import os
import time
import threading
import csv
import io

from ai_module import ai_detector
from blockchain import blockchain
from iot_simulator import DEVICES, generate_iot_telemetry, simulate_step

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "trafficcore-super-secret-security-key-2026")

USERS_FILE = "data/users.json"
LOG_FILE = "data/logs.json"

# ==========================================
# User Database & Authentication Management
# ==========================================
def init_users_db():
    os.makedirs(os.path.dirname(USERS_FILE), exist_ok=True)
    if not os.path.exists(USERS_FILE):
        default_users = {
            "admin@gmail.com": {
                "name": "Security Administrator",
                "password_hash": generate_password_hash("1234"),
                "role": "Lead Security Officer",
                "created_at": time.strftime("%Y-%m-%d %H:%M:%S")
            }
        }
        with open(USERS_FILE, "w") as f:
            json.dump(default_users, f, indent=4)

def get_users():
    init_users_db()
    try:
        with open(USERS_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return {}

def save_users(users_dict):
    with open(USERS_FILE, "w") as f:
        json.dump(users_dict, f, indent=4)

# ==========================================
# Alert Logs Management
# ==========================================
def init_logs_db():
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    if not os.path.exists(LOG_FILE) or os.path.getsize(LOG_FILE) == 0:
        seed_alerts = [
            {
                "device_id": "SIG-A101",
                "device": "Traffic Signal A",
                "intersection": "5th Ave & 42nd St",
                "threat": "Spoofing Attempt",
                "threat_type": "SPOOFING",
                "risk": 85,
                "speed": 128.5,
                "volume": 35,
                "packet_rate": 180,
                "auth_failures": 4,
                "timestamp": time.time() - 360,
                "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 360))
            },
            {
                "device_id": "SEN-B204",
                "device": "Sensor B",
                "intersection": "FDR Drive & E 34th St",
                "threat": "Repeated Authentication Failure",
                "threat_type": "AUTH_FAILURE",
                "risk": 65,
                "speed": 55.0,
                "volume": 48,
                "packet_rate": 85,
                "auth_failures": 8,
                "timestamp": time.time() - 240,
                "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 240))
            },
            {
                "device_id": "CAM-C309",
                "device": "Camera C",
                "intersection": "Times Square Crossing",
                "threat": "Malware Activity",
                "threat_type": "MALWARE",
                "risk": 92,
                "speed": 42.0,
                "volume": 22,
                "packet_rate": 320,
                "auth_failures": 12,
                "timestamp": time.time() - 120,
                "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 120))
            }
        ]
        # Enrich initial alerts with AI diagnostics and seed blockchain
        enriched_seeds = []
        for alert in seed_alerts:
            enriched = ai_detector.evaluate_alert(alert)
            blockchain.add_transaction(enriched)
            enriched_seeds.append(enriched)
        
        blockchain.mine()
        with open(LOG_FILE, "w") as f:
            json.dump(enriched_seeds, f, indent=4)

def get_logs():
    init_logs_db()
    try:
        with open(LOG_FILE, "r") as f:
            return json.load(f)
    except Exception:
        return []

def record_alert(alert_dict):
    """Enriches alert with AI, updates logs, and records to blockchain."""
    enriched = ai_detector.evaluate_alert(alert_dict)
    
    logs = get_logs()
    logs.append(enriched)
    logs = logs[-50:]  # Retain latest 50 records
    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=4)

    blockchain.add_transaction(enriched)
    if len(blockchain.unconfirmed_transactions) >= 4 or enriched.get("risk", 0) >= 80:
        blockchain.mine()

    return enriched

# ==========================================
# Background IoT Telemetry Engine
# ==========================================
simulator_active = True
simulator_lock = threading.Lock()

def background_iot_worker():
    """Continuously generates simulated traffic telemetry events."""
    global simulator_active
    while True:
        try:
            if simulator_active:
                event = simulate_step()
                record_alert(event)
        except Exception as e:
            print(f"[BACKGROUND WORKER ERROR] {e}")
        time.sleep(4.0)

# Start background simulation thread on application boot
worker_thread = threading.Thread(target=background_iot_worker, daemon=True)
worker_thread.start()

# ==========================================
# Web Page Routes
# ==========================================
@app.route('/')
def home():
    return render_template('index1.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        if 'user' in session:
            return redirect(url_for('dashboard'))
        return render_template('login.html')

    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    users = get_users()
    if email in users and check_password_hash(users[email]["password_hash"], password):
        session['user'] = email
        session['user_name'] = users[email].get("name", "User")
        session['user_role'] = users[email].get("role", "Security Analyst")
        flash("Authentication successful! Welcome to TrafficCore SOC.", "success")
        return redirect(url_for('dashboard'))

    flash("Invalid email address or password. Please try again.", "error")
    return render_template('login.html', error="Invalid Email or Password")

@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'GET':
        return render_template('signup.html')

    name = request.form.get('name', '').strip()
    email = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')

    if not email or not password:
        flash("Email and password are required.", "error")
        return render_template('signup.html', error="All fields are required")

    users = get_users()
    if email in users:
        flash("An account with this email already exists. Please login.", "warning")
        return redirect(url_for('login'))

    users[email] = {
        "name": name or email.split('@')[0].capitalize(),
        "password_hash": generate_password_hash(password),
        "role": "Security Analyst",
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S")
    }
    save_users(users)

    session['user'] = email
    session['user_name'] = users[email]["name"]
    session['user_role'] = users[email]["role"]
    flash("Account successfully registered! Logged in.", "success")
    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    session.clear()
    flash("You have been securely signed out.", "info")
    return redirect(url_for('login'))

@app.route('/dashboard')
def dashboard():
    user_info = {
        "name": session.get('user_name', 'Security Officer'),
        "email": session.get('user', 'admin@trafficcore.io'),
        "role": session.get('user_role', 'Administrator')
    }
    return render_template('index.html', user=user_info)

@app.route('/user', methods=['GET', 'POST'])
def user():
    users = get_users()
    current_email = session.get('user', 'admin@gmail.com')
    current_user_data = users.get(current_email, {
        "name": "Security Administrator",
        "role": "Lead Security Officer",
        "created_at": "2026-01-15 09:00:00"
    })

    if request.method == 'POST':
        new_name = request.form.get('name', '').strip()
        new_role = request.form.get('role', '').strip()
        new_password = request.form.get('password', '').strip()

        if current_email in users:
            if new_name:
                users[current_email]["name"] = new_name
                session['user_name'] = new_name
            if new_role:
                users[current_email]["role"] = new_role
                session['user_role'] = new_role
            if new_password:
                users[current_email]["password_hash"] = generate_password_hash(new_password)
            save_users(users)
            flash("Profile settings updated successfully!", "success")
        return redirect(url_for('user'))

    return render_template('user.html', user=current_user_data, email=current_email)

@app.route('/reports')
def reports():
    return render_template('reports.html')

@app.route('/map')
def map_page():
    return render_template('map.html')

@app.route('/blockchain')
def blockchain_page():
    return render_template('blockchain.html')

# ==========================================
# REST API Endpoints
# ==========================================
@app.route('/alerts', methods=['GET'])
def alerts():
    """Returns the latest alerts."""
    data = get_logs()
    return jsonify(data)

@app.route('/api/stats', methods=['GET'])
def api_stats():
    """Aggregated statistics for SIEM SOC Dashboard."""
    logs = get_logs()
    total_alerts = len(logs)
    high_risk_count = sum(1 for a in logs if a.get('risk', 0) > 80)
    critical_count = sum(1 for a in logs if a.get('ai_severity') == 'CRITICAL' or a.get('risk', 0) >= 85)
    anomalies = sum(1 for a in logs if a.get('ai_anomaly', False))
    anomaly_rate = round((anomalies / total_alerts * 100), 1) if total_alerts > 0 else 0.0

    avg_speed = round(sum(a.get('speed', 50.0) for a in logs) / total_alerts, 1) if total_alerts > 0 else 52.4
    total_volume = sum(a.get('volume', 35) for a in logs)

    chain_valid, chain_msg = blockchain.is_chain_valid()

    return jsonify({
        "total_alerts": total_alerts,
        "high_risk": high_risk_count,
        "critical_count": critical_count,
        "anomaly_rate": anomaly_rate,
        "active_sensors": len(DEVICES),
        "avg_speed": avg_speed,
        "total_volume": total_volume,
        "blockchain_blocks": len(blockchain.chain),
        "blockchain_valid": chain_valid,
        "blockchain_message": chain_msg,
        "unconfirmed_txs": len(blockchain.unconfirmed_transactions),
        "simulator_active": simulator_active
    })

@app.route('/api/alerts/add', methods=['POST'])
def add_alert():
    """API endpoint to manually ingest or test custom alert telemetry."""
    payload = request.get_json() or request.form.to_dict()
    if not payload:
        return jsonify({"error": "No alert payload provided"}), 400

    enriched = record_alert(payload)
    return jsonify({
        "status": "success",
        "message": "Alert processed, AI evaluated, and anchored in Blockchain",
        "alert": enriched
    }), 201

@app.route('/api/ai/predict', methods=['POST'])
def ai_predict():
    """Evaluates telemetry with the Machine Learning Anomaly Detector."""
    payload = request.get_json() or {}
    evaluation = ai_detector.predict(payload)
    return jsonify(evaluation)

@app.route('/api/blockchain', methods=['GET'])
def get_blockchain():
    """Returns the full blockchain ledger and verification status."""
    return jsonify(blockchain.to_dict())

@app.route('/api/blockchain/mine', methods=['POST'])
def mine_blockchain():
    """Forces mining of any pending unconfirmed alert transactions."""
    new_block = blockchain.mine()
    if new_block:
        return jsonify({
            "status": "mined",
            "message": f"Block #{new_block.index} successfully mined!",
            "block": new_block.to_dict()
        })
    return jsonify({
        "status": "idle",
        "message": "No pending transactions to mine, or chain is already synchronized."
    })

@app.route('/api/blockchain/verify', methods=['GET'])
def verify_blockchain():
    """Cryptographically validates all blocks and transaction hashes."""
    is_valid, message = blockchain.is_chain_valid()
    return jsonify({
        "is_valid": is_valid,
        "message": message,
        "block_count": len(blockchain.chain)
    })

@app.route('/api/blockchain/tamper', methods=['POST'])
def tamper_blockchain():
    """Educational demonstration: simulates a malicious tampering attempt on Block #1."""
    if len(blockchain.chain) > 1:
        blockchain.tamper_block_for_demo(1, "TAMPERED: Attacker modified log to hide intrusion")
        return jsonify({
            "status": "tampered",
            "message": "Block #1 transactions altered! Run verification to observe cryptographic detection."
        })
    return jsonify({"error": "Need at least 2 blocks to demonstrate tampering. Generate more alerts first."}), 400

@app.route('/api/blockchain/restore', methods=['POST'])
def restore_blockchain():
    """Restores the blockchain to a valid state."""
    # Re-compute block 1 hash or rebuild
    if len(blockchain.chain) > 1:
        blockchain.chain[1].transactions = [
            {"device": "Traffic Signal A", "threat": "Spoofing Attempt", "risk": 85, "restored": True}
        ]
        blockchain.chain[1].hash = blockchain.proof_of_work(blockchain.chain[1])
        blockchain.save_to_file()
    return jsonify({"status": "restored", "message": "Blockchain integrity restored."})

@app.route('/api/map/nodes', methods=['GET'])
def map_nodes():
    """Returns the real-time status and coordinates of all city traffic sensors."""
    logs = get_logs()
    nodes = []
    
    # Map latest alert status to each device
    latest_by_id = {}
    for alert in reversed(logs):
        dev_id = alert.get("device_id")
        if dev_id and dev_id not in latest_by_id:
            latest_by_id[dev_id] = alert

    for dev in DEVICES:
        last_alert = latest_by_id.get(dev["id"], {})
        risk = last_alert.get("risk", 25)
        threat = last_alert.get("threat", "Normal Operation")
        speed = last_alert.get("speed", 52.0)
        volume = last_alert.get("volume", 38)
        
        if risk >= 80:
            status = "CRITICAL"
            color = "#ff4757"
        elif risk >= 60:
            status = "WARNING"
            color = "#ffa502"
        else:
            status = "NORMAL"
            color = "#2ed573"

        nodes.append({
            "id": dev["id"],
            "name": dev["name"],
            "type": dev["type"],
            "intersection": dev["intersection"],
            "lat": dev["lat"],
            "lng": dev["lng"],
            "status": status,
            "status_color": color,
            "risk": risk,
            "threat": threat,
            "speed": speed,
            "volume": volume,
            "last_updated": last_alert.get("timestamp_str", "Just now")
        })

    return jsonify({"nodes": nodes})

@app.route('/api/simulator/toggle', methods=['POST'])
def toggle_simulator():
    """Starts or pauses the background IoT telemetry simulator."""
    global simulator_active
    simulator_active = not simulator_active
    return jsonify({
        "simulator_active": simulator_active,
        "message": f"Simulation {'resumed' if simulator_active else 'paused'}."
    })

# ==========================================
# Report Exports (CSV & JSON)
# ==========================================
@app.route('/reports/export/<export_format>')
def export_reports(export_format):
    logs = get_logs()
    
    if export_format.lower() == 'csv':
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "Timestamp", "Device ID", "Device Name", "Intersection",
            "Threat", "Risk Score", "AI Anomaly", "AI Severity",
            "Speed (km/h)", "Volume (vpm)", "Recommended Action"
        ])
        for a in logs:
            writer.writerow([
                a.get("timestamp_str", ""),
                a.get("device_id", ""),
                a.get("device", ""),
                a.get("intersection", ""),
                a.get("threat", ""),
                a.get("risk", ""),
                a.get("ai_anomaly", ""),
                a.get("ai_severity", ""),
                a.get("speed", ""),
                a.get("volume", ""),
                a.get("ai_recommendation", "")
            ])
        
        csv_data = output.getvalue()
        return Response(
            csv_data,
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment;filename=trafficcore_audit_{int(time.time())}.csv"}
        )

    elif export_format.lower() == 'json':
        return Response(
            json.dumps(logs, indent=4),
            mimetype="application/json",
            headers={"Content-Disposition": f"attachment;filename=trafficcore_audit_{int(time.time())}.json"}
        )

    return jsonify({"error": "Unsupported export format. Use 'csv' or 'json'."}), 400


if __name__ == "__main__":
    init_users_db()
    init_logs_db()
    port = int(os.environ.get("PORT", 5001))
    print("==================================================")
    print("TrafficCore Smart Traffic IoT Security System")
    print(f"Server running locally at: http://127.0.0.1:{port}")
    print("Default Login: admin@gmail.com / 1234")
    print("==================================================")
    app.run(host="0.0.0.0", port=port, debug=True, use_reloader=False)