"""
TrafficCore IoT Device Telemetry & Cyber Threat Simulator
Generates real-time IoT sensor telemetry and cyber attack simulations across city intersections.
Supports publishing to local MQTT broker and fallback local logging.
"""

import json
import random
import time
import os
import paho.mqtt.publish as publish

# City Infrastructure Nodes with realistic coordinates (centered around NYC grid)
DEVICES = [
    {
        "id": "SIG-A101",
        "name": "Traffic Signal A",
        "intersection": "5th Ave & 42nd St",
        "type": "TRAFFIC_LIGHT",
        "lat": 40.7527,
        "lng": -73.9818
    },
    {
        "id": "SEN-B204",
        "name": "Sensor B",
        "intersection": "FDR Drive & E 34th St",
        "type": "FLOW_SENSOR",
        "lat": 40.7420,
        "lng": -73.9710
    },
    {
        "id": "CAM-C309",
        "name": "Camera C",
        "intersection": "Times Square Crossing",
        "type": "SURVEILLANCE_CAMERA",
        "lat": 40.7580,
        "lng": -73.9855
    },
    {
        "id": "RAD-D412",
        "name": "Radar D",
        "intersection": "West Side Highway & 14th St",
        "type": "SPEED_RADAR",
        "lat": 40.7410,
        "lng": -74.0090
    },
    {
        "id": "SIG-E515",
        "name": "Signal E",
        "intersection": "Brooklyn Bridge Approach",
        "type": "TRAFFIC_LIGHT",
        "lat": 40.7128,
        "lng": -74.0060
    }
]

THREAT_SCENARIOS = [
    {
        "threat": "Spoofing Attempt",
        "type": "SPOOFING",
        "risk_range": (75, 95),
        "speed_factor": 1.8,
        "auth_fail_range": (3, 7)
    },
    {
        "threat": "Botnet DDoS Activity",
        "type": "BOTNET",
        "risk_range": (80, 98),
        "packet_rate_range": (450, 950),
        "auth_fail_range": (4, 12)
    },
    {
        "threat": "Malware Injection",
        "type": "MALWARE",
        "risk_range": (85, 99),
        "auth_fail_range": (6, 15)
    },
    {
        "threat": "Repeated Authentication Failure",
        "type": "AUTH_FAILURE",
        "risk_range": (60, 85),
        "auth_fail_range": (8, 20)
    },
    {
        "threat": "Sensor Tampering",
        "type": "TAMPERING",
        "risk_range": (65, 90),
        "speed_factor": 0.0,
        "auth_fail_range": (2, 5)
    },
    {
        "threat": "Normal Flow Telemetry",
        "type": "NORMAL",
        "risk_range": (5, 30),
        "auth_fail_range": (0, 1)
    }
]

LOG_FILE = "data/logs.json"


def generate_iot_telemetry() -> dict:
    """Generates a comprehensive multi-variable IoT traffic telemetry payload."""
    device_info = random.choice(DEVICES)
    # 70% normal telemetry, 30% attack scenario for realistic simulation balance
    scenario = random.choices(
        THREAT_SCENARIOS,
        weights=[0.12, 0.12, 0.10, 0.14, 0.10, 0.42]
    )[0]

    risk = random.randint(*scenario["risk_range"])
    auth_fail = random.randint(*scenario.get("auth_fail_range", (0, 2)))
    
    # Speed and volume dynamics
    base_speed = random.uniform(35.0, 68.0)
    if "speed_factor" in scenario:
        speed = round(base_speed * scenario["speed_factor"], 1)
    else:
        speed = round(base_speed, 1)

    volume = random.randint(15, 65)
    
    # Packet rate dynamics
    if "packet_rate_range" in scenario:
        packet_rate = random.randint(*scenario["packet_rate_range"])
    else:
        packet_rate = random.randint(40, 110)

    now = time.time()

    return {
        "device_id": device_info["id"],
        "device": device_info["name"],
        "intersection": device_info["intersection"],
        "device_type": device_info["type"],
        "location": {
            "lat": device_info["lat"],
            "lng": device_info["lng"]
        },
        "speed": speed,
        "volume": volume,
        "packet_rate": packet_rate,
        "auth_failures": auth_fail,
        "threat": scenario["threat"],
        "threat_type": scenario["type"],
        "risk": risk,
        "timestamp": now,
        "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
    }


def record_alert_locally(log: dict):
    """Safely appends telemetry/alert to data/logs.json."""
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    logs = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r") as f:
                logs = json.load(f)
        except Exception:
            logs = []
    
    logs.append(log)
    logs = logs[-50:]  # Retain latest 50 alerts
    with open(LOG_FILE, "w") as f:
        json.dump(logs, f, indent=4)


def simulate_step(hostname: str = "127.0.0.1", port: int = 1883, topic: str = "traffic/logs") -> dict:
    """Generates one telemetry event, attempts MQTT publishing, and always persists."""
    log = generate_iot_telemetry()
    mqtt_success = False

    try:
        publish.single(
            topic,
            json.dumps(log),
            hostname=hostname,
            port=port
        )
        mqtt_success = True
    except Exception:
        mqtt_success = False

    # Also record locally so system functions seamlessly even without MQTT
    record_alert_locally(log)
    log["mqtt_published"] = mqtt_success
    return log


def run_simulator_loop(interval_sec: float = 3.0, hostname: str = "127.0.0.1"):
    """Continuous simulator loop for standalone execution."""
    print("=== TrafficCore IoT Simulator Started ===")
    print(f"Target MQTT Broker: {hostname}:1883 | Interval: {interval_sec}s")
    while True:
        try:
            log = simulate_step(hostname=hostname)
            status = "MQTT -> OK" if log.get("mqtt_published") else "LOCAL QUEUE"
            print(f"[{log['timestamp_str']}] [{status}] {log['device']} | Threat: {log['threat']} | Risk: {log['risk']}")
            time.sleep(interval_sec)
        except KeyboardInterrupt:
            print("\nIoT Simulator stopped by user.")
            break
        except Exception as e:
            print(f"Simulator error: {e}")
            time.sleep(interval_sec)


if __name__ == "__main__":
    run_simulator_loop(interval_sec=3.0)