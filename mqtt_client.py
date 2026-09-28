"""
TrafficCore MQTT Subscriber & Processing Engine
Subscribes to incoming IoT traffic telemetry, runs AI threat analysis,
and records alerts to the Blockchain audit ledger and persistent storage.
"""

import paho.mqtt.client as mqtt
import json
import os
import time

try:
    from ai_module import ai_detector
    from blockchain import blockchain
except ImportError:
    import sys
    sys.path.append(os.path.dirname(__file__))
    from ai_module import ai_detector
    from blockchain import blockchain

BROKER = "127.0.0.1"
PORT = 1883
TOPIC = "traffic/logs"
LOG_FILE = "data/logs.json"


def init_storage():
    """Initializes data directories and files if missing."""
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w") as f:
            json.dump([], f)


def process_incoming_alert(raw_payload: str) -> dict | None:
    """Processes incoming telemetry, runs AI evaluation, and adds to blockchain."""
    try:
        data = json.loads(raw_payload) if isinstance(raw_payload, str) else raw_payload
        
        # Enrich alert with AI Anomaly Detection
        enriched_alert = ai_detector.evaluate_alert(data)
        
        # Read existing logs
        logs = []
        if os.path.exists(LOG_FILE):
            try:
                with open(LOG_FILE, "r") as f:
                    logs = json.load(f)
            except Exception:
                logs = []

        logs.append(enriched_alert)
        logs = logs[-50:]  # Keep latest 50 records

        with open(LOG_FILE, "w") as f:
            json.dump(logs, f, indent=4)

        # Add to Blockchain audit trail
        blockchain.add_transaction(enriched_alert)
        
        # Auto-mine if 4+ unconfirmed transactions or critical risk
        if len(blockchain.unconfirmed_transactions) >= 4 or enriched_alert.get("risk", 0) >= 85:
            mined = blockchain.mine()
            if mined:
                print(f"[BLOCKCHAIN] Mined Block #{mined.index} | Hash: {mined.hash[:16]}... | Txs: {len(mined.transactions)}")

        return enriched_alert

    except Exception as e:
        print(f"[MQTT ERROR] Failed to process payload: {e}")
        return None


def on_connect(client, userdata, flags, rc, properties=None):
    if rc == 0:
        print(f"[MQTT] Connected successfully to broker {BROKER}:{PORT}")
        client.subscribe(TOPIC)
        print(f"[MQTT] Subscribed to topic: '{TOPIC}'")
    else:
        print(f"[MQTT] Connection failed with code {rc}")


def on_message(client, userdata, message):
    try:
        payload = message.payload.decode('utf-8')
        print(f"[MQTT RX] {payload[:80]}...")
        enriched = process_incoming_alert(payload)
        if enriched:
            print(f"[AI SIEM] Device: {enriched.get('device')} | Severity: {enriched.get('ai_severity')} | Anomaly: {enriched.get('ai_anomaly')}")
    except Exception as e:
        print(f"[MQTT] on_message error: {e}")


def create_mqtt_client():
    """Creates a configured MQTT client supporting both paho-mqtt v1 and v2."""
    if hasattr(mqtt, "CallbackAPIVersion"):
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
    else:
        client = mqtt.Client()

    client.on_connect = on_connect
    client.on_message = on_message
    return client


def start_client(broker=BROKER, port=PORT):
    init_storage()
    client = create_mqtt_client()
    print(f"Connecting to MQTT broker at {broker}:{port}...")
    try:
        client.connect(broker, port, keepalive=60)
        print("Listening for MQTT messages...")
        client.loop_forever()
    except Exception as e:
        print(f"MQTT Broker connection failed: {e}")
        print("Tip: Start mosquitto broker or use the built-in background simulator.")


if __name__ == "__main__":
    start_client()