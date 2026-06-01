import paho.mqtt.client as mqtt
import json
import os

broker = "localhost"
topic = "traffic/logs"

LOG_FILE = "data/logs.json"

# Create logs.json if it doesn't exist
if not os.path.exists(LOG_FILE):

    with open(LOG_FILE, "w") as file:
        json.dump([], file)

def on_message(client, userdata, message):

    data = message.payload.decode()

    print("Received:", data)

    try:

        alert = json.loads(data)

        # Read existing logs
        with open(LOG_FILE, "r") as file:
            logs = json.load(file)

        # Add new alert
        logs.append(alert)

        # Keep only latest 20 alerts
        logs = logs[-20:]

        # Save back to logs.json
        with open(LOG_FILE, "w") as file:
            json.dump(logs, file, indent=4)

        print("Saved to logs.json")

    except Exception as e:

        print("Error:", e)

client = mqtt.Client()

client.on_message = on_message

client.connect(broker)

client.subscribe(topic)

print("Listening for MQTT messages...")

client.loop_forever()