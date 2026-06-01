import paho.mqtt.publish as publish
import json
import random
import time

devices = ["Signal A", "Sensor B", "Camera C"]

threats = [
    "Spoofing",
    "Botnet",
    "Malware",
    "Authentication Failure"
]

while True:

    log = {
        "device": random.choice(devices),
        "threat": random.choice(threats),
        "risk": random.randint(50, 100)
    }

    publish.single(
        "traffic/logs",
        json.dumps(log),
        hostname="localhost"
    )

    print(log)

    time.sleep(3)