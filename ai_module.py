"""
TrafficCore AI Module
Intelligent Machine Learning Anomaly Detection for Smart Traffic IoT Infrastructure.
Uses Scikit-Learn IsolationForest combined with heuristic risk scoring.
"""

from sklearn.ensemble import IsolationForest
import numpy as np
import random

# Retain original variables for backwards compatibility
data = np.array([[50], [60], [55], [90], [95]])
model = IsolationForest(contamination=0.2, random_state=42, n_jobs=1)
model.fit(data)
test = [[98]]
prediction = model.predict(test)


class TrafficAnomalyDetector:
    """
    Multi-dimensional Anomaly Detection Engine for Smart Traffic IoT sensors,
    signals, and surveillance cameras.
    
    Feature vector:
      1. vehicle_speed (km/h)      - Normal: 30 - 80 km/h
      2. traffic_volume (cars/min)  - Normal: 15 - 65 cars/min
      3. packet_rate (req/sec)      - Normal: 20 - 100 pps
      4. auth_failures (count)      - Normal: 0 - 2
      5. raw_risk_input (0 - 100)   - Normal: 0 - 50
    """

    FEATURE_NAMES = [
        "vehicle_speed",
        "traffic_volume",
        "packet_rate",
        "auth_failures",
        "risk_score"
    ]

    def __init__(self, contamination: float = 0.15):
        self.contamination = contamination
        self.detector = IsolationForest(
            n_estimators=15,
            contamination=contamination,
            random_state=42,
            n_jobs=1
        )
        self.is_trained = False
        self._train_baseline_model()

    def _generate_synthetic_training_data(self, n_normal: int = 120, n_anomaly: int = 25) -> np.ndarray:
        """Generates realistic normal and attack telemetry to train the detector."""
        np.random.seed(42)

        # Normal city traffic patterns
        normal_speed = np.random.normal(55, 10, (n_normal, 1))          # 40-70 km/h
        normal_volume = np.random.normal(40, 12, (n_normal, 1))         # 25-55 cars/min
        normal_packets = np.random.normal(60, 15, (n_normal, 1))        # 40-80 pps
        normal_auth_fail = np.random.poisson(0.3, (n_normal, 1))        # 0-1 failures
        normal_risk = np.random.normal(25, 10, (n_normal, 1))           # 10-40 risk

        normal_data = np.hstack([
            np.clip(normal_speed, 10, 120),
            np.clip(normal_volume, 5, 100),
            np.clip(normal_packets, 10, 150),
            np.clip(normal_auth_fail, 0, 5),
            np.clip(normal_risk, 0, 50)
        ])

        # Attack patterns (DDoS flood, sensor jamming, spoofing, malware C2)
        # 1. DDoS flood: massive packet rate, high risk
        ddos_speed = np.random.normal(50, 15, (n_anomaly // 3, 1))
        ddos_volume = np.random.normal(40, 15, (n_anomaly // 3, 1))
        ddos_packets = np.random.normal(850, 150, (n_anomaly // 3, 1))  # 700+ pps
        ddos_auth_fail = np.random.normal(12, 4, (n_anomaly // 3, 1))
        ddos_risk = np.random.normal(90, 5, (n_anomaly // 3, 1))

        # 2. Sensor spoofing / Jamming: zero speed or frozen reading
        spoof_speed = np.random.choice([0, 140], (n_anomaly // 3, 1))
        spoof_volume = np.random.choice([0, 180], (n_anomaly // 3, 1))
        spoof_packets = np.random.normal(120, 30, (n_anomaly // 3, 1))
        spoof_auth_fail = np.random.normal(8, 2, (n_anomaly // 3, 1))
        spoof_risk = np.random.normal(85, 7, (n_anomaly // 3, 1))

        # 3. Malware / Exploit: intense auth failure, high risk
        malware_speed = np.random.normal(45, 10, (n_anomaly - 2 * (n_anomaly // 3), 1))
        malware_volume = np.random.normal(35, 10, (n_anomaly - 2 * (n_anomaly // 3), 1))
        malware_packets = np.random.normal(240, 50, (n_anomaly - 2 * (n_anomaly // 3), 1))
        malware_auth_fail = np.random.normal(25, 5, (n_anomaly - 2 * (n_anomaly // 3), 1))
        malware_risk = np.random.normal(95, 3, (n_anomaly - 2 * (n_anomaly // 3), 1))

        attack_data = np.vstack([
            np.hstack([ddos_speed, ddos_volume, ddos_packets, ddos_auth_fail, ddos_risk]),
            np.hstack([spoof_speed, spoof_volume, spoof_packets, spoof_auth_fail, spoof_risk]),
            np.hstack([malware_speed, malware_volume, malware_packets, malware_auth_fail, malware_risk])
        ])

        return np.vstack([normal_data, attack_data])

    def _train_baseline_model(self):
        """Fits the Isolation Forest on traffic baseline data."""
        dataset = self._generate_synthetic_training_data()
        self.detector.fit(dataset)
        self.is_trained = True

    def extract_features(self, payload: dict) -> list[float]:
        """Maps an incoming dictionary into the expected 5-feature array."""
        speed = float(payload.get("speed", payload.get("vehicle_speed", 55.0)))
        volume = float(payload.get("volume", payload.get("traffic_volume", 40.0)))
        packet_rate = float(payload.get("packet_rate", payload.get("packets_per_sec", 60.0)))
        auth_failures = float(payload.get("auth_failures", payload.get("failed_logins", 0.0)))
        risk = float(payload.get("risk", payload.get("risk_score", 50.0)))
        return [speed, volume, packet_rate, auth_failures, risk]

    def predict(self, payload: dict) -> dict:
        """
        Runs ML anomaly inference and produces security intelligence assessment.
        """
        features = self.extract_features(payload)
        arr = np.array([features])

        # IsolationForest: 1 for inlier (normal), -1 for outlier (anomaly)
        pred_label = self.detector.predict(arr)[0]
        # decision_function: lower means more anomalous (negative for anomalies)
        raw_score = self.detector.decision_function(arr)[0]

        is_anomaly = bool(pred_label == -1 or features[4] >= 75 or features[3] >= 5 or features[2] >= 300)
        
        # Normalize anomaly confidence between 0.0 and 1.0 (higher = higher threat)
        # Typical raw_score ranges from -0.3 to +0.25
        normalized_risk = float(np.clip(1.0 - (raw_score + 0.3) / 0.55, 0.0, 1.0) * 100)
        if features[4] > normalized_risk:
            confidence_score = round(float(features[4]), 1)
        else:
            confidence_score = round(normalized_risk, 1)

        # Categorize threat severity
        if confidence_score >= 80 or features[4] >= 80:
            severity = "CRITICAL"
            color = "#ef4444"
        elif confidence_score >= 60 or features[4] >= 60:
            severity = "HIGH"
            color = "#f97316"
        elif confidence_score >= 40:
            severity = "MEDIUM"
            color = "#eab308"
        else:
            severity = "LOW"
            color = "#22c55e"

        # Actionable recommendations based on threat signature
        recommendation = self._generate_recommendation(payload, features, severity)

        return {
            "is_anomaly": is_anomaly,
            "prediction_label": "ANOMALY" if is_anomaly else "NORMAL",
            "anomaly_score": round(float(-raw_score), 4),
            "threat_risk_score": confidence_score,
            "severity": severity,
            "severity_color": color,
            "features_analyzed": {
                "vehicle_speed": features[0],
                "traffic_volume": features[1],
                "packet_rate": features[2],
                "auth_failures": features[3],
                "reported_risk": features[4]
            },
            "recommendation": recommendation
        }

    def _generate_recommendation(self, payload: dict, features: list[float], severity: str) -> str:
        threat_name = str(payload.get("threat", "")).lower()
        if "spoof" in threat_name or features[0] > 120 or features[0] == 0:
            return "Isolate signal controller. Re-synchronize cryptographic GPS epoch timestamps."
        elif "botnet" in threat_name or "ddos" in threat_name or features[2] > 250:
            return "Apply perimeter rate-limiting (QoS) on IoT gateway. Block abusive IP CIDR subnet."
        elif "malware" in threat_name:
            return "Trigger remote firmware signature verification. Quarantine device node immediately."
        elif "auth" in threat_name or features[3] >= 3:
            return "Enforce temporary lockout. Rotate MQTT mTLS device certificates."
        elif severity in ("CRITICAL", "HIGH"):
            return "Elevate to Level 2 SIEM incident response. Dispatch road safety fallback protocols."
        return "Normal operating parameters. Continue continuous telemetry surveillance."

    def evaluate_alert(self, alert: dict) -> dict:
        """Enriches an alert dictionary with AI diagnostics."""
        result = self.predict(alert)
        enriched = dict(alert)
        enriched["ai_anomaly"] = result["is_anomaly"]
        enriched["ai_severity"] = result["severity"]
        enriched["ai_severity_color"] = result["severity_color"]
        enriched["ai_recommendation"] = result["recommendation"]
        enriched["ai_score"] = result["anomaly_score"]
        return enriched


# Global singleton instance for easy import
ai_detector = TrafficAnomalyDetector()

if __name__ == "__main__":
    print(f"Legacy model predict output: {prediction}")
    print("\n--- Advanced Traffic AI Anomaly Detector Test ---")
    
    normal_case = {"speed": 52, "volume": 42, "packet_rate": 65, "auth_failures": 0, "risk": 20}
    res_norm = ai_detector.predict(normal_case)
    print("Normal Telemetry Test:", res_norm["prediction_label"], f"(Score: {res_norm['threat_risk_score']}%)")

    attack_case = {"device": "Signal A", "threat": "Spoofing", "speed": 135, "volume": 10, "packet_rate": 350, "auth_failures": 6, "risk": 92}
    res_att = ai_detector.predict(attack_case)
    print("Attack Telemetry Test:", res_att["prediction_label"], f"Severity: {res_att['severity']} (Risk: {res_att['threat_risk_score']}%)")
    print("Action Recommendation:", res_att["recommendation"])