"""
Comprehensive Automated Test Suite for TrafficCore
Tests web routes, authentication, APIs, Blockchain cryptographic integrity,
and AI anomaly detection.
"""

import unittest
import json
import os
import sys

# Add root directory to python path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import app, get_users, get_logs
from blockchain import Blockchain, Block, create_hash
from ai_module import ai_detector


class TrafficCoreTestCase(unittest.TestCase):

    def setUp(self):
        app.config["TESTING"] = True
        app.config["SECRET_KEY"] = "test-secret-key"
        self.client = app.test_client()

    # ----------------------------------------------------
    # 1. Web Page Route Tests
    # ----------------------------------------------------
    def test_home_page(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Traffic", res.data)
        self.assertIn(b"Predicting", res.data)

    def test_login_page_get(self):
        res = self.client.get("/login")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Sign In", res.data)

    def test_signup_page_get(self):
        res = self.client.get("/signup")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Create Account", res.data)

    def test_dashboard_page(self):
        res = self.client.get("/dashboard")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Security Operations Center", res.data)

    def test_map_page(self):
        res = self.client.get("/map")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"leaflet", res.data)

    def test_blockchain_page(self):
        res = self.client.get("/blockchain")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Cryptographic Audit Ledger", res.data)

    def test_reports_page(self):
        res = self.client.get("/reports")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Historical Telemetry", res.data)

    def test_user_page(self):
        res = self.client.get("/user")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Officer Profile", res.data)

    # ----------------------------------------------------
    # 2. Authentication Tests
    # ----------------------------------------------------
    def test_authentication_flow(self):
        # 1. Attempt login with bad credentials
        res = self.client.post("/login", data={
            "email": "admin@gmail.com",
            "password": "wrongpassword"
        }, follow_redirects=True)
        self.assertIn(b"Invalid email address or password", res.data)

        # 2. Login with correct default credentials
        res_login = self.client.post("/login", data={
            "email": "admin@gmail.com",
            "password": "1234"
        }, follow_redirects=True)
        self.assertEqual(res_login.status_code, 200)
        self.assertIn(b"Security Operations Center", res_login.data)

        # 3. Register a new user
        test_email = "analyst_test@trafficcore.io"
        res_signup = self.client.post("/signup", data={
            "name": "Test Officer",
            "email": test_email,
            "password": "securepass123"
        }, follow_redirects=True)
        self.assertEqual(res_signup.status_code, 200)
        self.assertIn(b"Security Operations Center", res_signup.data)

        # 4. Logout
        res_logout = self.client.get("/logout", follow_redirects=True)
        self.assertEqual(res_logout.status_code, 200)
        self.assertIn(b"You have been securely signed out", res_logout.data)

    # ----------------------------------------------------
    # 3. REST API Endpoint Tests
    # ----------------------------------------------------
    def test_api_alerts(self):
        res = self.client.get("/alerts")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIsInstance(data, list)
        self.assertGreater(len(data), 0)

    def test_api_stats(self):
        res = self.client.get("/api/stats")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("total_alerts", data)
        self.assertIn("high_risk", data)
        self.assertIn("blockchain_blocks", data)
        self.assertIn("active_sensors", data)

    def test_api_add_alert(self):
        alert_payload = {
            "device": "Traffic Signal A",
            "threat": "GPS Spoofing Attack",
            "risk": 91,
            "speed": 140.0,
            "volume": 20,
            "packet_rate": 300,
            "auth_failures": 5
        }
        res = self.client.post(
            "/api/alerts/add",
            data=json.dumps(alert_payload),
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 201)
        data = json.loads(res.data)
        self.assertEqual(data["status"], "success")
        self.assertIn("ai_severity", data["alert"])

    def test_api_map_nodes(self):
        res = self.client.get("/api/map/nodes")
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertIn("nodes", data)
        self.assertEqual(len(data["nodes"]), 5)

    def test_api_ai_predict(self):
        telemetry = {
            "speed": 135,
            "volume": 12,
            "packet_rate": 450,
            "auth_failures": 8,
            "risk": 95
        }
        res = self.client.post(
            "/api/ai/predict",
            data=json.dumps(telemetry),
            content_type="application/json"
        )
        self.assertEqual(res.status_code, 200)
        data = json.loads(res.data)
        self.assertTrue(data["is_anomaly"])
        self.assertEqual(data["severity"], "CRITICAL")
        self.assertIn("recommendation", data)

    def test_api_blockchain_operations(self):
        # 1. Get chain
        res = self.client.get("/api/blockchain")
        self.assertEqual(res.status_code, 200)
        chain_data = json.loads(res.data)
        self.assertGreaterEqual(chain_data["length"], 1)

        # 2. Mine pending
        res_mine = self.client.post("/api/blockchain/mine")
        self.assertEqual(res_mine.status_code, 200)

        # 3. Verify
        res_verify = self.client.get("/api/blockchain/verify")
        self.assertEqual(res_verify.status_code, 200)
        verify_data = json.loads(res_verify.data)
        self.assertTrue(verify_data["is_valid"])

    def test_report_exports(self):
        # CSV export
        res_csv = self.client.get("/reports/export/csv")
        self.assertEqual(res_csv.status_code, 200)
        self.assertIn("text/csv", res_csv.content_type)
        self.assertIn(b"Timestamp,Device ID", res_csv.data)

        # JSON export
        res_json = self.client.get("/reports/export/json")
        self.assertEqual(res_json.status_code, 200)
        self.assertIn("application/json", res_json.content_type)

    # ----------------------------------------------------
    # 4. Cryptographic Blockchain Unit Tests
    # ----------------------------------------------------
    def test_blockchain_cryptography(self):
        test_chain = Blockchain(storage_path="data/test_unit_bc.json", difficulty=1)
        self.assertEqual(len(test_chain.chain), 1)
        self.assertEqual(test_chain.chain[0].index, 0)

        # Add transaction and mine
        test_chain.add_transaction({"event": "Intrusion Detected", "risk": 99})
        mined_block = test_chain.mine()
        self.assertIsNotNone(mined_block)
        self.assertEqual(mined_block.index, 1)
        self.assertTrue(mined_block.hash.startswith("0"))

        # Verify integrity
        is_valid, msg = test_chain.is_chain_valid()
        self.assertTrue(is_valid)

        # Clean up
        if os.path.exists("data/test_unit_bc.json"):
            os.remove("data/test_unit_bc.json")

    # ----------------------------------------------------
    # 5. AI Anomaly Engine Unit Tests
    # ----------------------------------------------------
    def test_ai_anomaly_detector(self):
        # Normal traffic pattern
        normal_data = {"speed": 55, "volume": 40, "packet_rate": 60, "auth_failures": 0, "risk": 20}
        pred_norm = ai_detector.predict(normal_data)
        self.assertFalse(pred_norm["is_anomaly"])
        self.assertEqual(pred_norm["severity"], "LOW")

        # Attack pattern
        attack_data = {"speed": 140, "volume": 10, "packet_rate": 800, "auth_failures": 15, "risk": 98}
        pred_att = ai_detector.predict(attack_data)
        self.assertTrue(pred_att["is_anomaly"])
        self.assertIn(pred_att["severity"], ["HIGH", "CRITICAL"])


if __name__ == "__main__":
    unittest.main()
