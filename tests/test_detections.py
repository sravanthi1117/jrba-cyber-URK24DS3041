
import detections
from datetime import datetime, timedelta


def test_evaluate():
    result = detections.evaluate(["a", "b"], ["b", "c"])

    assert result["tp"] == 1
    assert result["fp"] == 1
    assert result["fn"] == 1
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5


def test_attack_path_detection():
    assert detections.is_attack_path("/../../etc/passwd")
    assert detections.is_attack_path("/.env")
    assert detections.is_attack_path("/wp-admin")
    assert not detections.is_attack_path("/home/about")


def test_max_in_window():
    start = datetime(2026, 1, 1)

    timestamps = [
        start + timedelta(seconds=x)
        for x in [0, 60, 120, 180, 240, 600]
    ]

    assert detections.max_in_window(timestamps, 300) == 5

def test_brute_force_detection():
    auth = detections.triage.load_auth()

    alerts = detections.detect_bruteforce(auth, threshold=10)

    detected_ips = {alert["ip"] for alert in alerts}

    assert "198.51.100.9" in detected_ips
    assert "203.0.113.45" in detected_ips
    assert len(alerts) == 2


def test_password_spray_detection():
    auth = detections.triage.load_auth()

    alerts = detections.detect_password_spray(auth)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "198.51.100.23"


def test_new_account_detection():
    auth = detections.triage.load_auth()

    alerts = detections.detect_new_account(auth)

    assert len(alerts) == 1
    assert alerts[0]["user"] == "support"


def test_web_attack_detection():
    web = detections.triage.load_access()

    alerts = detections.detect_web_attacks(web)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "203.0.113.77"
