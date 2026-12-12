
from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote
import csv
import os

import triage


# MITRE ATT&CK rule mapping
RULES = {
    "SSH_BRUTE_FORCE": ("T1110.001", "high"),
    "SSH_PASSWORD_SPRAY": ("T1110.003", "medium"),
    "LOGIN_AFTER_BRUTE_FORCE": ("T1078", "critical"),
    "NEW_LOCAL_ACCOUNT": ("T1136.001", "high"),
    "WEB_CREDENTIAL_STUFFING": ("T1110.004", "high"),
    "WEB_ATTACK_PATTERN": ("T1190", "high"),
}

WEB_PATTERNS = [
    "../",
    "/etc/passwd",
    "' or '1'='1",
    "union select",
    "<script",
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login",
    "/backup/",
]


def make_alert(rule, ip, user, first, last, count):
    technique, severity = RULES[rule]

    return {
        "rule": rule,
        "technique": technique,
        "severity": severity,
        "ip": ip,
        "user": user,
        "first": first,
        "last": last,
        "count": count,
    }


def max_in_window(timestamps, window_seconds):
    """Return the maximum number of timestamps in any time window."""
    timestamps = sorted(timestamps)

    if not timestamps:
        return 0

    maximum = 0
    left = 0
    window = timedelta(seconds=window_seconds)

    for right in range(len(timestamps)):
        while timestamps[right] - timestamps[left] > window:
            left += 1

        maximum = max(maximum, right - left + 1)

    return maximum


def detect_bruteforce(auth_events, threshold=10):
    """Detect repeated failed SSH logins from one IP in five minutes."""
    grouped = defaultdict(list)

    for event in auth_events:
        if (
            event.get("event") == "failed"
            and event.get("process") == "sshd"
            and event.get("ip")
            and event.get("ts")
        ):
            grouped[event["ip"]].append(event)

    alerts = []

    for ip, events in grouped.items():
        events.sort(key=lambda x: x["ts"])
        timestamps = [event["ts"] for event in events]

        maximum = max_in_window(timestamps, 300)

        if maximum >= threshold:
            alerts.append(
                make_alert(
                    "SSH_BRUTE_FORCE",
                    ip,
                    None,
                    events[0]["ts"],
                    events[-1]["ts"],
                    len(events),
                )
            )

    return alerts


def detect_password_spray(auth_events):
    """Detect ten or more different usernames in a 60-minute window."""
    grouped = defaultdict(list)

    for event in auth_events:
        if (
            event.get("event") == "failed"
            and event.get("process") == "sshd"
            and event.get("ip")
            and event.get("user")
            and event.get("ts")
        ):
            grouped[event["ip"]].append(event)

    alerts = []

    for ip, events in grouped.items():
        events.sort(key=lambda x: x["ts"])

        maximum_users = 0
        left = 0

        for right in range(len(events)):
            while (
                events[right]["ts"] - events[left]["ts"]
                > timedelta(minutes=60)
            ):
                left += 1

            usernames = {
                event["user"]
                for event in events[left:right + 1]
            }

            maximum_users = max(maximum_users, len(usernames))

        if maximum_users >= 10:
            alerts.append(
                make_alert(
                    "SSH_PASSWORD_SPRAY",
                    ip,
                    None,
                    events[0]["ts"],
                    events[-1]["ts"],
                    maximum_users,
                )
            )

    return alerts


def detect_login_after_bruteforce(auth_events):
    """Detect successful external logins after repeated failures."""
    alerts = []

    compromised = triage.compromised_logins(auth_events)

    for login in compromised:
        alerts.append(
            make_alert(
                "LOGIN_AFTER_BRUTE_FORCE",
                login.get("ip"),
                login.get("user"),
                login.get("ts"),
                login.get("ts"),
                login.get("failures_before", 0),
            )
        )

    return alerts


def detect_new_account(auth_events):
    """Detect every newly created local account."""
    alerts = []

    for event in auth_events:
        if event.get("event") == "new_user":
            raw_user = event.get("user") or ""

            # Convert 'name=support,' into 'support'
            user = raw_user.replace("name=", "").strip().rstrip(", ")

            alerts.append(
                make_alert(
                    "NEW_LOCAL_ACCOUNT",
                    event.get("ip") or "local",
                    user,
                    event.get("ts"),
                    event.get("ts"),
                    1,
                )
            )

    return alerts


def normalized_path(request):
    path = request.get("path", "")
    return unquote(str(path)).lower()


def detect_credential_stuffing(web_requests):
    """Detect ten failed POST /api/login requests in ten minutes."""
    grouped = defaultdict(list)

    for request in web_requests:
        path = normalized_path(request)

        if (
            str(request.get("method", "")).upper() == "POST"
            and path.split("?")[0] == "/api/login"
            and int(request.get("status", 0)) == 401
            and request.get("ip")
            and request.get("ts")
        ):
            grouped[request["ip"]].append(request)

    alerts = []

    for ip, events in grouped.items():
        events.sort(key=lambda x: x["ts"])

        timestamps = [event["ts"] for event in events]
        maximum = max_in_window(timestamps, 600)

        if maximum >= 10:
            alerts.append(
                make_alert(
                    "WEB_CREDENTIAL_STUFFING",
                    ip,
                    None,
                    events[0]["ts"],
                    events[-1]["ts"],
                    maximum,
                )
            )

    return alerts


def is_attack_path(path):
    decoded = unquote(str(path)).lower()

    return any(pattern in decoded for pattern in WEB_PATTERNS)


def detect_web_attacks(web_requests):
    """Detect suspicious web request paths."""
    grouped = defaultdict(list)

    for request in web_requests:
        path = normalized_path(request)

        if is_attack_path(path) and request.get("ip"):
            grouped[request["ip"]].append(request)

    alerts = []

    for ip, events in grouped.items():
        events.sort(key=lambda x: x["ts"])

        alerts.append(
            make_alert(
                "WEB_ATTACK_PATTERN",
                ip,
                None,
                events[0]["ts"],
                events[-1]["ts"],
                len(events),
            )
        )

    return alerts


def stuffing_successes(web_requests, stuffing_ips):
    """Find successful login requests from credential-stuffing IPs."""
    successes = []

    for request in web_requests:
        path = normalized_path(request).split("?")[0]

        if (
            request.get("ip") in stuffing_ips
            and str(request.get("method", "")).upper() == "POST"
            and path == "/api/login"
            and int(request.get("status", 0)) in (200, 201)
        ):
            successes.append((request.get("ts"), request.get("ip")))

    return sorted(successes)


def run_all(auth_events, web_requests):
    alerts = []

    alerts.extend(detect_bruteforce(auth_events))
    alerts.extend(detect_password_spray(auth_events))
    alerts.extend(detect_login_after_bruteforce(auth_events))
    alerts.extend(detect_new_account(auth_events))
    alerts.extend(detect_credential_stuffing(web_requests))
    alerts.extend(detect_web_attacks(web_requests))

    return sorted(
        alerts,
        key=lambda alert: (
            alert["first"] is None,
            alert["first"] or ""
        )
    )


def load_truth(path="data/ground_truth.csv"):
    """Load ground truth, grouped by activity name."""
    truth = defaultdict(set)

    with open(path, "r", newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)

        for row in reader:
            ip = row.get("ip", "").strip()
            activity = row.get("activity", "").strip().lower()

            if ip and activity:
                truth[activity].add(ip)

    return dict(truth)


def evaluate(detected, actual):
    detected = set(detected)
    actual = set(actual)

    tp = len(detected & actual)
    fp = len(detected - actual)
    fn = len(actual - detected)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 2),
        "recall": round(recall, 2),
    }


def threshold_table(auth_events, actual):
    results = []

    for threshold in (3, 5, 10, 20):
        alerts = detect_bruteforce(auth_events, threshold)

        detected_ips = {alert["ip"] for alert in alerts}

        result = evaluate(detected_ips, actual)
        result["threshold"] = threshold

        results.append(result)

    return results


def write_alerts(alerts, path="out/alerts.csv"):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    fields = [
        "rule",
        "technique",
        "severity",
        "ip",
        "user",
        "first",
        "last",
        "count",
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    print("Saved", path)


def main(argv=None):
    auth_events = triage.load_auth()
    web_requests = triage.load_access()

    alerts = run_all(auth_events, web_requests)

    print("\nTotal alerts:", len(alerts))

    print("\nDetection summary:")

    for rule in RULES:
        matching = [a for a in alerts if a["rule"] == rule]
        ips = sorted({a["ip"] for a in matching})

        print(
            f"{rule} ({RULES[rule][0]}): "
            f"{len(matching)} - {ips}"
        )

    truth = load_truth()

    print("\nBrute-force threshold analysis:")

    for result in threshold_table(
        auth_events,
        truth.get("brute_force", set())
    ):
        print(result)

    stuffing_alerts = [
        alert for alert in alerts
        if alert["rule"] == "WEB_CREDENTIAL_STUFFING"
    ]

    stuffing_ips = {alert["ip"] for alert in stuffing_alerts}

    print("\nCredential stuffing evaluation:")

    print(
        evaluate(
            stuffing_ips,
            truth.get("credential_stuffing", set())
        )
    )

    successes = stuffing_successes(web_requests, stuffing_ips)

    print("\nSuccessful stuffing logins:", len(successes))

    for timestamp, ip in successes:
        print(timestamp, ip)

    write_alerts(alerts)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
