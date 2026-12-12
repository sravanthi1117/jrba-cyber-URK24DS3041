# AI-assisted (ChatGPT), checked by me.
import re
import sys
import ipaddress
from collections import Counter
from sec_utils import parse_syslog_ts
from datetime import datetime

def parse_auth_line(line, year=2026):
    """Parse one authentication log line into a dictionary."""
    line = line.rstrip("\r\n")

    pattern = (
        r"^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d) "
        r"(\S+) ([\w-]+)(?:\[(\d+)\])?: (.*)$"
    )

    match = re.match(pattern, line)
    if not match:
        return None

    timestamp, host, process, pid, message = match.groups()

    result = {
        "ts": parse_syslog_ts(timestamp, year),
        "host": host,
        "process": process,
        "event": None,
        "user": None,
        "ip": None,
        "port": None,
        "method": None,
        "invalid_user": False,
        "command": None
    }

    # Failed password attempts
    failed = re.search(
        r"Failed password for (invalid user )?(\S+) from "
        r"(\S+) port (\d+)",
        message
    )

    if failed:
        result["event"] = "failed"
        result["invalid_user"] = bool(failed.group(1))
        result["user"] = failed.group(2)
        result["ip"] = failed.group(3)
        result["port"] = int(failed.group(4))
        result["method"] = "password"
        return result

    # Invalid username attempts
    invalid = re.search(
        r"Invalid user (\S+) from (\S+)(?: port (\d+))?",
        message
    )

    if invalid:
        result["event"] = "invalid_user"
        result["invalid_user"] = True
        result["user"] = invalid.group(1)
        result["ip"] = invalid.group(2)
        result["port"] = int(invalid.group(3)) if invalid.group(3) else None
        return result

    # Successful SSH logins
    accepted = re.search(
        r"Accepted (publickey|password) for (\S+) from "
        r"(\S+) port (\d+)",
        message
    )

    if accepted:
        result["event"] = "accepted"
        result["method"] = accepted.group(1)
        result["user"] = accepted.group(2)
        result["ip"] = accepted.group(3)
        result["port"] = int(accepted.group(4))
        return result

    # Sudo commands
    sudo = re.search(r"COMMAND=(.*)$", message)

    if sudo:
        result["event"] = "sudo"
        result["command"] = sudo.group(1).strip()
        user = re.search(r"^(\w+)\s*:", message)
        if user:
            result["user"] = user.group(1)
        return result

    # New user creation
    new_user = re.search(r"(?:new user|new account):?\s*(\S+)", message, re.I)

    if new_user:
        result["event"] = "new_user"
        result["user"] = new_user.group(1)
        return result

    return None
# AI-assisted (ChatGPT), checked by me.
def load_auth(path="data/auth.log", year=2026):
    """Load and parse all supported authentication events."""
    events = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_auth_line(line, year)
            if event is not None:
                events.append(event)

    return events

# AI-assisted (ChatGPT), checked by me.
def auth_summary(events):
    """Calculate authentication statistics."""
    failed_events = [e for e in events if e["event"] == "failed"]
    accepted_events = [e for e in events if e["event"] == "accepted"]

    failed_ip_counts = Counter(
        e["ip"] for e in failed_events if e["ip"]
    )

    return {
        "failed": len(failed_events),
        "accepted": len(accepted_events),
        "invalid_user": sum(
            1 for e in failed_events if e["invalid_user"]
        ),
        "failed_ips": len(failed_ip_counts),
        "top_failed_ips": sorted(
            failed_ip_counts.items(),
            key=lambda item: (-item[1], item[0])
        )[:5]
    }


def compromised_logins(events, min_failures=5):
    """Find successful password logins after repeated failures."""
    failures = Counter()
    compromised = []

    for event in sorted(events, key=lambda e: e["ts"]):
        ip = event["ip"]

        if not ip:
            continue

        if ipaddress.ip_address(ip) in ipaddress.ip_network("10.20.0.0/16"):
            continue

        if event["event"] == "failed":
            failures[ip] += 1

        elif (
            event["event"] == "accepted"
            and event["method"] == "password"
            and failures[ip] >= min_failures
        ):
            compromised.append({
                "ts": event["ts"],
                "ip": ip,
                "user": event["user"],
                "failures_before": failures[ip]
            })

    return compromised
# AI-assisted (ChatGPT), checked by me.
def parse_access_line(line):
    """Parse one Nginx access log line."""
    pattern = (
        r'^(\S+) - \S+ \[([^\]]+)\] '
        r'"(\S+) (.*?) \S+" '
        r'(\d{3}) (\S+) "([^"]*)" "([^"]*)"'
    )

    match = re.match(pattern, line.strip())

    if not match:
        return None

    ip, timestamp, method, path, status, size, referrer, agent = (
        match.groups()
    )

    try:
        ts = datetime.strptime(
            timestamp.split()[0],
            "%d/%b/%Y:%H:%M:%S"
        )
    except ValueError:
        return None

    return {
        "ts": ts,
        "ip": ip,
        "method": method,
        "path": path,
        "status": int(status),
        "size": 0 if size == "-" else int(size),
        "referrer": referrer,
        "agent": agent
    }


def load_access(path="data/access.log"):
    """Load all valid web access requests."""
    requests = []

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            request = parse_access_line(line)
            if request is not None:
                requests.append(request)

    return requests
# AI-assisted (ChatGPT), checked by me.
def web_summary(requests):
    """Calculate web server traffic statistics."""
    status_counts = Counter(r["status"] for r in requests)
    ip_counts = Counter(r["ip"] for r in requests if r["ip"])

    not_found_ips = Counter(
        r["ip"] for r in requests if r["status"] == 404
    )

    return {
        "requests": len(requests),
        "unique_ips": len(ip_counts),
        "status_counts": dict(sorted(status_counts.items())),
        "client_errors": sum(
            1 for r in requests if 400 <= r["status"] <= 499
        ),
        "server_errors": sum(
            1 for r in requests if r["status"] >= 500
        ),
        "top_404_ips": sorted(
            not_found_ips.items(),
            key=lambda item: (-item[1], item[0])
        )[:3]
    }


# AI-assisted (ChatGPT), checked by me.
def incident_timeline(auth_events, web_requests, ips):
    """Build a chronological timeline of suspicious activity."""
    rows = []

    for event in auth_events:
        ip = event["ip"]

        if ip in ips or event["event"] in ("sudo", "new_user"):
            if event["event"] == "sudo":
                detail = event["command"]
            else:
                detail = event["user"] or "-"

            rows.append({
                "time": event["ts"],
                "source": "auth",
                "ip": ip or "-",
                "activity": event["event"],
                "detail": detail
            })

    for request in web_requests:
        if request["ip"] in ips:
            rows.append({
                "time": request["ts"],
                "source": "web",
                "ip": request["ip"],
                "activity": f'{request["method"]} {request["status"]}',
                "detail": request["path"]
            })

    rows.sort(
        key=lambda row: (
            row["time"],
            0 if row["source"] == "auth" else 1
        )
    )

    merged = []

    for row in rows:
        if (
            merged
            and merged[-1]["source"] == row["source"]
            and merged[-1]["ip"] == row["ip"]
            and merged[-1]["activity"] == row["activity"]
        ):
            merged[-1]["last"] = row["time"]
            merged[-1]["count"] += 1
        else:
            merged.append({
                "first": row["time"],
                "last": row["time"],
                "source": row["source"],
                "ip": row["ip"],
                "activity": row["activity"],
                "count": 1,
                "detail": row["detail"]
            })

    return merged

# AI-assisted (ChatGPT), checked by me.
def write_timeline(rows, path="out/timeline.csv"):
    """Write incident timeline rows into a CSV file."""
    import csv
    import os

    os.makedirs(os.path.dirname(path), exist_ok=True)

    columns = [
        "first", "last", "source", "ip",
        "activity", "count", "detail"
    ]

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()

        for row in rows:
            formatted = row.copy()
            formatted["first"] = row["first"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            formatted["last"] = row["last"].strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            writer.writerow(formatted)

    return path
# AI-assisted (ChatGPT), checked by me.
def main(argv=None):
    """Run authentication and web traffic analysis."""
    auth_events = load_auth()
    web_requests = load_access()

    print("Authentication summary:")
    print(auth_summary(auth_events))

    print("\nCompromised logins:")
    compromised = compromised_logins(auth_events)

    for item in compromised:
        print(item)

    print("\nWeb traffic summary:")
    print(web_summary(web_requests))

    suspicious_ips = ["203.0.113.45", "203.0.113.77"]

    timeline = incident_timeline(
        auth_events,
        web_requests,
        suspicious_ips
    )

    output_path = write_timeline(timeline)

    print("\nIncident timeline saved to:", output_path)
    print("Timeline rows:", len(timeline))

    return 0


if __name__ == "__main__":
    sys.exit(main())