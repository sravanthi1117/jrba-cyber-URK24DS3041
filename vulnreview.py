
import csv
import re
import sys
from pathlib import Path

import sec_utils


METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def parse_vector(vector):
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("Vector must start with CVSS:3.1/")

    result = {}
    for item in vector.split("/")[1:]:
        if ":" not in item:
            continue
        key, value = item.split(":", 1)
        result[key] = value

    if any(metric not in result for metric in METRICS):
        raise ValueError("CVSS vector is missing a required metric")

    return {metric: result[metric] for metric in METRICS}


def cvss31_base_score(vector):
    m = parse_vector(vector)

    av = AV[m["AV"]]
    ac = AC[m["AC"]]
    ui = UI[m["UI"]]
    pr = (PR_C if m["S"] == "C" else PR_U)[m["PR"]]

    c = CIA[m["C"]]
    i = CIA[m["I"]]
    a = CIA[m["A"]]

    iss = 1 - (1 - c) * (1 - i) * (1 - a)

    if m["S"] == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui

    if m["S"] == "U":
        score = min(impact + exploitability, 10)
    else:
        score = min(1.08 * (impact + exploitability), 10)

    return sec_utils.roundup(score)


def parse_sshd_config(text):
    settings = {}

    for line in text.splitlines():
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        parts = line.split(None, 1)
        if len(parts) != 2:
            continue

        key, value = parts
        key = key.lower()

        if key not in settings:
            settings[key] = value.strip()

    return settings


def nginx_directives(text):
    directives = []

    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()

        if not line.endswith(";"):
            continue

        line = line[:-1].strip()
        parts = line.split(None, 1)

        if len(parts) == 2:
            directives.append((parts[0].lower(), parts[1].strip()))

    return directives


def make_finding(fid, asset, setting, found, recommended, vector):
    score = cvss31_base_score("CVSS:3.1/" + vector)

    return {
        "id": fid,
        "asset": asset,
        "setting": setting,
        "found": found,
        "recommended": recommended,
        "vector": "CVSS:3.1/" + vector,
        "score": score,
        "severity": sec_utils.cvss_severity(score),
    }


def audit_sshd(text):
    cfg = parse_sshd_config(text)
    findings = []

    checks = [
        (
            "SSH-1", "permitrootlogin", "prohibit-password",
            "no", "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            lambda v: v.lower() not in ("no", "prohibit-password")
        ),
        (
            "SSH-2", "passwordauthentication", "yes",
            "no (keys only)", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            lambda v: v.lower() != "no"
        ),
        (
            "SSH-3", "maxauthtries", "6",
            "4 or less", "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
            lambda v: int(v) > 4
        ),
        (
            "SSH-4", "permitemptypasswords", "no",
            "no", "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            lambda v: v.lower() != "no"
        ),
        (
            "SSH-5", "x11forwarding", "no",
            "no", "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
            lambda v: v.lower() != "no"
        ),
    ]

    for fid, setting, default, recommended, vector, weak in checks:
        found = cfg.get(setting, default)

        if weak(found):
            findings.append(
                make_finding(
                    fid, "sshd", setting, found,
                    recommended, vector
                )
            )

    setting = "allowusers"
    if setting not in cfg:
        findings.append(
            make_finding(
                "SSH-6", "sshd", setting, "(not set)",
                "AllowUsers with the named admin accounts",
                "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"
            )
        )

    return findings


def audit_nginx(text):
    directives = nginx_directives(text)
    findings = []

    autoindex_values = [
        value.lower() for name, value in directives
        if name == "autoindex"
    ]

    for value in autoindex_values:
        if value == "on":
            findings.append(
                make_finding(
                    "WEB-1", "nginx", "autoindex", "on",
                    "off (never list folders)",
                    "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                )
            )
            break

    server_tokens = [
        value.lower() for name, value in directives
        if name == "server_tokens"
    ]

    found = server_tokens[0] if server_tokens else "(not set = on)"
    if not server_tokens or server_tokens[0] != "off":
        findings.append(
            make_finding(
                "WEB-2", "nginx", "server_tokens", found,
                "off",
                "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
            )
        )

    limit_req = [
        value for name, value in directives
        if name == "limit_req"
    ]

    if not limit_req:
        findings.append(
            make_finding(
                "WEB-3", "nginx", "limit_req", "(not set)",
                "limit_req on /api/login",
                "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
            )
        )

    ssl_protocols = [
        value for name, value in directives
        if name == "ssl_protocols"
    ]

    for value in ssl_protocols:
        if "TLSv1" in value or "TLSv1.1" in value:
            findings.append(
                make_finding(
                    "WEB-4", "nginx", "ssl_protocols", value,
                    "TLSv1.2 TLSv1.3",
                    "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
                )
            )
            break

    hsts = [
        value for name, value in directives
        if name == "add_header"
        and value.lower().startswith("strict-transport-security")
    ]

    if not hsts:
        findings.append(
            make_finding(
                "WEB-5", "nginx", "add_header Strict-Transport-Security",
                "(not set)", "max-age=31536000",
                "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
            )
        )

    return findings


def risk_register(sshd_text, nginx_text):
    findings = audit_sshd(sshd_text) + audit_nginx(nginx_text)

    findings.append(
        make_finding(
            "APP-1", "shop web app", "/search?q=",
            "always – seen in the logs: <script> is sent back in the page (200)",
            "encode output; add a Content-Security-Policy",
            "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
        )
    )

    findings.append(
        make_finding(
            "APP-2", "shop web app", "/product?id=",
            "always – seen in the logs: SQL text in id gives HTTP 500",
            "parameterised SQL queries; validate id as a number",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        )
    )

    return sorted(
        findings,
        key=lambda row: (-row["score"], row["id"])
    )


def write_register(rows, path="out/risk_register.csv"):
    columns = [
        "id", "asset", "setting", "found", "recommended",
        "vector", "score", "severity"
    ]

    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    sshd_path = Path("config/sshd_config")
    nginx_path = Path("config/nginx.conf")

    sshd_text = sshd_path.read_text(encoding="utf-8")
    nginx_text = nginx_path.read_text(encoding="utf-8")

    findings = risk_register(sshd_text, nginx_text)
    write_register(findings)

    counts = {}
    for finding in findings:
        severity = finding["severity"]
        counts[severity] = counts.get(severity, 0) + 1

    print(
        f"Findings: {len(findings)} "
        f"(Critical {counts.get('Critical', 0)}, "
        f"High {counts.get('High', 0)}, "
        f"Medium {counts.get('Medium', 0)}, "
        f"Low {counts.get('Low', 0)})"
    )

    print("Top 3 findings:")
    for finding in findings[:3]:
        print(
            f"  {finding['id']} {finding['setting']} = "
            f"{finding['found']}: {finding['score']} "
            f"{finding['severity']}"
        )

    print("Risk register saved to out/risk_register.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
