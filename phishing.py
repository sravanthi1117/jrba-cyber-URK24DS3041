
import argparse
import csv
import hashlib
import re
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser

import sec_utils


TRUSTED = "sembaruthi.example"
BRAND = "sembaruthi"

URL_PATTERN = re.compile(r"""https?://[^\s"'<>]+""", re.IGNORECASE)
IP_PATTERN = re.compile(r"\[([0-9a-fA-F:.]+)\]")

SUSPICIOUS_SUBJECT_WORDS = (
    "urgent", "suspend", "overdue", "immediately",
    "verify", "won", "winner", "prize", "gift",
    "today", "confidential"
)

RISKY_EXTENSIONS = {
    ".html", ".htm", ".exe", ".js",
    ".zip", ".iso", ".scr", ".vbs"
}


def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def auth_results(msg):
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}

    for header in msg.get_all("Authentication-Results", []):
        for key in results:
            match = re.search(
                rf"\b{key}\s*=\s*([a-zA-Z0-9_-]+)",
                str(header),
                re.IGNORECASE
            )
            if match:
                results[key] = match.group(1).lower()

    return results


def get_domain(header_value):
    if not header_value:
        return None

    address = parseaddr(str(header_value))[1]
    if "@" not in address:
        return None

    return address.rsplit("@", 1)[1].lower().strip(".")


def sender_domains(msg):
    return {
        "from": get_domain(msg.get("From")),
        "return_path": get_domain(msg.get("Return-Path")),
        "reply_to": get_domain(msg.get("Reply-To"))
    }


def body_texts(msg):
    bodies = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        if part.get_filename():
            continue

        if part.get_content_disposition() == "attachment":
            continue

        content_type = part.get_content_type()

        if content_type not in ("text/plain", "text/html"):
            continue

        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            charset = part.get_content_charset() or "utf-8"
            content = payload.decode(charset, errors="replace")

        if isinstance(content, bytes):
            content = content.decode("utf-8", errors="replace")

        bodies.append((content_type, content))

    return bodies


def clean_url(url):
    return url.rstrip(".,);")


def extract_urls(msg):
    urls = set()

    for content_type, text in body_texts(msg):
        for match in URL_PATTERN.findall(text):
            urls.add(clean_url(match))

    return sorted(urls)


class AnchorParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.current_href = None
        self.current_text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self.current_href = dict(attrs).get("href")
            self.current_text = []

    def handle_data(self, data):
        if self.current_href is not None:
            self.current_text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self.current_href is not None:
            visible = "".join(self.current_text).strip()
            self.links.append((visible, self.current_href))
            self.current_href = None
            self.current_text = []


def link_mismatches(msg):
    mismatches = []

    for content_type, text in body_texts(msg):
        if content_type != "text/html":
            continue

        parser = AnchorParser()
        parser.feed(text)

        for visible, href in parser.links:
            if visible.lower().startswith("http") and href:
                visible_domain = sec_utils.url_domain(visible)
                href_domain = sec_utils.url_domain(href)

                if visible_domain and href_domain:
                    if visible_domain.lower() != href_domain.lower():
                        mismatches.append((visible, href))

    return mismatches


def attachments(msg):
    results = []

    for part in msg.walk():
        filename = part.get_filename()

        if not filename:
            continue

        data = part.get_payload(decode=True) or b""

        results.append({
            "filename": filename,
            "size": len(data),
            "sha256": sec_utils.sha256_hex(data)
        })

    return results


def originating_ip(msg):
    received_headers = msg.get_all("Received", [])

    if not received_headers:
        return None

    bottom_received = str(received_headers[-1])
    matches = IP_PATTERN.findall(bottom_received)

    return matches[0] if matches else None


def registered_domain(domain):
    if not domain:
        return None

    labels = domain.lower().strip(".").split(".")

    if len(labels) < 2:
        return domain.lower().strip(".")

    return ".".join(labels[-2:])


def is_lookalike(domain):
    if not domain:
        return False

    registered = registered_domain(domain)

    if registered == TRUSTED:
        return False

    first_label = registered.split(".")[0]

    for part in first_label.split("-"):
        if sec_utils.levenshtein(part, BRAND) <= 2:
            return True

    return False


def score_email(msg):
    score = 0
    reasons = []

    def add(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    auth = auth_results(msg)
    domains = sender_domains(msg)
    urls = extract_urls(msg)
    attachments_found = attachments(msg)
    mismatches = link_mismatches(msg)

    if auth["spf"] != "pass":
        add(2, "SPF result is not pass")

    if auth["dkim"] != "pass":
        add(1, "DKIM result is not pass")

    if auth["dmarc"] == "fail":
        add(2, "DMARC result is fail")

    if domains["reply_to"] and domains["reply_to"] != domains["from"]:
        add(2, "Reply-To domain differs from From domain")

    if domains["return_path"] and domains["return_path"] != domains["from"]:
        add(1, "Return-Path domain differs from From domain")

    if is_lookalike(domains["from"]):
        add(3, "From domain is a look-alike")

    if mismatches:
        add(3, "Visible URL and real link go to different domains")

    if any(
        is_lookalike(sec_utils.url_domain(url))
        for url in urls
    ):
        add(2, "A URL uses a look-alike domain")

    if any(url.lower().startswith("http://") for url in urls):
        add(1, "An insecure HTTP URL is present")

    if any(
        Path(item["filename"]).suffix.lower() in RISKY_EXTENSIONS
        for item in attachments_found
    ):
        add(2, "A risky attachment type is present")

    subject = str(msg.get("Subject", "")).lower()

    if any(word in subject for word in SUSPICIOUS_SUBJECT_WORDS):
        add(1, "Subject contains suspicious wording")

    all_body = " ".join(text for _, text in body_texts(msg)).lower()

    if any(term in all_body for term in (
        "bank transfer", "wire transfer", "gift card", "upi"
    )):
        add(2, "Body requests a financial transfer or gift card")

    return score, reasons


def verdict(score):
    if score >= 6:
        return "phishing"
    if score >= 3:
        return "suspicious"
    return "clean"


def analyse(path):
    msg = load_email(path)
    score, reasons = score_email(msg)

    return {
        "file": Path(path).name,
        "from": sender_domains(msg)["from"],
        "subject": str(msg.get("Subject", "")),
        "auth": auth_results(msg),
        "score": score,
        "verdict": verdict(score),
        "reasons": reasons
    }


def iocs(path):
    msg = load_email(path)
    source = Path(path).name
    rows = []

    ip = originating_ip(msg)

    if ip:
        rows.append(("ip", sec_utils.defang(ip), source))

    domains = set(sender_domains(msg).values())
    urls = extract_urls(msg)

    url_domains = {
        sec_utils.url_domain(url)
        for url in urls
        if sec_utils.url_domain(url)
    }

    domains.update(url_domains)

    external_domains = sorted(
        domain for domain in domains
        if domain and registered_domain(domain) != TRUSTED
    )

    for domain in external_domains:
        rows.append(("domain", sec_utils.defang(domain), source))

    external_urls = sorted(
        url for url in urls
        if sec_utils.url_domain(url)
        and registered_domain(sec_utils.url_domain(url)) != TRUSTED
    )

    for url in external_urls:
        rows.append(("url", sec_utils.defang(url), source))

    for item in attachments(msg):
        rows.append(("sha256", item["sha256"], source))

    return rows


def write_iocs(rows, path="out/iocs.csv"):
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "value", "source"])
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "files",
        nargs="*",
        help="Email files to analyse"
    )
    args = parser.parse_args(argv)

    email_files = args.files or sorted(
        str(path) for path in Path("data/emails").glob("*.eml")
    )

    collected_iocs = []

    for path in sorted(email_files):
        result = analyse(path)
        auth = result["auth"]

        print(
            f'{result["file"]}: score {result["score"]} '
            f'-> {result["verdict"]} '
            f'(spf={auth["spf"]} '
            f'dkim={auth["dkim"]} '
            f'dmarc={auth["dmarc"]})'
        )

        if result["verdict"] == "phishing":
            collected_iocs.extend(iocs(path))

    write_iocs(collected_iocs)

    print(f"IOCs: {len(collected_iocs)} saved to out/iocs.csv")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
