"""Read-only checks for DNS, an HTTPS resource, and a trusted local alarm spool."""

import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


DNS_TYPES = {"A", "AAAA", "CNAME", "MX", "NS"}
LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_STATUS_PATTERN = re.compile(r"^;; ->>HEADER<<- .*?\bstatus:\s+([A-Z]+)", re.M)
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
EVENT_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,159}")
TOOL_ID_PATTERN = re.compile(r"[A-Za-z0-9@][A-Za-z0-9_.:@/-]{0,159}")
TOOL_VERSION_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.,+_:-]{0,79}")
TOOL_KINDS = {"vscode", "mcp", "homebrew-cask"}
MAX_BODY = 1024 * 1024
MAX_EVENT_FILE = 2 * 1024 * 1024
MAX_EVENT_RECORDS = 1000
MAX_EVENT_LINE = 4096

# Each incoming record carries only an opaque ID, a type, and an optional timestamp.
# No sender-supplied instructions, customer identifiers, or links are forwarded.
EVENT_TYPES = {
    "endpoint_detection": (
        "high",
        "Verified malware finding on the device",
        "Check the finding, the action taken and possible execution in the protection software. If execution is suspected, isolate the device and revoke affected tokens from a clean device.",
    ),
    "customer_identity": (
        "high",
        "Identity alert from a customer",
        "Verify the incident in the agreed customer channel and have the access or token blocked there.",
    ),
    "credential_leak": (
        "medium",
        "Report of a published credential",
        "Check the affected account and the leak. Replace reused credentials and review sign-ins.",
    ),
    "canary": (
        "high",
        "Security canary was triggered",
        "Check the trigger and expected test access. If access was unauthorised, investigate the originating credential.",
    ),
    "malicious_dependency": (
        "high",
        "Report of a known malicious version",
        "Compare the version with the local inventory. After execution, check and revoke reachable credentials.",
    ),
    "website_admin": (
        "high",
        "Unexpected action on website or domain",
        "Verify the admin or deployment activity with the provider and check the affected credentials.",
    ),
    "extension_advisory": (
        "high",
        "Malware report for an extension in use",
        "Check the installed version and whether it ran. On a match, disable the extension and rotate reachable secrets.",
    ),
    "mcp_advisory": (
        "high",
        "Malware report for an MCP server in use",
        "Check the version and whether it ran. Stop the affected MCP server and review the access it could reach.",
    ),
}


def _hostname(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 254:
        raise ValueError("The DNS name is missing or invalid.")
    try:
        name = value.removesuffix(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("The DNS name cannot be normalised.") from None
    labels = name.split(".")
    if len(labels) < 2 or len(name) > 253 or not all(LABEL_PATTERN.fullmatch(label) for label in labels):
        raise ValueError("A valid, fully qualified DNS name is required.")
    return name


def _dns_value(kind: str, value: str) -> str:
    if kind == "A":
        return str(ipaddress.IPv4Address(value))
    if kind == "AAAA":
        return str(ipaddress.IPv6Address(value))
    if kind == "MX":
        priority, target = value.split()
        if not re.fullmatch(r"[0-9]{1,5}", priority) or int(priority) > 65535:
            raise ValueError("Invalid MX priority.")
        target = "." if target == "." else _hostname(target)
        if target == "." and int(priority) != 0:
            raise ValueError("A null MX needs priority 0.")
        return f"{int(priority)} {target}"
    return _hostname(value)


def _dns_lookup(hostname: str, kind: str) -> tuple[set, str]:
    """Queries the resolver and returns the normalised values together with the status."""
    try:
        answer = subprocess.run(
            ["/usr/bin/dig", "+noall", "+comments", "+answer", "+nosearch", "+time=3", "+tries=1",
             f"{hostname}.", kind],
            check=False, capture_output=True, timeout=8, env={"LANG": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError("The DNS check could not run /usr/bin/dig successfully.") from None
    if answer.returncode:
        raise RuntimeError("The DNS resolver returned no usable answer.")
    output = answer.stdout.decode("ascii", errors="replace")
    status = DNS_STATUS_PATTERN.search(output)
    if status is None or status.group(1) not in {"NOERROR", "NXDOMAIN"}:
        raise RuntimeError("The DNS resolver reported an error. Expected values were not compared.")

    actual = set()
    for line in output.splitlines():
        if line.startswith(";"):
            continue
        fields = line.split(maxsplit=4)
        if len(fields) != 5:
            continue
        owner, _ttl, record_class, record_type, value = fields
        if owner.lower().removesuffix(".") != hostname or record_class != "IN" or record_type != kind:
            continue
        try:
            actual.add(_dns_value(kind, value))
        except ValueError:
            raise RuntimeError("The DNS resolver returned an invalid answer value.") from None
    if status.group(1) == "NXDOMAIN":
        actual.clear()
    return actual, status.group(1)


def dns_baseline(hostname: str, kind: str) -> list[str]:
    """Reads the current records of a domain as the baseline during setup."""
    actual, _state = _dns_lookup(_hostname(hostname), kind)
    return sorted(actual)


def _dns(config: dict) -> list[dict]:
    hostname = _hostname(config.get("hostname"))
    kind = config.get("record_type")
    if not isinstance(kind, str) or kind.upper() not in DNS_TYPES:
        raise ValueError("The DNS check needs A, AAAA, CNAME, MX or NS as record_type.")
    kind = kind.upper()
    expected = config.get("expected")
    if not isinstance(expected, list) or not 1 <= len(expected) <= 64 or not all(isinstance(item, str) for item in expected):
        raise ValueError("The DNS check needs a list with at least one expected value.")
    try:
        baseline = {_dns_value(kind, item.strip()) for item in expected}
    except ValueError:
        raise ValueError("An expected DNS value is invalid for the selected record type.") from None
    actual, state = _dns_lookup(hostname, kind)
    if actual == baseline:
        return []

    actual_text = ", ".join(sorted(actual))[:200] or state + " without a record"
    return [{
        "key": f"drift:{hostname}:{kind}",
        "severity": "high" if kind in {"MX", "NS"} else "medium",
        "title": "DNS records differ from the baseline",
        "action": "Check planned changes. If the change was not planned, review the DNS and registrar audit log.",
        "asset": hostname,
        "detail": f"{kind} for {hostname}. Expected {', '.join(sorted(baseline))[:200]}. "
                  f"Found {actual_text}.",
    }]


def _https_url(value: str) -> str:
    if (not isinstance(value, str) or not 9 <= len(value) <= 2048
            or not value.isascii() or any(ord(char) <= 32 or ord(char) == 127 for char in value)
            or any(char in value for char in "\\?#")):
        raise ValueError("An HTTPS URL without query parameters or fragment is required.")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
        if parsed.scheme != "https" or parsed.username is not None or not parsed.hostname or port == 0:
            raise ValueError
    except ValueError:
        raise ValueError("A valid HTTPS URL without credentials is required.") from None
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _download(url: str) -> bytes:
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    request = urllib.request.Request(url, headers={"Accept-Encoding": "identity", "User-Agent": "Macwarden/1"})
    try:
        deadline = time.monotonic() + 15
        with opener.open(request, timeout=6) as response:
            if response.status != 200 or response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise RuntimeError("The HTTPS check expects status 200 and an uncompressed response.")
            declared_size = response.headers.get("Content-Length")
            if declared_size is not None:
                if not re.fullmatch(r"[0-9]{1,10}", declared_size) or int(declared_size) > MAX_BODY:
                    raise RuntimeError("The HTTPS response exceeds the limit or has no valid length.")
            body = bytearray()
            while time.monotonic() < deadline:
                chunk = response.read1(min(65536, MAX_BODY + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > MAX_BODY:
                    raise RuntimeError("The HTTPS response exceeds the limit of 1 MiB.")
            else:
                raise RuntimeError("The HTTPS check exceeded the time limit.")
            if declared_size is not None and len(body) != int(declared_size):
                raise RuntimeError("The HTTPS response was not transferred completely.")
            return bytes(body)
    except urllib.error.HTTPError as error:
        error.close()
        raise RuntimeError(f"The HTTPS check returned HTTP {error.code}. Redirects are not followed.") from None
    except (OSError, http.client.HTTPException):
        raise RuntimeError("The HTTPS check failed while connecting or reading the response.") from None


def _website(config: dict) -> list[dict]:
    url = _https_url(config.get("url"))
    if ("expected_sha256" in config) == ("expected_marker" in config):
        raise ValueError("The HTTPS check needs exactly one of expected_sha256 or expected_marker.")
    if "expected_sha256" in config:
        expected = config["expected_sha256"]
        if not isinstance(expected, str) or not SHA256_PATTERN.fullmatch(expected.lower()):
            raise ValueError("expected_sha256 must be a SHA-256 checksum with 64 hex characters.")
        expected = expected.lower()
        actual = hashlib.sha256(_download(url)).hexdigest()
        if expected == actual:
            return []
        detail = f"SHA-256 differs. Observed: {actual}."
    else:
        marker = config["expected_marker"]
        if not isinstance(marker, str) or not 1 <= len(marker) <= 256:
            raise ValueError("expected_marker needs between 1 and 256 characters.")
        if marker.encode("utf-8") in _download(url):
            return []
        detail = "The expected content is missing. The website response was not stored."

    return [{
        "key": "content-drift:" + hashlib.sha256(url.encode("ascii")).hexdigest(),
        "severity": "high" if "expected_sha256" in config else "medium",
        "title": "Website content differs from the baseline",
        "action": "Compare with the expected release. If the change was not planned, check the deployment and the host.",
        "asset": urllib.parse.urlsplit(url).hostname,
        "detail": detail,
    }]


def _read_local(path: str, label: str) -> bytes:
    if not isinstance(path, str) or "\0" in path:
        raise ValueError(f"{label} needs an absolute path.")
    if path.startswith("~/"):
        path = str(Path(path).expanduser())
    if not Path(path).is_absolute():
        raise ValueError(f"{label} needs an absolute path.")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(descriptor, "rb") as spool:
            metadata = os.fstat(spool.fileno())
            if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid not in {0, os.geteuid()}
                    or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
                raise RuntimeError(f"{label} must be your own regular file without write access for others.")
            if metadata.st_size > MAX_EVENT_FILE:
                raise RuntimeError(f"{label} is larger than 2 MiB.")
            content = spool.read(MAX_EVENT_FILE + 1)
    except OSError:
        raise RuntimeError(f"{label} is not readable as a regular file.") from None
    if len(content) > MAX_EVENT_FILE:
        raise RuntimeError(f"{label} is larger than 2 MiB.")
    return content


def _complete_lines(content: bytes, label: str) -> list[bytes]:
    # Each record is committed with a newline. A concurrent partial write is retried next time.
    lines = content.split(b"\n", MAX_EVENT_RECORDS + 1)[:-1]
    if len(lines) > MAX_EVENT_RECORDS:
        raise RuntimeError(f"{label} holds more than 1000 lines. The producer must rotate the file.")
    return lines


def _parse_event(line: bytes, line_number: int) -> dict:
    try:
        if len(line) > MAX_EVENT_LINE:
            raise ValueError
        record = json.loads(line.decode("utf-8"))
        if not isinstance(record, dict) or set(record) - {"id", "type", "occurred_at"}:
            raise ValueError
        event_id, kind = record.get("id"), record.get("type")
        if (not isinstance(event_id, str) or not EVENT_ID_PATTERN.fullmatch(event_id)
                or not isinstance(kind, str) or kind not in EVENT_TYPES):
            raise ValueError
        severity, title, action = EVENT_TYPES[kind]
        event = {
            "key": f"{kind}:" + hashlib.sha256(event_id.encode("ascii")).hexdigest(),
            "severity": severity,
            "title": title,
            "action": action,
        }
        if "occurred_at" in record:
            timestamp = record["occurred_at"]
            if not isinstance(timestamp, str) or len(timestamp) > 48:
                raise ValueError
            if timestamp.endswith("Z"):
                timestamp = timestamp[:-1] + "+00:00"
            moment = datetime.fromisoformat(timestamp)
            if moment.tzinfo is None:
                raise ValueError
            event["occurred_at"] = moment.astimezone(timezone.utc).isoformat()
    except (ValueError, RecursionError, OverflowError):
        raise ValueError(f"Invalid event in line {line_number} of the event file.") from None
    return event


def _event_file(config: dict) -> list[dict]:
    portal_url = _https_url(config["portal_url"]) if "portal_url" in config else None
    content = _read_local(config.get("path"), "Event file")
    events = {}
    for line_number, line in enumerate(_complete_lines(content, "Event file"), start=1):
        if not line.strip():
            continue
        event = _parse_event(line, line_number)
        if portal_url:
            event["url"] = portal_url
        events.setdefault(event["key"], event)
    return list(events.values())


def _tool_key(kind: str, tool_id: str, version: str) -> tuple[str, str, str]:
    if (not isinstance(kind, str) or kind not in TOOL_KINDS
            or not isinstance(tool_id, str) or not TOOL_ID_PATTERN.fullmatch(tool_id)
            or not isinstance(version, str) or not TOOL_VERSION_PATTERN.fullmatch(version)):
        raise ValueError
    canonical_id = tool_id.lower() if kind in {"vscode", "homebrew-cask"} else tool_id
    return kind, canonical_id, version


def _advisory_inventory(config: dict) -> list[dict]:
    inventory = _read_local(config.get("inventory_path"), "Werkzeug-Inventar")
    try:
        tools = json.loads(inventory.decode("utf-8"))
        if not isinstance(tools, list) or len(tools) > MAX_EVENT_RECORDS:
            raise ValueError
        installed = set()
        for tool in tools:
            if not isinstance(tool, dict) or set(tool) != {"kind", "id", "version"}:
                raise ValueError
            installed.add(_tool_key(tool["kind"], tool["id"], tool["version"]))
    except (ValueError, RecursionError):
        raise ValueError("The tool inventory must be a JSON list with kind, id and version.") from None

    advisories = _read_local(config.get("advisories_path"), "Advisory file")
    matches = set()
    for line_number, line in enumerate(_complete_lines(advisories, "Advisory file"), start=1):
        if not line.strip():
            continue
        try:
            if len(line) > MAX_EVENT_LINE:
                raise ValueError
            advisory = json.loads(line.decode("utf-8"))
            if not isinstance(advisory, dict) or set(advisory) != {"id", "kind", "tool_id", "version"}:
                raise ValueError
            advisory_id = advisory["id"]
            if not isinstance(advisory_id, str) or not EVENT_ID_PATTERN.fullmatch(advisory_id):
                raise ValueError
            affected = _tool_key(advisory["kind"], advisory["tool_id"], advisory["version"])
        except (ValueError, RecursionError):
            raise ValueError(f"Invalid advisory in line {line_number} of the advisory file.") from None
        if affected in installed:
            matches.add(affected)

    return [{
        "key": "advisory:" + hashlib.sha256("|".join((kind, tool_id, version)).encode("ascii")).hexdigest(),
        "severity": "high",
        "title": "Malicious version matches the tool inventory",
        "action": "Check the installed version and whether it ran. Stop the affected tool and review the access it could reach.",
        "detail": f"{kind}: {tool_id}, Version {version}",
    } for kind, tool_id, version in sorted(matches)]


def collect(config: dict) -> list[dict]:
    """Collect only the DNS name, URL, alarm spool, or inventory named in the config."""
    if config["kind"] == "dns":
        return _dns(config)
    if config["kind"] == "website":
        return _website(config)
    if config["kind"] == "event_file":
        return _event_file(config)
    if config["kind"] == "advisory_inventory":
        return _advisory_inventory(config)
    raise ValueError("Unknown external source.")
