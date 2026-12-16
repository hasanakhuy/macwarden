"""Read-only check of DNS records against the values you expect."""

import ipaddress
import re
import subprocess


DNS_TYPES = {"A", "AAAA", "CNAME", "MX", "NS"}
LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DNS_STATUS_PATTERN = re.compile(r"^;; ->>HEADER<<- .*?\bstatus:\s+([A-Z]+)", re.M)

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
    config["_checked"] = f"The resolver answered {', '.join(sorted(actual))[:200] or 'nothing'}; expected {', '.join(sorted(baseline))[:200]}."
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


def collect(config: dict) -> list[dict]:
    """Collect only the DNS name given in the config."""
    if config["kind"] == "dns":
        return _dns(config)
    raise ValueError("Unknown external source.")
