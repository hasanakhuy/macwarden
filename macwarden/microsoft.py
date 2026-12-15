"""Read-only Microsoft security signals. Store only what helps triage a finding."""

import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPException
from pathlib import Path
from shutil import which
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID


GRAPH_HOST = "graph.microsoft.com"
GRAPH_ROOT = f"https://{GRAPH_HOST}/v1.0"
DEFAULT_SECRET_ENV = "MACWARDEN_GRAPH_SECRET"
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"
ROLE_OPERATIONS = {"add member to role", "add eligible member to role"}
APP_ROLE_OPERATION = "add app role assignment to the service principal"
CONSENT_OPERATIONS = {"consent to application", "add delegated permission grant"}
DEFAULT_AUDIT_OPERATIONS = sorted(ROLE_OPERATIONS | CONSENT_OPERATIONS | {APP_ROLE_OPERATION})


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # A redirect must never forward an application secret or bearer token.
        return None


def _read_json(request: Request, label: str) -> dict:
    try:
        with build_opener(NoRedirect()).open(request, timeout=20) as response:
            data = response.read(4 * 1024 * 1024 + 1)
    except HTTPError as exc:
        code = exc.code
        exc.close()
        explanations = {
            400: "Request rejected. Check the settings of the Microsoft connection.",
            401: "Sign-in rejected. Check the application credentials.",
            403: "Access denied. Check read permissions, admin consent and licence.",
            429: "Rate limit reached. Trying again on the next run.",
        }
        message = explanations.get(code, "Microsoft request failed.")
        raise RuntimeError(f"{label} (HTTP {code}). {message}") from None
    except (URLError, OSError, HTTPException):
        raise RuntimeError(f"{label} is not reachable over HTTPS.") from None
    if len(data) > 4 * 1024 * 1024:
        raise RuntimeError(f"{label} returned an oversized response.")
    try:
        payload = json.loads(data)
    except ValueError:
        raise RuntimeError(f"{label} returned no valid JSON.") from None
    if not isinstance(payload, dict):
        raise RuntimeError(f"{label} returned an unexpected JSON format.")
    return payload


def _guid(config: dict, key: str) -> str:
    try:
        return str(UUID(config[key]))
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError(f"{key} must be a valid GUID.") from None


def _local_read(arguments: list[str], label: str) -> bytes:
    environment = {"PATH": SYSTEM_PATH, "LANG": "en_US.UTF-8"}
    if "HOME" in os.environ:
        environment["HOME"] = os.environ["HOME"]
    try:
        result = subprocess.run(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=15,
            env=environment,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(f"{label} is not available locally.") from None
    if result.returncode != 0:
        raise RuntimeError(f"{label} failed (exit code {result.returncode}).")
    return result.stdout


def _client_secret(config: dict) -> str:
    if "secret_keychain_service" in config:
        service = config["secret_keychain_service"]
        if not isinstance(service, str) or not service.strip() or len(service) > 255:
            raise ValueError("secret_keychain_service needs a valid service name.")
        if "secret_env" in config:
            raise ValueError("Give exactly one secret source for Graph.")
        raw_secret = _local_read(
            ["/usr/bin/security", "find-generic-password", "-w", "-s", service],
            "Reading the Graph secret from the macOS keychain",
        )
        try:
            secret = raw_secret.decode("utf-8").removesuffix("\n")
        except UnicodeError:
            raise RuntimeError("The keychain secret is not valid text.") from None
    else:
        variable = config.get("secret_env", DEFAULT_SECRET_ENV)
        if not isinstance(variable, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", variable):
            raise ValueError("secret_env needs a valid variable name.")
        secret = os.environ.get(variable, "")
    if not secret.strip():
        raise RuntimeError("The Graph application secret is not available.")
    return secret


def _access_token(config: dict) -> str:
    tenant = _guid(config, "tenant_id")
    client = _guid(config, "client_id")
    credentials = urlencode({
        "client_id": client,
        "client_secret": _client_secret(config),
        "scope": f"https://{GRAPH_HOST}/.default",
        "grant_type": "client_credentials",
    }).encode("ascii")
    request = Request(
        f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        data=credentials,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    token = _read_json(request, "Microsoft Graph sign-in").get("access_token")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token):
        raise RuntimeError("Microsoft Graph returned no usable access token.")
    return token


def _graph_items(config: dict, path: str, query: dict, label: str):
    token = _access_token(config)
    url = f"{GRAPH_ROOT}{path}?{urlencode(query)}"
    expected_path = f"/v1.0{path}".lower()
    seen_urls = set()
    while url:
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or parts.netloc.lower() != GRAPH_HOST
            or parts.path.lower() != expected_path
            or parts.fragment
        ):
            raise RuntimeError(f"{label} returned an invalid link to the next page.")
        if url in seen_urls or len(seen_urls) >= 100:
            raise RuntimeError(f"{label} could not be read completely (pagination).")
        seen_urls.add(url)
        request = Request(url, headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "Prefer": "include-unknown-enum-members",
        })
        payload = _read_json(request, label)
        values = payload.get("value")
        if not isinstance(values, list) or not all(isinstance(item, dict) for item in values):
            raise RuntimeError(f"{label} returned no valid result list.")
        yield from values
        url = payload.get("@odata.nextLink", "")
        if not isinstance(url, str):
            raise RuntimeError(f"{label} returned an invalid link to the next page.")


def _text(data: dict, key: str) -> str:
    value = data.get(key)
    return value if isinstance(value, str) else ""


def _defender(config: dict) -> list[dict]:
    items = _graph_items(config, "/security/incidents", {
        "$filter": "status ne 'resolved' and status ne 'redirected'",
        "$top": 25,
    }, "Defender-Incidents")
    findings = []
    for item in items:
        status = _text(item, "status").lower()
        classification = _text(item, "classification").lower()
        if status in {"resolved", "redirected"} or classification in {"falsepositive", "informationalexpectedactivity"}:
            continue
        severity = _text(item, "severity").lower()
        determination = _text(item, "determination").lower()
        if determination == "malware":
            title = "Defender reports malware"
            action = "Check execution in the Defender portal. If execution is confirmed, isolate the Mac and check reachable credentials."
        elif determination in {"compromiseduser", "malicioususeractivity", "phishing"}:
            title = "Defender reports an identity or mail incident"
            action = "Check affected accounts and consents in the Defender portal. If misuse is confirmed, revoke sessions and affected tokens."
        else:
            title = "Open Defender incident"
            action = "Open the incident in the Defender portal, check affected devices and accounts and contain it if misuse is confirmed."
        if severity not in {"high", "medium"}:
            if classification != "truepositive" or determination not in {"malware", "compromiseduser", "malicioususeractivity"}:
                continue
            severity = "medium"
        incident_id = _text(item, "id")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", incident_id):
            raise RuntimeError("Defender returned an invalid incident ID.")
        portal = f"https://security.microsoft.com/incident2/{incident_id}/overview"
        if config.get("tenant_id"):
            portal += f"?tid={_guid(config, 'tenant_id')}"
        event = {
            "key": f"incident:{incident_id}",
            "severity": severity,
            "title": title,
            "action": action,
            "detail": f"Microsoft-Defender-Incident {incident_id}",
            "url": portal,
            "asset": config.get("asset", "Own Microsoft 365 tenant"),
        }
        created = _text(item, "createdDateTime")
        if created:
            event["occurred_at"] = created
        findings.append(event)
    return findings


def _entra(config: dict) -> list[dict]:
    items = _graph_items(config, "/identityProtection/riskyUsers", {
        "$select": "id,isDeleted,riskLevel,riskState,riskLastUpdatedDateTime",
        "$top": 100,
    }, "Entra ID Protection")
    findings = []
    for item in items:
        state = _text(item, "riskState").lower()
        level = _text(item, "riskLevel").lower()
        if item.get("isDeleted") is True or (state != "confirmedcompromised" and (state != "atrisk" or level != "high")):
            continue
        subject = _guid(item, "id")
        confirmed = state == "confirmedcompromised"
        event = {
            "key": f"user-risk:{subject}",
            "severity": "critical" if confirmed else "high",
            "title": "Confirmed compromised Entra account" if confirmed else "High Entra user risk",
            "action": "Check in Entra under ID Protection → Risky users. If misuse is confirmed, block the account, revoke sessions and review app access.",
            "detail": f"Entra-Objekt-ID {subject}",
            "url": "https://entra.microsoft.com/",
            "asset": config.get("asset", "Own Entra tenant"),
        }
        updated = _text(item, "riskLastUpdatedDateTime")
        if updated:
            event["occurred_at"] = updated
        findings.append(event)
    return findings


def _entra_audit(config: dict) -> list[dict]:
    hours = config.get("lookback_hours", 72)
    if type(hours) is not int or not 1 <= hours <= 720:
        raise ValueError("lookback_hours must be between 1 and 720 hours.")
    operations = config.get("operations", DEFAULT_AUDIT_OPERATIONS)
    if (
        not isinstance(operations, list)
        or not operations
        or not all(isinstance(item, str) and item.strip() for item in operations)
    ):
        raise ValueError("operations must be a non-empty list of exact Entra operation names.")
    allowed = {item.strip().casefold() for item in operations}
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    start_utc = start.strftime("%Y-%m-%dT%H:%M:%SZ")
    items = _graph_items(config, "/auditLogs/directoryAudits", {
        "$filter": f"activityDateTime ge {start_utc}",
        "$select": "id,correlationId,activityDateTime,activityDisplayName,result",
        "$top": 100,
    }, "Entra-Verzeichnisaudit")
    findings = []
    for item in items:
        activity = _text(item, "activityDisplayName").strip()
        operation = activity.casefold()
        if operation not in allowed or _text(item, "result").lower() != "success":
            continue
        event_id = _text(item, "id")
        occurred_at = _text(item, "activityDateTime")
        if not event_id or not occurred_at:
            raise RuntimeError("An Entra audit event has no ID or timestamp.")
        if operation in ROLE_OPERATIONS:
            severity = "high"
            title = "Entra directory role assigned"
            action = "Check in Entra → Audit logs who assigned the role to whom. Remove unintended permissions and investigate the change."
        elif operation == APP_ROLE_OPERATION or operation in CONSENT_OPERATIONS:
            severity = "high" if operation == APP_ROLE_OPERATION else "medium"
            title = "Entra app permission granted"
            action = "Check the app and the granted permissions in the Entra audit log. Revoke unexpected consents and review related actions."
        else:
            severity = "medium"
            title = "Monitored Entra directory change"
            action = "Compare the configured operation in the Entra audit log with the planned changes."
        event = {
            "key": f"audit:{sha256(event_id.encode()).hexdigest()[:32]}",
            "severity": severity,
            "title": title,
            "detail": activity,
            "action": action,
            "asset": config.get("asset", "Own Entra tenant"),
            "url": "https://entra.microsoft.com/",
            "occurred_at": occurred_at,
        }
        try:
            correlation = UUID(_text(item, "correlationId"))
        except ValueError:
            pass
        else:
            if correlation.int:
                event["correlation"] = f"entra-audit:{correlation}"
        findings.append(event)
    return findings


def _mac_health(config: dict) -> list[dict]:
    binary = config.get("binary")
    if binary is not None and (not isinstance(binary, str) or not Path(binary).is_absolute()):
        raise ValueError("binary must be an absolute path to the Defender CLI.")
    binary = binary or which("mdatp", path=SYSTEM_PATH)
    if not binary:
        raise RuntimeError("Defender CLI mdatp not found.")
    try:
        health = json.loads(_local_read([binary, "health", "--output", "json"], "Reading the Defender status"))
    except ValueError:
        raise RuntimeError("mdatp health returned no valid JSON.") from None
    if not isinstance(health, dict) or type(health.get("healthy")) is not bool:
        raise RuntimeError("mdatp health returned no usable device status.")
    negative_flags = {
        "healthy": "Sensor reports an error",
        "licensed": "Onboarding or licence missing",
        "real_time_protection_enabled": "Real-time protection disabled",
        "real_time_protection_available": "Real-time protection not available",
        "full_disk_access_enabled": "Full disk access missing",
    }
    problems = [problem for field, problem in negative_flags.items() if health.get(field) is False]
    if not problems:
        return []
    return [{
        "key": "defender-health",
        "severity": "high",
        "title": "Defender protection on the Mac is limited",
        "detail": ". ".join(problems),
        "action": "Check the Defender status and assigned Intune profiles. Confirm onboarding and sensor before the next work with customer access.",
        "asset": config.get("asset", "This Mac"),
    }]


def collect(config: dict) -> list[dict]:
    collectors = {
        "microsoft_defender": _defender,
        "entra_risk": _entra,
        "entra_audit": _entra_audit,
        "mac_defender_health": _mac_health,
    }
    kind = config.get("kind")
    if kind not in collectors:
        raise ValueError("Unknown Microsoft source.")
    return collectors[kind](config)
