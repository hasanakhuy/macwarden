from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import smtplib
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
import unicodedata
from contextlib import closing, contextmanager
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

LEVELS = {"low": 10, "medium": 20, "high": 30, "critical": 40}
LABELS = {10: "Low", 20: "Medium", 30: "High", 40: "Critical"}
KINDS = {
    "microsoft_defender", "entra_risk", "entra_audit", "mac_defender_health",
    "osv", "gitleaks", "homebrew", "mac_inventory", "dns", "website", "event_file", "advisory_inventory",
}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
RUN_LINK = re.compile(r"(?:raycast|shortcuts)://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{1,300}\Z")
MAILBOX = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\Z")
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    event_key TEXT NOT NULL,
    generation INTEGER NOT NULL DEFAULT 1,
    active INTEGER NOT NULL DEFAULT 1,
    ack INTEGER NOT NULL DEFAULT 0,
    notified INTEGER NOT NULL DEFAULT 0,
    level INTEGER NOT NULL,
    title TEXT NOT NULL,
    action TEXT NOT NULL,
    detail TEXT,
    url TEXT,
    asset TEXT,
    correlation TEXT,
    occurred_at TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    UNIQUE (source, event_key)
);
CREATE TABLE IF NOT EXISTS sources (
    name TEXT PRIMARY KEY,
    last_attempt INTEGER,
    last_success INTEGER,
    failures INTEGER NOT NULL DEFAULT 0,
    failure_since INTEGER,
    error TEXT
);
CREATE TABLE IF NOT EXISTS deliveries (
    group_key TEXT PRIMARY KEY,
    level INTEGER NOT NULL,
    sent_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS local_notices (
    event_id INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    level INTEGER NOT NULL,
    PRIMARY KEY (event_id, generation)
);
"""


def integer(value, label, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{label} must be an integer between {low} and {high}.")
    return value


def private_path(value, label):
    if not isinstance(value, str) or not value:
        raise ValueError(f"{label} is missing.")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise ValueError(f"{label} must be an absolute path.")
    return path


def parse_config(path):
    if path.stat().st_size > 256_000:
        raise ValueError("The configuration file is too large.")
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or config.get("version") != 1:
        raise ValueError("The configuration needs version: 1.")
    state = private_path(config.get("state_dir", "~/Library/Application Support/Macwarden"), "state_dir")
    collectors = config.get("collectors")
    if not isinstance(collectors, list) or not 1 <= len(collectors) <= 64:
        raise ValueError("Configure 1 to 64 sources.")
    names = set()
    for source in collectors:
        if not isinstance(source, dict) or not isinstance(source.get("kind"), str) or source["kind"] not in KINDS:
            raise ValueError("Unknown source kind.")
        name = source.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in names:
            raise ValueError("Sources need unique names made of letters, digits, _ or -.")
        names.add(name)
        interval = integer(source.get("interval_minutes", 30), "interval_minutes", 1, 10080)
        source["interval_minutes"] = interval
        source["failure_after_minutes"] = integer(
            source.get("failure_after_minutes", max(120, interval * 2)), "failure_after_minutes", 1, 43200
        )
    for field in ("digest_interval_hours", "correlation_window_hours"):
        config[field] = integer(config.get(field, 168 if field == "digest_interval_hours" else 24), field, 1, 720)
    for field in ("local_notify", "local_notify_open"):
        if type(config.get(field, False)) is not bool:
            raise ValueError(f"{field} must be true or false.")
    if config.get("notify_via", "system") not in {"system", "swiftbar"}:
        raise ValueError("notify_via must be system or swiftbar.")
    for source in collectors:
        # Internal reference for sources that remember their last state. Not part of the file.
        source["_state_dir"] = str(state)
    link = config.get("run_link")
    if link is not None and (not isinstance(link, str) or not RUN_LINK.fullmatch(link)):
        raise ValueError("run_link must start with raycast:// or shortcuts:// and must not contain spaces.")
    smtp = config.get("smtp")
    if smtp is not None:
        if not isinstance(smtp, dict):
            raise ValueError("smtp must be an object.")
        for field in ("from", "to"):
            if not isinstance(smtp.get(field), str) or not MAILBOX.fullmatch(smtp[field]):
                raise ValueError(f"smtp.{field} needs exactly one email address.")
        if not isinstance(smtp.get("host"), str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", smtp["host"]):
            raise ValueError("smtp.host needs a host name.")
        integer(smtp.get("port", 465), "smtp.port", 1, 65535)
        if smtp.get("mode", "tls") not in {"tls", "starttls"}:
            raise ValueError("smtp.mode must be tls or starttls.")
        if smtp.get("user") and not (smtp.get("password_env") or smtp.get("password_keychain_service")):
            raise ValueError("SMTP authentication is missing the reference to the password.")
        if smtp.get("password_env") and smtp.get("password_keychain_service"):
            raise ValueError("Choose either the keychain or an environment variable for SMTP.")
    return config, state


class Busy(RuntimeError):
    """Another run currently holds the lock."""


def prepare_state(state):
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    metadata = state.lstat()
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
        raise ValueError("The data directory must belong to you, be a directory and have mode 700.")


@contextmanager
def locked_state(state):
    prepare_state(state)
    descriptor = os.open(state / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy("Macwarden is already running.") from None
        db_path = state / "monitor.sqlite3"
        if db_path.is_symlink() or (db_path.exists() and not db_path.is_file()):
            raise ValueError("The state file is not a regular file.")
        with closing(sqlite3.connect(db_path)) as connection:
            connection.row_factory = sqlite3.Row
            connection.executescript(SCHEMA)
            yield connection
    finally:
        os.close(descriptor)


def clean_text(value, size):
    if not isinstance(value, str):
        raise ValueError("A source returned an invalid text field.")
    printable = "".join(" " if unicodedata.category(character) in {"Cc", "Cf", "Cs"} else character for character in value)
    return " ".join(printable.split())[:size]


def signal_values(signal):
    if not isinstance(signal, dict) or signal.get("severity") not in LEVELS:
        raise ValueError("A source returned an invalid signal.")
    result = {}
    for field, length in (
        ("key", 500), ("title", 160), ("action", 300), ("detail", 600),
        ("url", 900), ("asset", 120), ("correlation", 250), ("occurred_at", 45),
    ):
        value = signal.get(field)
        if field in {"key", "title", "action"} and (not isinstance(value, str) or not value.strip() or len(value) > length):
            raise ValueError(f"Signal without a valid {field} field.")
        result[field] = None if value is None else clean_text(value, length)
    if result["url"]:
        url = urlsplit(result["url"])
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            result["url"] = None
    result["level"] = LEVELS[signal["severity"]]
    return result


def put_event(db, source, item, now):
    db.execute(
        """
        INSERT INTO events (
            source, event_key, level, title, action, detail, url, asset, correlation, occurred_at, first_seen, last_seen
        ) VALUES (:source, :key, :level, :title, :action, :detail, :url, :asset, :correlation, :occurred_at, :now, :now)
        ON CONFLICT (source, event_key) DO UPDATE SET
            generation = generation + CASE WHEN active = 0 THEN 1 ELSE 0 END,
            ack = CASE WHEN active = 0 OR excluded.level > level THEN 0 ELSE ack END,
            notified = CASE WHEN active = 0 THEN 0 ELSE notified END,
            first_seen = CASE WHEN active = 0 THEN excluded.first_seen ELSE first_seen END,
            active = 1, level = excluded.level, title = excluded.title, action = excluded.action,
            detail = excluded.detail, url = excluded.url, asset = excluded.asset,
            correlation = excluded.correlation, occurred_at = excluded.occurred_at, last_seen = excluded.last_seen
        """,
        dict(item, source=source, now=now),
    )


def record_snapshot(db, name, signals, now, *, complete=True):
    if len(signals) > 10_000:
        raise ValueError("The source exceeds the limit of 10,000 signals.")
    unique = {}
    for signal in signals:
        item = signal_values(signal)
        previous = unique.get(item["key"])
        if previous is None or item["level"] > previous["level"]:
            unique[item["key"]] = item
    with db:
        if complete:
            active = db.execute("SELECT id, event_key FROM events WHERE source = ? AND active = 1", (name,))
            resolved = [(row["id"],) for row in active if row["event_key"] not in unique]
            db.executemany("UPDATE events SET active = 0 WHERE id = ?", resolved)
        for item in unique.values():
            put_event(db, name, item, now)
        if not complete:
            return
        db.execute(
            """
            INSERT INTO sources (name, last_attempt, last_success) VALUES (?, ?, ?)
            ON CONFLICT (name) DO UPDATE SET last_attempt = excluded.last_attempt, last_success = excluded.last_success,
                failures = 0, failure_since = NULL, error = NULL
            """,
            (name, now, now),
        )
        db.execute("UPDATE events SET active = 0 WHERE source = ?", (f"Status/{name}",))


def record_failure(db, source, error, now):
    name = source["name"]
    # Built-in collectors may raise errors with sanitized diagnostic text.
    detail = clean_text(str(error), 350) if isinstance(error, (RuntimeError, ValueError)) else type(error).__name__
    with db:
        db.execute(
            """
            INSERT INTO sources (name, last_attempt, failures, failure_since, error) VALUES (?, ?, 1, ?, ?)
            ON CONFLICT (name) DO UPDATE SET last_attempt = excluded.last_attempt, failures = failures + 1,
                failure_since = coalesce(failure_since, excluded.failure_since), error = excluded.error
            """,
            (name, now, now, detail),
        )
        row = db.execute("SELECT failures, failure_since FROM sources WHERE name = ?", (name,)).fetchone()
        if row["failures"] >= 2 and now - row["failure_since"] >= source["failure_after_minutes"] * 60:
            put_event(
                db, f"Status/{name}",
                signal_values({
                    "key": "source-failed", "severity": "high", "title": "Monitoring source delivers no data",
                    "action": "Check the source status locally and restore collection.",
                    "detail": detail,
                }),
                now,
            )


def collect(source):
    kind = source["kind"]
    if kind in {"microsoft_defender", "entra_risk", "entra_audit", "mac_defender_health"}:
        from . import microsoft
        return microsoft.collect(source)
    if kind in {"osv", "gitleaks", "homebrew"}:
        from . import developer
        return developer.collect(source)
    if kind == "mac_inventory":
        from . import mac_inventory
        return mac_inventory.collect(source)
    from . import external
    return external.collect(source)


# Sources that finish within seconds. A quick run checks them right away, all others only when due.
LIGHT_KINDS = frozenset({
    "event_file", "dns", "website", "advisory_inventory", "mac_defender_health",
    "microsoft_defender", "entra_audit", "entra_risk",
})


def poll(db, sources, now, *, force=False, force_kinds=(), receiver=collect):
    failed = []
    for source in sources:
        name = source["name"]
        state = db.execute("SELECT last_attempt FROM sources WHERE name = ?", (name,)).fetchone()
        forced = force or source["kind"] in force_kinds
        if not forced and state and 0 <= now - state["last_attempt"] < source["interval_minutes"] * 60:
            continue
        try:
            signals = receiver(source)
            if not isinstance(signals, list):
                raise ValueError("The source did not return a list of signals.")
            complete = not any(isinstance(item, dict) and item.get("incomplete") is True for item in signals)
            record_snapshot(db, name, signals, now, complete=complete)
            if not complete:
                raise RuntimeError("The check was incomplete. Earlier findings stay open.")
        except (RuntimeError, ValueError, OSError) as exc:
            record_failure(db, source, exc, now)
            failed.append(name)
    return failed


def group_id(event):
    return json.dumps(
        ["shared", event["correlation"]] if event["correlation"]
        else ["individual", event["source"], event["event_key"], event["generation"]],
        separators=(",", ":"), ensure_ascii=False,
    )


def group_events(events):
    groups = {}
    for event in events:
        groups.setdefault(group_id(event), []).append(event)
    return groups


def configured_sources(names):
    return [alias for name in names for alias in (name, f"Status/{name}")]


def groups_to_send(db, now, window_hours, digest_hours, names=None):
    with db:
        db.execute("INSERT OR IGNORE INTO settings VALUES ('last_digest', ?)", (now,))
        db.execute("DELETE FROM deliveries WHERE sent_at < ?", (now - window_hours * 3600,))
    last = db.execute("SELECT value FROM settings WHERE key='last_digest'").fetchone()[0]
    digest_due = now >= last + digest_hours * 3600
    scope = ""
    allowed = []
    if names is not None:
        allowed = configured_sources(names)
        scope = " AND source IN (" + ",".join("?" for _ in allowed) + ")"
    pending = db.execute(
        f"""
        SELECT * FROM events WHERE ack=0 AND level>notified AND (
            (active=1 AND level>=30) OR (? AND level=20 AND (active=1 OR last_seen>=?))
        ){scope}
        ORDER BY level DESC, active DESC, id
        """,
        (digest_due, last, *allowed),
    ).fetchall()
    urgent, weekly = {}, {}
    with db:
        for key, events in group_events(pending).items():
            delivered = db.execute("SELECT level FROM deliveries WHERE group_key = ?", (key,)).fetchone()
            if delivered and delivered["level"] >= events[0]["level"]:
                db.executemany("UPDATE events SET notified = level WHERE id = ?", [(event["id"],) for event in events])
                continue
            target = urgent if events[0]["level"] >= 30 else weekly
            target[key] = events
    return urgent, weekly, digest_due


def notification_text(groups):
    lines = []
    for index, events in enumerate(groups.values()):
        if index == 12:
            lines.append(f"{len(groups) - index} more incidents in the local overview.")
            break
        event = events[0]
        sources = ", ".join(sorted({entry["source"] for entry in events}))
        lines.append(f"[{LABELS[event['level']]}] #{event['id']} {event['title']} ({sources})")
        if not event["active"]:
            lines.append("The source no longer reported this finding on its last run.")
        lines.append(f"First step: {event['action']}")
        lines.append("")
    lines.append("Details are in your local Macwarden overview.")
    return "\n".join(lines)


def mark_delivery(db, groups, now, *, digest=False):
    with db:
        for key, events in groups.items():
            db.execute(
                "INSERT INTO deliveries VALUES (?, ?, ?) ON CONFLICT (group_key) DO UPDATE SET level=excluded.level, sent_at=excluded.sent_at",
                (key, events[0]["level"], now),
            )
            db.executemany("UPDATE events SET notified=level WHERE id=?", [(event["id"],) for event in events])
        if digest:
            db.execute("UPDATE settings SET value=? WHERE key='last_digest'", (now,))


def smtp_password(settings):
    service = settings.get("password_keychain_service")
    if service:
        if sys.platform != "darwin" or not isinstance(service, str) or not service.strip():
            raise ValueError("The SMTP keychain service is not available on this system.")
        try:
            result = subprocess.run(
                ["/usr/bin/security", "find-generic-password", "-w", "-s", service],
                env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
                capture_output=True, timeout=8, check=True, text=True,
            )
        except (OSError, subprocess.SubprocessError):
            raise RuntimeError("The SMTP password could not be read from the keychain.") from None
        secret = result.stdout.rstrip("\r\n")
    else:
        name = settings.get("password_env")
        secret = os.environ.get(name, "") if isinstance(name, str) else ""
    if not secret:
        raise ValueError("The SMTP password is not available.")
    return secret


def smtp_send(settings, subject, body):
    message = EmailMessage()
    message["From"] = settings["from"]
    message["To"] = settings["to"]
    message["Subject"] = subject
    message.set_content(body)
    context = ssl.create_default_context()
    mode = settings.get("mode", "tls")
    host, port = settings["host"], settings.get("port", 465 if mode == "tls" else 587)
    try:
        if mode == "tls":
            connection = smtplib.SMTP_SSL(host, port, timeout=15, context=context)
        else:
            connection = smtplib.SMTP(host, port, timeout=15)
        with connection:
            if mode == "starttls":
                connection.ehlo()
                connection.starttls(context=context)
                connection.ehlo()
            if settings.get("user"):
                connection.login(settings["user"], smtp_password(settings))
            connection.send_message(message)
    except (OSError, smtplib.SMTPException):
        raise RuntimeError("SMTP delivery failed. The alerts stay queued for another attempt.") from None


def notify(db, config, now=None, *, sender=smtp_send):
    if "smtp" not in config or config["smtp"] is None:
        return 0
    now = int(time.time()) if now is None else now
    names = [source["name"] for source in config["collectors"]] if "collectors" in config else None
    urgent, weekly, digest_due = groups_to_send(
        db, now, config["correlation_window_hours"], config["digest_interval_hours"], names
    )
    if urgent:
        sender(config["smtp"], f"Macwarden: {len(urgent)} urgent incidents", notification_text(urgent))
        mark_delivery(db, urgent, now)
    if weekly:
        sender(config["smtp"], f"Macwarden: weekly summary ({len(weekly)})", notification_text(weekly))
    if digest_due:
        mark_delivery(db, weekly, now, digest=True)
    return len(urgent) + len(weekly)


NOTIFIER_PATH = "/opt/homebrew/bin:/usr/local/bin"
NOTICE_GROUP = "local.macwarden"


def _notice_text(value, size):
    """Shortens a text for the notification. terminal-notifier reads leading special characters as an option."""
    text = clean_text(value, size)
    if len(clean_text(value, size + 1)) > size:
        text = text[: size - 1].rstrip() + "…"
    return text if text[:1].isalnum() else "Alert: " + text


def mac_notification(title, subtitle, message, report=None):
    """Shows a macOS notification. With terminal-notifier a click opens the local overview.

    Every text is passed as its own argument and is never evaluated as a command.
    """
    if sys.platform != "darwin":
        raise RuntimeError("Local notifications exist only on macOS.")
    title, subtitle, message = _notice_text(title, 60), _notice_text(subtitle, 90), _notice_text(message, 260)
    commands = []
    notifier = shutil.which("terminal-notifier", path=NOTIFIER_PATH)
    if notifier:
        rich = [
            notifier, "-title", title, "-subtitle", subtitle, "-message", message,
            "-group", NOTICE_GROUP, "-sound", "default",
        ]
        if report is not None and Path(report).is_file():
            rich.extend(["-open", Path(report).resolve().as_uri()])
        commands.append(rich)
    plain = ["/usr/bin/osascript"]
    for line in (
        "on run argv",
        'display notification (item 3 of argv) with title (item 1 of argv) subtitle (item 2 of argv) sound name "default"',
        "end run",
    ):
        plain.extend(["-e", line])
    commands.append([*plain, title, subtitle, message])
    # If terminal-notifier fails, for example for lack of permission, Script Editor shows the same texts.
    for command in commands:
        try:
            subprocess.run(
                command, env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=True,
            )
            return Path(command[0]).name
        except (OSError, subprocess.SubprocessError):
            continue
    raise RuntimeError("The macOS notification could not be shown.")


# SwiftBar finds a plugin by the name before the first dot, not by the full file name.
SWIFTBAR_PLUGIN = "macwarden"


def swiftbar_notification(title, subtitle, message, report=None):
    """Sends the notification through SwiftBar. A click on it opens the local overview."""
    if sys.platform != "darwin":
        raise RuntimeError("Local notifications exist only on macOS.")
    fields = {
        "plugin": SWIFTBAR_PLUGIN, "title": _notice_text(title, 60),
        "subtitle": _notice_text(subtitle, 90), "body": _notice_text(message, 260),
    }
    if report is not None and Path(report).is_file():
        fields["href"] = Path(report).resolve().as_uri()
    try:
        subprocess.run(
            ["/usr/bin/open", "-g", "swiftbar://notify?" + urlencode(fields, quote_via=quote)],
            env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("SwiftBar did not accept the notification.") from None
    return "SwiftBar"


def send_notice(config, title, subtitle, message, report=None):
    """Picks the channel from the configuration and falls back to the system notification on failure."""
    if config.get("notify_via") == "swiftbar":
        try:
            return swiftbar_notification(title, subtitle, message, report)
        except RuntimeError:
            pass
    return mac_notification(title, subtitle, message, report)


def open_report(report):
    """Opens the local overview in the default browser."""
    if sys.platform != "darwin" or report is None or not Path(report).is_file():
        return False
    try:
        subprocess.run(
            ["/usr/bin/open", str(Path(report).resolve())], env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return True


def local_notify(db, config, *, report=None, sender=None, opener=open_report):
    """Reports new open incidents of level high or above once, locally. Returns the number of incidents reported.

    With local_notify_open the local overview opens as well, so the incident can be read there.
    """
    if config.get("local_notify") is not True:
        return 0
    allowed = configured_sources([source["name"] for source in config["collectors"]])
    marks = ",".join("?" for _ in allowed)
    pending = db.execute(
        f"""
        SELECT events.* FROM events
        LEFT JOIN local_notices AS seen ON seen.event_id = events.id AND seen.generation = events.generation
        WHERE events.active = 1 AND events.ack = 0 AND events.level >= 30 AND events.source IN ({marks})
            AND (seen.level IS NULL OR seen.level < events.level)
        ORDER BY events.level DESC, events.id
        """,
        allowed,
    ).fetchall()
    groups = group_events(pending)
    if not groups:
        return 0
    lead = next(iter(groups.values()))[0]
    count = len(groups)
    title = f"Macwarden: {LABELS[lead['level']]} severity"
    subtitle = lead["title"] if count == 1 else f"{lead['title']} and {count - 1} more"
    where = f"{lead['source']}: {lead['detail']}" if lead["detail"] else f"Source {lead['source']}"
    message = f"{where.rstrip('.')}. First: {lead['action']}"
    try:
        if sender is None:
            send_notice(config, title, subtitle, message, report)
        else:
            sender(title, subtitle, message, report)
    except RuntimeError:
        return 0
    if config.get("local_notify_open") is True:
        opener(report)
    with db:
        db.executemany(
            "INSERT INTO local_notices VALUES (?, ?, ?) ON CONFLICT (event_id, generation) DO UPDATE SET level = excluded.level",
            [(event["id"], event["generation"], event["level"]) for event in pending],
        )
    return count
