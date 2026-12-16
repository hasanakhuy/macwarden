from __future__ import annotations

import fcntl
import json
import os
import re
import sqlite3
import stat
import subprocess
import sys
import unicodedata
from contextlib import closing, contextmanager
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

LEVELS = {"low": 10, "medium": 20, "high": 30, "critical": 40}
LABELS = {10: "Low", 20: "Medium", 30: "High", 40: "Critical"}
KINDS = {
    "osv", "python_packages", "gitleaks", "homebrew", "mac_inventory", "system_updates", "open_ports", "background_items",
    "trusted_certificates", "system_protection", "startup_files", "extensions", "credential_files", "backups", "dns",
}
MAX_SOURCES = 256
# Source kinds of earlier versions. "enable" drops them from a configuration instead of failing on it.
RETIRED_KINDS = {
    "event_file", "website", "advisory_inventory", "mac_defender_health", "microsoft_defender", "entra_audit", "entra_risk",
}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}\Z")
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
CREATE TABLE IF NOT EXISTS checked (
    name TEXT PRIMARY KEY,
    note TEXT NOT NULL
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
    if not isinstance(collectors, list) or not 1 <= len(collectors) <= MAX_SOURCES:
        raise ValueError(f"Configure 1 to {MAX_SOURCES} sources.")
    names = set()
    for source in collectors:
        if not isinstance(source, dict) or not isinstance(source.get("kind"), str) or source["kind"] not in KINDS:
            kind = source.get("kind") if isinstance(source, dict) else None
            if kind in RETIRED_KINDS:
                raise ValueError(f"The source kind {kind} no longer exists. Run: macwarden enable")
            raise ValueError("Unknown source kind.")
        name = source.get("name")
        if not isinstance(name, str) or not NAME.fullmatch(name) or name in names:
            raise ValueError("Sources need unique names made of letters, digits, _ or -.")
        names.add(name)
        if "priority" in source:
            integer(source["priority"], "priority", 1, 3)
        interval = integer(source.get("interval_minutes", 30), "interval_minutes", 1, 10080)
        source["interval_minutes"] = interval
        source["failure_after_minutes"] = integer(
            source.get("failure_after_minutes", max(120, interval * 2)), "failure_after_minutes", 1, 43200
        )
    for field in ("local_notify", "local_notify_open"):
        if type(config.get(field, False)) is not bool:
            raise ValueError(f"{field} must be true or false.")
    if config.get("notify_via", "system") not in {"system", "swiftbar"}:
        raise ValueError("notify_via must be system or swiftbar.")
    for source in collectors:
        # Internal reference for sources that remember their last state. Not part of the file.
        source["_state_dir"] = str(state)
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


@contextmanager
def reading_state(state):
    """For looking only. Takes no lock and opens the data read-only, so it works while a run is in progress."""
    db_path = Path(state) / "monitor.sqlite3"
    if db_path.is_symlink() or not db_path.is_file():
        raise ValueError("Nothing has been checked yet. Run: macwarden check")
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
        connection.row_factory = sqlite3.Row
        yield connection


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
    if kind in {"osv", "python_packages", "gitleaks", "homebrew"}:
        from . import developer
        return developer.collect(source)
    if kind == "mac_inventory":
        from . import mac_inventory
        return mac_inventory.collect(source)
    if kind in {
        "system_updates", "open_ports", "background_items", "trusted_certificates",
        "system_protection", "startup_files", "extensions", "credential_files", "backups",
    }:
        from . import system
        return system.collect(source)
    from . import external
    return external.collect(source)


# Sources that finish within seconds. A quick run checks them right away, all others only when due.
LIGHT_KINDS = frozenset({
    "dns", "system_updates", "open_ports", "background_items", "trusted_certificates",
    "system_protection", "startup_files", "extensions", "credential_files", "backups",
})


def poll(db, sources, now, *, force=False, force_kinds=(), receiver=collect, progress=None):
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
            # What the check looked at this time, in a sentence, so a healthy tile can say what "healthy" covers.
            note = source.pop("_checked", None)
            if isinstance(note, str) and note.strip():
                with db:
                    db.execute(
                        "INSERT INTO checked VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET note = excluded.note",
                        (name, clean_text(note, 400)),
                    )
            if not complete:
                raise RuntimeError("The check was incomplete. Earlier findings stay open.")
        except (RuntimeError, ValueError, OSError) as exc:
            record_failure(db, source, exc, now)
            failed.append(name)
        except Exception as exc:  # noqa: BLE001 - one broken check must never stop the others or the overview
            record_failure(db, source, RuntimeError(f"Unexpected error in this check: {type(exc).__name__}."), now)
            failed.append(name)
        if progress:
            progress()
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


def _notice_text(value, size):
    """Shortens a text for the notification."""
    text = clean_text(value, size)
    if len(clean_text(value, size + 1)) > size:
        text = text[: size - 1].rstrip() + "…"
    return text if text[:1].isalnum() else "Alert: " + text


def mac_notification(title, subtitle, message, report=None):
    """Shows a macOS notification through the built-in osascript.

    Every text is passed as its own argument and is never evaluated as a command.
    """
    if sys.platform != "darwin":
        raise RuntimeError("Local notifications exist only on macOS.")
    command = ["/usr/bin/osascript"]
    for line in (
        "on run argv",
        'display notification (item 3 of argv) with title (item 1 of argv) subtitle (item 2 of argv) sound name "default"',
        "end run",
    ):
        command.extend(["-e", line])
    command.extend([_notice_text(title, 60), _notice_text(subtitle, 90), _notice_text(message, 260)])
    try:
        subprocess.run(
            command, env={"PATH": "/usr/bin:/bin", "HOME": str(Path.home())},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("The macOS notification could not be shown.") from None
    return "osascript"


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
