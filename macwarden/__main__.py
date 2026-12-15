from __future__ import annotations

import argparse
import fcntl
import json
import os
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, menubar, setup
from .core import (
    LABELS, LIGHT_KINDS, Busy, configured_sources, local_notify, locked_state, notify, open_report, parse_config, poll,
    prepare_state, record_snapshot, send_notice, smtp_send,
)
from .report import stamp, write_report, write_status
from .setup import (
    DEFAULT_STATE, TOOL_PATH, add_local_checks, add_sources, agent_plist, default_config, init_config, local_check,
    stage_agent, write_private_json,
)

ROOT = Path(__file__).resolve().parents[1]
DEMO = {
    "mac-protection": [{
        "key": "demo-endpoint", "severity": "high", "title": "Verified malware finding on the Mac",
        "action": "Check for possible execution. If in doubt, isolate the Mac and revoke affected tokens.",
        "detail": "Example of an antivirus alert entered by hand.", "correlation": "demo-mac-incident",
    }],
    "customer-channel": [{
        "key": "demo-customer", "severity": "high", "title": "Customer token used unexpectedly",
        "action": "Have the token revoked in the customer tenant and check the audit events.",
        "detail": "Example of an alert confirmed by the customer.", "correlation": "demo-mac-incident",
    }],
    "package-scan": [{
        "key": "demo-package", "severity": "high", "title": "Known malicious package matches an installable version",
        "action": "Stop the installation and check whether this version has already run.",
    }],
    "leak-alerts": [{
        "key": "demo-leak", "severity": "medium", "title": "Business address in a published leak",
        "action": "Check the affected account and replace reused credentials.",
        "detail": "Example of a leak notice verified by the user.",
    }],
    "website-dns": [],
}


DEMO_SOURCES = [
    {"kind": "event_file", "name": "mac-protection", "interval_minutes": 15},
    {"kind": "event_file", "name": "customer-channel", "interval_minutes": 15},
    {"kind": "osv", "name": "package-scan", "interval_minutes": 1440, "lockfiles": ["/example/shop/package-lock.json"]},
    {"kind": "event_file", "name": "leak-alerts", "interval_minutes": 60},
    {"kind": "dns", "name": "website-dns", "interval_minutes": 60, "hostname": "company.example", "record_type": "MX"},
    {"kind": "entra_audit", "name": "entra-audit", "interval_minutes": 30},
]


def view(db, names, show_all=False):
    names = list(names)
    if show_all:
        events = db.execute("SELECT * FROM events ORDER BY level DESC, id").fetchall()
    else:
        allowed = configured_sources(names)
        placeholders = ",".join("?" for _ in allowed)
        events = db.execute(
            f"SELECT * FROM events WHERE active=1 AND ack=0 AND source IN ({placeholders}) ORDER BY level DESC, id",
            allowed,
        ).fetchall()
    known = {row["name"]: row for row in db.execute("SELECT * FROM sources ORDER BY name")}
    sources = [known.get(name, {"name": name, "last_success": None, "error": None}) for name in names]
    return events, sources


def acknowledged_count(db, names):
    """Counts open findings that you have already acknowledged."""
    allowed = configured_sources(list(names))
    marks = ",".join("?" for _ in allowed)
    return db.execute(f"SELECT COUNT(*) FROM events WHERE active=1 AND ack=1 AND source IN ({marks})", allowed).fetchone()[0]


def print_view(events, sources):
    print("Open findings and history" if any(not event["active"] or event["ack"] for event in events) else "Open findings")
    if not events:
        print("  None.")
    for event in events:
        state = " · resolved" if not event["active"] else " · acknowledged" if event["ack"] else ""
        print(f"  #{event['id']}  {LABELS[event['level']]}  {event['source']}  {event['title']}{state}")
        print(f"       {event['action']}")
        if event["detail"]:
            print(f"       {event['detail']}")
        if event["occurred_at"]:
            print(f"       Event time: {event['occurred_at']}")
        if event["url"]:
            print(f"       {event['url']}")
    print("\nSource status")
    for source in sources:
        message = source["error"] or ("OK" if source["last_success"] else "Not checked yet")
        print(f"  {source['name']}  ·  {message}  ·  last OK: {stamp(source['last_success'])}")


def launch_agent(config, state):
    sys.stdout.buffer.write(agent_plist(config, state, ROOT))


def ingest(config, name, event_type, event_id, occurred_at):
    from .external import EVENT_ID_PATTERN, EVENT_TYPES, MAX_EVENT_FILE, MAX_EVENT_RECORDS, _parse_event

    source = next((item for item in config["collectors"] if item["kind"] == "event_file" and item["name"] == name), None)
    if source is None:
        raise ValueError("No event_file source with this name is configured.")
    if event_type not in EVENT_TYPES or not EVENT_ID_PATTERN.fullmatch(event_id):
        raise ValueError(f"Invalid type or invalid ID. Available types: {', '.join(EVENT_TYPES)}")
    value = source.get("path")
    if not isinstance(value, str) or not value.startswith(("/", "~/")):
        raise ValueError("The event file needs an absolute path or ~/.")
    path = Path(value).expanduser()
    record = {"id": event_id, "type": event_type}
    if occurred_at:
        record["occurred_at"] = occurred_at
    encoded = json.dumps(record, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
    if len(encoded) > 1024:
        raise ValueError("The event record is too large.")
    _parse_event(encoded, 1)
    descriptor = os.open(path, os.O_APPEND | os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(descriptor, "r+b", buffering=0) as spool:
        fcntl.flock(spool, fcntl.LOCK_EX | fcntl.LOCK_NB)
        metadata = os.fstat(spool.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or metadata.st_mode & 0o077:
            raise ValueError("The local event file must belong to you and have mode 600.")
        if metadata.st_size + len(encoded) > MAX_EVENT_FILE:
            raise ValueError("Event file full. Archive processed records first.")
        content = spool.read(MAX_EVENT_FILE + 1)
        if content and not content.endswith(b"\n"):
            raise ValueError("The event file ends with an incomplete record.")
        if content.count(b"\n") >= MAX_EVENT_RECORDS:
            raise ValueError("Event file full. Archive processed records first.")
        if spool.write(encoded) != len(encoded):
            raise OSError("The event record was written incompletely.")
        os.fsync(spool.fileno())


def run_pass(db, config, state, now, *, force=False, quick=False, html=None, no_notify=False):
    """One pass: check due sources, write the overview, notify. Returns the exit code."""
    names = [source["name"] for source in config["collectors"]]
    failed = poll(db, config["collectors"], now, force=force, force_kinds=LIGHT_KINDS if quick else ())
    report_failed = False
    if html:
        events, sources = view(db, names)
        try:
            write_report(
                html, events, sources, now, collectors=config["collectors"],
                acknowledged=acknowledged_count(db, names),
            )
            write_status(html.with_name("status.json"), events, sources, now, collectors=config["collectors"])
        except OSError:
            report_failed = True
            print("The local HTML overview could not be written.", file=sys.stderr)
    sent = 0 if no_notify else notify(db, config, now)
    shown = 0 if no_notify else local_notify(db, config, report=state / "status.html")
    print(f"Run finished. {sent} incidents delivered.")
    if shown:
        print(f"{shown} urgent incidents shown as a macOS notification.")
    if failed:
        print(f"Sources with errors: {', '.join(failed)}", file=sys.stderr)
    return 1 if failed or report_failed else 0


def manual_check(config, state, *, full=False, pause=time.sleep):
    """Immediate run for terminal and menu bar. If the agent is running, it waits once briefly."""
    prepare_state(state)
    marker = state / "manual-run"
    marker.touch()
    try:
        for attempt in (1, 2):
            try:
                with locked_state(state) as db:
                    code = run_pass(
                        db, config, state, int(time.time()), force=full, quick=not full, html=state / "status.html",
                    )
                # The menu bar item shows "checked" for a moment, so a click has a visible result.
                (state / "manual-done").touch()
                return code
            except Busy:
                if attempt == 2:
                    raise
                pause(20)
    finally:
        marker.unlink(missing_ok=True)


def step(text):
    print(f"  ✓ {text}")


def note(text):
    print(f"  • {text}")


def wait_for_report(state, since, *, seconds=150, pause=time.sleep):
    """Waits for the agent's first report."""
    for _ in range(seconds):
        try:
            if json.loads((state / "status.json").read_text(encoding="utf-8"))["generated"] >= since:
                return True
        except (OSError, ValueError, KeyError, TypeError):
            pass
        pause(1)
    return False


def enable(args, *, run=setup.system, home=None, pause=time.sleep, opener=open_report):
    """Creates the configuration if needed, loads the agent and sets up the menu bar."""
    if sys.platform != "darwin":
        raise RuntimeError("enable sets up a macOS LaunchAgent and runs only on macOS.")
    home = Path(home or Path.home())
    state = (args.state_dir or Path(DEFAULT_STATE)).expanduser().absolute()
    config_path = args.config.expanduser().absolute() if args.config else state / "monitor.json"
    print("Enabling Macwarden")
    if config_path.exists():
        _config, state = parse_config(config_path)
        step(f"Configuration found, left as it is: {config_path}")
    else:
        homebrew = not args.no_homebrew and bool(shutil.which("brew", path=TOOL_PATH))
        init_config(config_path, state, homebrew=False)
        add_local_checks(config_path, homebrew=homebrew)
        document = json.loads(config_path.read_text(encoding="utf-8"))
        for source in document["collectors"]:
            if source["kind"] == "homebrew":
                # Formulae without a usable source address appear as a note and do not block the run.
                source["tolerate_skipped"] = True
        document["local_notify"] = True
        write_private_json(config_path, document)
        step(f"Configuration created: {config_path}")
    from .external import dns_baseline
    added, skipped = add_sources(
        config_path, repositories=args.repo, lockfiles=args.lockfile, domains=args.domain, lookup=dns_baseline,
    )
    if added:
        step("New checks: " + ", ".join(added))
    for text in skipped:
        note(text)
    config, state = parse_config(config_path)
    step("Checking: " + ", ".join(source["name"] for source in config["collectors"]))
    for name, result, message in local_check(config, state):
        if result is False:
            note(f"{name}: {message}")
    kinds = {source["kind"] for source in config["collectors"]}
    wanted = [tool for kind, tool in (("gitleaks", "gitleaks"), ("osv", "osv-scanner")) if kind in kinds
              and not shutil.which(tool, path=TOOL_PATH)]
    if wanted:
        note("A tool is still missing for these checks: brew install " + " ".join(wanted))

    started = int(time.time())
    plist = setup.load_agent(config_path, state, preview=args.no_notify, home=home, run=run, pause=pause)
    step(f"Background service loaded: {plist}")

    if not args.no_menubar:
        try:
            plugin = menubar.install(config_path, state, ROOT, sys.executable, run=run, home=home)
        except (OSError, RuntimeError) as problem:
            # The monitor works without the menu bar item. The error must not abort enabling.
            plugin = False
            note(f"Menu bar not set up: {problem}")
        if plugin is False:
            pass
        elif plugin:
            step(f"Menu bar set up: {plugin}")
            note("If the shield does not appear, quit SwiftBar once and open it again.")
        else:
            note("For the shield in the menu bar: brew install --cask swiftbar, then macwarden enable")

    if not args.no_wait:
        print("  … the first run is checking everything now. This usually takes less than two minutes.")
        if wait_for_report(state, started, pause=pause):
            step("The first report is ready.")
            if not args.no_open:
                opener(state / "status.html")
        else:
            note("The first report needs more time. It will appear by itself: macwarden open")
    print(
        "\nEnabled. Macwarden checks after every login and then every 15 minutes.\n"
        "  Open the overview    macwarden open\n"
        "  Check right now      macwarden check\n"
        "  State in terminal    macwarden status\n"
        "  Switch off           macwarden disable"
    )
    return 0


def disable(*, run=setup.system, home=None, pause=time.sleep):
    """Stops the background service and removes the menu bar item. Data stays in place."""
    if sys.platform != "darwin":
        raise RuntimeError("disable removes a macOS LaunchAgent and runs only on macOS.")
    home = Path(home or Path.home())
    print("Disabling Macwarden")
    if setup.remove_agent(home=home, run=run, pause=pause):
        step("Background service stopped and removed.")
    else:
        note("No background service was set up.")
    if menubar.remove(run=run, home=home):
        step("Menu bar item removed.")
    print(
        "\nDisabled. Configuration and history remain in\n"
        f"  {Path(DEFAULT_STATE).expanduser()}\n"
        "Enable again with: macwarden enable"
    )
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="macwarden", description="Read-only security monitor for your Mac, accounts and developer tools",
    )
    parser.add_argument("--config", type=Path, help="Path to the local configuration")
    parser.add_argument("--version", action="version", version=f"macwarden {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    switch_on = commands.add_parser("enable", help="Switch on: set up configuration, background service and menu bar")
    switch_on.add_argument("--repo", action="append", default=[], help="Check one of your Git repositories for credentials, repeatable")
    switch_on.add_argument("--lockfile", action="append", default=[], help="Check a lockfile for known vulnerabilities, repeatable")
    switch_on.add_argument("--domain", action="append", default=[], help="Watch the MX and NS records of one of your domains, repeatable")
    switch_on.add_argument("--state-dir", type=Path, help="Alternative private data directory")
    switch_on.add_argument("--no-homebrew", action="store_true", help="Do not check Homebrew packages")
    switch_on.add_argument("--no-menubar", action="store_true", help="Do not set up a menu bar item")
    switch_on.add_argument("--no-notify", action="store_true", help="Trial mode without notifications and email")
    switch_on.add_argument("--no-wait", action="store_true", help="Do not wait for the first report")
    switch_on.add_argument("--no-open", action="store_true", help="Do not open the overview afterwards")
    commands.add_parser("disable", help="Switch off: remove background service and menu bar item, keep data")
    checked = commands.add_parser("check", help="Check now and refresh the overview")
    checked.add_argument("--full", action="store_true", help="Check all sources right away, including the expensive ones")
    commands.add_parser("open", help="Open the local overview in the browser")
    bar = commands.add_parser("menubar", help="Output for the menu bar item (called by SwiftBar)")
    bar.add_argument("launcher", nargs="?", help="Path of the launcher in the plugin folder")
    initialize = commands.add_parser("init", help="Create a starter profile without Defender and an empty local alert channel")
    initialize.add_argument("--state-dir", type=Path, help="Alternative private data directory")
    initialize.add_argument("--repo", action="append", default=[], help="One of your Git repositories, repeatable")
    initialize.add_argument("--lockfile", action="append", default=[], help="Exact lockfile path, repeatable")
    initialize.add_argument("--homebrew", action="store_true", help="Check installed Homebrew formulae")
    commands.add_parser("doctor", help="Check local prerequisites, without network access")
    local_checks = commands.add_parser("add-local-checks", help="Add daily macOS app and CLI checks to the configuration")
    local_checks.add_argument("--homebrew", action="store_true", help="Also check Homebrew formulae through OSV")
    local_checks.add_argument("--verify-app", action="append", default=[], help="App name or bundle ID for the signature check")
    installed = commands.add_parser("inventory", help="Record installed macOS apps and CLI files locally")
    installed.add_argument("--json", type=Path, help="Write the inventory as a private JSON file")
    staged = commands.add_parser("stage-agent", help="Prepare runtime copy and LaunchAgent without loading it")
    staged.add_argument("--no-notify", action="store_true", help="For a trial period without email delivery")
    commands.add_parser("smtp-test", help="Send exactly one test mail to the configured recipient")
    commands.add_parser("notify-test", help="Show a macOS test notification without incident data")
    run = commands.add_parser("run", help="Check due sources and send configured notifications")
    run.add_argument("--no-notify", action="store_true", help="Check and store sources without sending email")
    run.add_argument("--force", action="store_true", help="Check all sources regardless of their interval")
    run.add_argument("--quick", action="store_true", help="Check light sources right away, heavy ones only when due")
    run.add_argument("--html", type=Path, help="Write the local overview after the run")
    status = commands.add_parser("status", help="Show findings and the last success of every source")
    status.add_argument("--all", action="store_true", help="Include history and acknowledged events")
    acknowledge = commands.add_parser("ack", help="Acknowledge one or more findings locally")
    acknowledge.add_argument("id", type=int, nargs="+")
    report = commands.add_parser("report", help="Create the local HTML overview")
    report.add_argument("path", type=Path)
    imported = commands.add_parser("ingest", help="Record a verified external signal locally")
    imported.add_argument("source", help="Name of an event_file source")
    imported.add_argument("type", help="Event type from the documentation")
    imported.add_argument("event_id", help="Stable, pseudonymous ID of the event")
    imported.add_argument("--occurred-at", help="Optional ISO timestamp with time zone")
    demo = commands.add_parser("demo", help="Offline demo with synthetic signals and temporary state")
    demo.add_argument("--html", type=Path, help="Optional file path for the demo overview")
    commands.add_parser("launchd", help="Print the LaunchAgent plist")
    return parser


def main(argv=None):
    if os.name == "posix":
        os.umask(0o077)
    args = build_parser().parse_args(argv)
    now = int(time.time())
    try:
        if args.command == "demo":
            with tempfile.TemporaryDirectory(prefix="macwarden-") as directory:
                with locked_state(Path(directory)) as db:
                    for name, signals in DEMO.items():
                        record_snapshot(db, name, signals, now)
                    events, sources = view(db, [*DEMO, "entra-audit"])
                    print_view(events, sources)
                    if args.html:
                        write_report(args.html, events, sources, now, demo=True, collectors=DEMO_SOURCES)
            return 0
        if args.command == "init":
            state = (args.state_dir or Path(DEFAULT_STATE)).expanduser().absolute()
            config_path = args.config.expanduser().absolute() if args.config else state / "monitor.json"
            init_config(config_path, state, repositories=args.repo, lockfiles=args.lockfile, homebrew=args.homebrew)
            print(f"Starter profile created: {config_path}")
            print("Run doctor first and then run --no-notify.")
            return 0
        if args.command == "enable":
            return enable(args)
        if args.command == "disable":
            return disable()
        preferred = args.config or default_config()
        if args.config is None and not preferred.exists() and (ROOT / "monitor.json").is_file():
            preferred = ROOT / "monitor.json"
        config_path = preferred.expanduser().resolve()
        if args.command == "menubar":
            # The item should show something readable even with a broken configuration.
            try:
                state = parse_config(config_path)[1]
            except (OSError, ValueError):
                state = Path(DEFAULT_STATE).expanduser()
            sys.stdout.write(menubar.render(state, args.launcher or os.environ.get("SWIFTBAR_PLUGIN_PATH")))
            return 0
        if not config_path.exists():
            raise ValueError(f"Not set up yet. Start with: macwarden enable ({config_path} is missing)")
        config, state = parse_config(config_path)
        if args.command == "check":
            return manual_check(config, state, full=args.full)
        if args.command == "open":
            if not open_report(state / "status.html"):
                raise ValueError("There is no overview yet. Check first: macwarden check")
            return 0
        if args.command == "doctor":
            checks = local_check(config, state)
            for name, result, message in checks:
                status = {True: "OK", False: "MISSING", None: "OPEN"}[result]
                print(f"{status:5}  {name}  ·  {message}")
            return 1 if any(result is False for _, result, _ in checks) else 0
        if args.command == "inventory":
            from . import mac_inventory
            source = next((item for item in config["collectors"] if item["kind"] == "mac_inventory"), {})
            snapshot = mac_inventory.inventory(source)
            print(f"Inventory: {len(snapshot['apps'])} app bundles and {len(snapshot['cli'])} CLI entries.")
            if not snapshot["coverage"]["complete"]:
                print("The inventory was partly limited. Details are in the JSON report.")
            for item in snapshot["findings"]:
                print(f"{item['title']} · {item['action']}")
            if args.json:
                write_private_json(args.json.expanduser(), snapshot)
            return 0
        if args.command == "smtp-test":
            if not config.get("smtp"):
                raise ValueError("SMTP is not configured.")
            smtp_send(config["smtp"], "Macwarden: test mail", "This is a test mail without incident data.")
            print("The SMTP server accepted the test mail. Check that it arrives in the mailbox.")
            return 0
        if args.command == "notify-test":
            used = send_notice(
                config,
                "Macwarden: High severity", "Test notification without incident data",
                "Source and finding appear here. First: the recommended first action.",
                state / "status.html",
            )
            if used == "SwiftBar":
                print("Test notification sent through SwiftBar. A click opens the overview.")
            else:
                print("Test notification sent through Script Editor.")
            print("If nothing appears, allow notifications for this sender in macOS System Settings.")
            if config.get("local_notify_open") is True:
                print("Overview opened." if open_report(state / "status.html") else "The overview is missing. Run run --html first.")
            return 0
        if args.command == "ingest":
            ingest(config, args.source, args.type, args.event_id, args.occurred_at)
            print("Signal recorded locally. It is evaluated on the next run.")
            return 0
        with locked_state(state) as db:
            if args.command == "add-local-checks":
                sources = add_local_checks(config_path, homebrew=args.homebrew, verify_apps=args.verify_app)
                print("Local checks added: " + ", ".join(sources) if sources else "Local checks were already configured.")
                return 0
            if args.command == "launchd":
                launch_agent(config_path, state)
                return 0
            if args.command == "stage-agent":
                print(stage_agent(config_path, state, preview=args.no_notify))
                return 0
            if args.command == "run":
                return run_pass(
                    db, config, state, now, force=args.force, quick=args.quick,
                    html=args.html.expanduser() if args.html else None, no_notify=args.no_notify,
                )
            if args.command == "ack":
                numbers = list(dict.fromkeys(args.id))
                marks = ",".join("?" for _ in numbers)
                known = {row["id"] for row in db.execute(f"SELECT id FROM events WHERE id IN ({marks})", numbers)}
                missing = [number for number in numbers if number not in known]
                if missing:
                    raise ValueError("No finding found: " + ", ".join(f"#{number}" for number in missing))
                with db:
                    db.executemany("UPDATE events SET ack=1 WHERE id=?", [(number,) for number in numbers])
                print("Acknowledged: " + ", ".join(f"#{number}" for number in numbers))
                return 0
            events, sources = view(db, [source["name"] for source in config["collectors"]], getattr(args, "all", False))
            if args.command == "report":
                write_report(
                    args.path, events, sources, now, collectors=config["collectors"],
                    acknowledged=acknowledged_count(db, [source["name"] for source in config["collectors"]]),
                )
                print(f"Overview created: {args.path.absolute()}")
            else:
                print_view(events, sources)
        return 0
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"Macwarden: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
