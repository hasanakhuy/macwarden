from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, menubar, setup
from .core import (
    LABELS, LIGHT_KINDS, Busy, configured_sources, local_notify, locked_state, open_report, parse_config, poll, reading_state,
    prepare_state, record_snapshot, send_notice,
)
from .report import package_parts, stamp, write_report, write_status
from .setup import (
    DEFAULT_STATE, TOOL_PATH, add_local_checks, add_sources, discover_repositories, find_repositories, forget_sources, watch_folders, refresh_python_roots, repository_lockfiles, default_config, drop_retired, init_config, local_check,
    write_private_json,
)

ROOT = Path(__file__).resolve().parents[1]
DEMO = {
    "mac-apps-cli": [{
        "key": "demo-signature", "severity": "high", "title": "App code signature could not be verified",
        "action": "Do not open the app again. Check the installation source and signature and escalate if tampering is confirmed.",
        "detail": "Signature check failed: /Applications/Example Notes.app",
    }],
    "packages": [{
        "key": "demo-package", "severity": "high", "title": "Known malicious version found",
        "action": "Check whether it was installed or run. If it ran, isolate the machine and revoke reachable secrets.",
        "detail": "left-pad-utils · 4.1.2 · MAL-2026-0000", "url": "https://osv.dev/vulnerability/MAL-2026-0000",
    }],
    "homebrew": [
        {"key": f"demo-{advisory}", "severity": "medium", "title": "Known package vulnerability found",
         "action": "Review the affected usage and move to a fixed package version.",
         "detail": f"{name} · {version} · {advisory}", "url": f"https://osv.dev/vulnerability/{advisory}"}
        for name, version, advisory in (
            ("libexample", "2.15.4", "OSV-2026-0001"), ("libexample", "2.15.4", "OSV-2026-0002"), ("imagetool", "0.13.0", "OSV-2026-0003"),
        )
    ],
    "open-ports": [{
        "key": "demo-port", "severity": "medium", "title": "Program accepts connections from the network",
        "action": "Check that you want this program reachable from other devices. If not, quit it or switch the feature off.",
        "detail": "node listens on port 4321 on all network interfaces.",
    }],
    "python-packages": [{
        "key": "demo-python", "severity": "medium", "title": "Installed Python package has known vulnerabilities",
        "action": "Update the package where it is installed, or delete the environment if you no longer use it.",
        "detail": "examplelib 1.4.0: 3 known, for example OSV-2026-0004. Installed in shop/.venv.",
        "url": "https://osv.dev/vulnerability/OSV-2026-0004",
    }],
    "background-items": [],
    "trusted-certificates": [],
    "system-protection": [],
    "startup-files": [],
    "extensions": [],
    "credential-files": [{
        "key": "demo-open", "severity": "medium", "title": "File with credentials is readable by others",
        "action": "Make it readable only by you: chmod 600 ~/.netrc",
        "detail": "~/.netrc has the permissions 644. Other users and programs running as them can read it.",
    }],
    "system-updates": [],
    "domain-mx": [],
}


DEMO_CHECKED = {
    "trusted-certificates": "No certificate has its own trust settings, so only the certificates that come with macOS are trusted.",
    "open-ports": "Programs that accept connections from other devices: 2 (ControlCenter, node).",
    "background-items": "Background items compared with the state of the first run: 14, in 3 folders.",
    "system-updates": "macOS last looked for updates on 2026-12-16. Updates waiting: 0. Automatic updates are switched on.",
    "python-packages": "Installed packages read: 212, in 2 environments (shop/.venv, venvs/black).",
    "system-protection": "Switched on: FileVault, System Integrity Protection, Gatekeeper, The firewall.",
    "startup-files": "Files compared with the state of the first run: 3 (.gitconfig, .zprofile, .zshrc).",
    "extensions": "Extensions known: 14, in Chrome, VS Code.",
    "credential-files": "Files with credentials found: 5. Readable by others: 1. Their content is not read.",
}
DEMO_SOURCES = [
    {"kind": "mac_inventory", "name": "mac-apps-cli", "interval_minutes": 1440},
    {"kind": "osv", "name": "packages", "interval_minutes": 1440, "lockfiles": ["/example/shop/package-lock.json"]},
    {"kind": "homebrew", "name": "homebrew", "interval_minutes": 1440},
    {"kind": "system_updates", "name": "system-updates", "interval_minutes": 60},
    {"kind": "open_ports", "name": "open-ports", "interval_minutes": 15},
    {"kind": "background_items", "name": "background-items", "interval_minutes": 15},
    {"kind": "trusted_certificates", "name": "trusted-certificates", "interval_minutes": 60},
    {"kind": "system_protection", "name": "system-protection", "interval_minutes": 60},
    {"kind": "startup_files", "name": "startup-files", "interval_minutes": 15},
    {"kind": "extensions", "name": "extensions", "interval_minutes": 60},
    {"kind": "credential_files", "name": "credential-files", "interval_minutes": 60},
    {"kind": "python_packages", "name": "python-packages", "interval_minutes": 1440, "roots": ["/example/shop/.venv"]},
    {"kind": "dns", "name": "domain-mx", "interval_minutes": 60, "hostname": "company.example", "record_type": "MX"},
    {"kind": "gitleaks", "name": "git-shop", "interval_minutes": 1440, "path": "/example/shop"},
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


FOLD_FROM = 4
FOLD_SHOWN = 8


def print_view(events, sources, fold=True):
    # A source you removed is no longer checked. What it found last stays in the history and is not open.
    current = set(configured_sources([source["name"] for source in sources]))
    history = any(not event["active"] or event["ack"] or event["source"] not in current for event in events)
    print("Open findings and history" if history else "Open findings")
    if not events:
        print("  None.")
    # Hundreds of package findings of one kind are one entry here, as in the overview: the packages with the
    # most advisories first. "status --all" lists every finding with its number.
    groups = {}
    for event in events if fold else ():
        groups.setdefault((event["level"], event["source"], event["title"]), []).append(event)
    folded = {key for key, members in groups.items() if len(members) >= FOLD_FROM and all(package_parts(item) for item in members)}
    for key in sorted(folded, key=lambda item: (-item[0], item[1])):
        members = groups[key]
        packages = {}
        for event in members:
            name, version, _advisory = package_parts(event)
            packages.setdefault((name, version), []).append(event)
        print(f"  {LABELS[key[0]]}  {key[1]}  {key[2]} · {len(members)} findings in {len(packages)} packages")
        print(f"       {members[0]['action']}")
        ranked = sorted(packages.items(), key=lambda item: (-len(item[1]), item[0]))
        for (name, version), found in ranked[:FOLD_SHOWN]:
            places = sorted({item["asset"] for item in found if item["asset"]})
            print(f"       {len(found):>3}  {name} {version}" + (f"  ({places[0]})" if places else ""))
        if len(ranked) > FOLD_SHOWN:
            print(f"       and {len(ranked) - FOLD_SHOWN} more packages. Every finding with its number: macwarden status --all")
    for event in events:
        if (event["level"], event["source"], event["title"]) in folded:
            continue
        state = (
            " · resolved" if not event["active"] else " · acknowledged" if event["ack"]
            else "" if event["source"] in current else " · source removed"
        )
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


def last_checked(db):
    """What every check looked at on its last run, by source name. Empty for data written by an older version."""
    try:
        return dict(db.execute("SELECT name, note FROM checked").fetchall())
    except sqlite3.Error:
        return {}


def write_overview(db, config, html, now):
    """Writes the overview page and, next to it, the small state file the menu bar item reads."""
    names = [source["name"] for source in config["collectors"]]
    events, sources = view(db, names)
    write_report(html, events, sources, now, collectors=config["collectors"], acknowledged=acknowledged_count(db, names),
                         checked=last_checked(db), roots=config.get("watch_folders"))
    write_status(html.with_name("status.json"), events, sources, now, collectors=config["collectors"])


def run_pass(db, config, state, now, *, force=False, quick=False, html=None, no_notify=False):
    """One pass: check due sources, write the overview, notify. Returns the exit code."""
    names = [source["name"] for source in config["collectors"]]
    seen = {row["name"] for row in db.execute("SELECT name FROM sources")}
    if html and seen and not seen.issuperset(names):
        # New sources can take minutes on their first pass. Show them as pending right away instead of an outdated page.
        try:
            events, sources = view(db, names)
            write_report(html, events, sources, now, collectors=config["collectors"], acknowledged=acknowledged_count(db, names),
                         checked=last_checked(db), roots=config.get("watch_folders"))
        except OSError:
            pass
    written = [time.monotonic()]

    def progress():
        # A first pass over many repositories takes minutes. The overview follows along once a minute.
        if html and time.monotonic() - written[0] >= 60:
            written[0] = time.monotonic()
            try:
                write_overview(db, config, html, now)
            except OSError:
                pass

    failed = poll(db, config["collectors"], now, force=force, force_kinds=LIGHT_KINDS if quick else (), progress=progress)
    report_failed = False
    if html:
        try:
            write_overview(db, config, html, now)
        except OSError:
            report_failed = True
            print("The local HTML overview could not be written.", file=sys.stderr)
    shown = 0 if no_notify else local_notify(db, config, report=state / "status.html")
    print("Run finished.")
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
    # Installed Python packages are checked with the same scanner as lockfiles, so the check only makes sense with it.
    python = bool(shutil.which("osv-scanner", path=TOOL_PATH))
    if config_path.exists():
        retired = drop_retired(config_path)
        if retired:
            note("Removed sources that no longer exist in this version: " + ", ".join(retired))
            if not json.loads(config_path.read_text(encoding="utf-8"))["collectors"]:
                add_local_checks(config_path)
        _config, state = parse_config(config_path)
        if args.defaults:
            fresh = add_local_checks(config_path, python=python)
            step("Standard checks added: " + ", ".join(fresh) if fresh else "All standard checks were already there.")
        else:
            step(f"Configuration found, left as it is: {config_path}")
    else:
        homebrew = not args.no_homebrew and bool(shutil.which("brew", path=TOOL_PATH))
        init_config(config_path, state, homebrew=False)
        add_local_checks(config_path, homebrew=homebrew, python=python)
        document = json.loads(config_path.read_text(encoding="utf-8"))
        for source in document["collectors"]:
            if source["kind"] == "homebrew":
                # Formulae without a usable source address appear as a note and do not block the run.
                source["tolerate_skipped"] = True
        document["local_notify"] = True
        write_private_json(config_path, document)
        step(f"Configuration created: {config_path}")
    from .external import dns_baseline
    repositories = list(args.repo)
    if args.repos_under:
        checked = {source.get("path") for source in json.loads(config_path.read_text(encoding="utf-8"))["collectors"]}
        for folder in args.repos_under:
            inside = find_repositories(folder)
            fresh = [str(path) for path in inside if str(path) not in checked]
            step(f"{len(inside)} repositories found under {folder}, {len(fresh)} of them new")
            repositories.extend(fresh)
        watch_folders(config_path, args.repos_under)
        note("New repositories below these folders are added by themselves from now on.")
    added, skipped = add_sources(
        config_path, repositories=repositories, lockfiles=args.lockfile, domains=args.domain, lookup=dns_baseline,
    )
    if added:
        step("New checks: " + ", ".join(added) if len(added) <= 12 else f"{len(added)} new checks.")
    if python:
        # A repository is more than its history: its dependency lists go into the package check as well.
        # Only for repositories added just now. What you took out of the package check by hand stays out,
        # unless you ask for every repository with --dependencies.
        lists = repository_lockfiles([
            source for source in json.loads(config_path.read_text(encoding="utf-8"))["collectors"]
            if source["kind"] != "gitleaks" or source["name"] in added or args.dependencies
        ])
        more, _notes = add_sources(config_path, lockfiles=lists) if lists else ([], [])
        if lists:
            step(f"Dependency lists of your repositories added to the package check: {len(lists)}")
        added += more
    environments = refresh_python_roots(config_path, home)
    if environments:
        step(f"Python environments added to the package check: {len(environments)}")
    for text in skipped:
        note(text)
    config, state = parse_config(config_path)
    names = [source["name"] for source in config["collectors"]]
    step("Checking: " + ", ".join(names) if len(names) <= 12 else f"Checking {len(names)} sources.")
    for name, result, message in local_check(config, state):
        if result is False:
            note(f"{name}: {message}")
    kinds = {source["kind"] for source in config["collectors"]}
    wanted = list(dict.fromkeys(
        tool for kind, tool in (("gitleaks", "gitleaks"), ("osv", "osv-scanner"), ("python_packages", "osv-scanner"))
        if kind in kinds and not shutil.which(tool, path=TOOL_PATH)
    ))
    if wanted:
        note("A tool is still missing for these checks: brew install " + " ".join(wanted))

    started = int(time.time())
    def own_item_written(plist):
        from .system import accept_own_item
        for source in config["collectors"]:
            if source["kind"] == "background_items":
                accept_own_item(source, plist)

    plist = setup.load_agent(
        config_path, state, preview=args.no_notify, home=home, run=run, pause=pause, written=own_item_written,
    )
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
    switch_on.add_argument("--repos-under", action="append", default=[], metavar="FOLDER",
                           help="Check every Git repository below this folder, repeatable")
    switch_on.add_argument("--lockfile", action="append", default=[], help="Check a lockfile for known vulnerabilities, repeatable")
    switch_on.add_argument("--domain", action="append", default=[], help="Watch the MX and NS records of one of your domains, repeatable")
    switch_on.add_argument("--state-dir", type=Path, help="Alternative private data directory")
    switch_on.add_argument("--dependencies", action="store_true",
                           help="Check the dependency lists of every repository that is checked, not only of new ones")
    switch_on.add_argument("--defaults", action="store_true", help="Add the standard local checks an existing configuration lacks")
    switch_on.add_argument("--no-homebrew", action="store_true", help="Do not check Homebrew packages")
    switch_on.add_argument("--no-menubar", action="store_true", help="Do not set up a menu bar item")
    switch_on.add_argument("--no-notify", action="store_true", help="Trial mode without notifications")
    switch_on.add_argument("--no-wait", action="store_true", help="Do not wait for the first report")
    switch_on.add_argument("--no-open", action="store_true", help="Do not open the overview afterwards")
    commands.add_parser("disable", help="Switch off: remove background service and menu bar item, keep data")
    checked = commands.add_parser("check", help="Check now and refresh the overview")
    checked.add_argument("--full", action="store_true", help="Check all sources right away, including the expensive ones")
    commands.add_parser("open", help="Open the local overview in the browser")
    bar = commands.add_parser("menubar", help="Output for the menu bar item (called by SwiftBar)")
    bar.add_argument("launcher", nargs="?", help="Path of the launcher in the plugin folder")
    forget = commands.add_parser("forget", help="Stop checking a source, for example a repository you only cloned")
    forget.add_argument("name", nargs="+", help="Name of the source, the folder name the overview shows, or a folder that holds repositories")
    commands.add_parser("doctor", help="Check local prerequisites, without network access")
    commands.add_parser("notify-test", help="Show a macOS test notification without incident data")
    run = commands.add_parser("run", help="Check due sources and refresh the overview (used by the background service)")
    run.add_argument("--no-notify", action="store_true", help="Check and store sources without showing notifications")
    run.add_argument("--force", action="store_true", help="Check all sources regardless of their interval")
    run.add_argument("--quick", action="store_true", help="Check light sources right away, heavy ones only when due")
    run.add_argument("--html", type=Path, help="Write the local overview after the run")
    status = commands.add_parser("status", help="Show findings and the last success of every source")
    status.add_argument("--all", action="store_true", help="Include history and acknowledged events")
    acknowledge = commands.add_parser("ack", help="Acknowledge one or more findings locally")
    acknowledge.add_argument("id", type=int, nargs="+")
    demo = commands.add_parser("demo", help="Offline demo with synthetic signals and temporary state")
    demo.add_argument("--html", type=Path, help="Optional file path for the demo overview")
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
                    events, sources = view(db, [*DEMO, "git-shop"])
                    print_view(events, sources)
                    if args.html:
                        write_report(args.html, events, sources, now, demo=True, collectors=DEMO_SOURCES, checked=DEMO_CHECKED)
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
        if args.command == "forget":
            removed = forget_sources(config_path, args.name)
            print("No longer checked: " + ", ".join(removed))
            config, state = parse_config(config_path)
            try:
                with reading_state(state) as db:
                    write_overview(db, config, state / "status.html", now)
            except (OSError, ValueError, sqlite3.Error):
                pass  # the next run writes the overview
            return 0
        if args.command == "status":
            with reading_state(state) as db:
                events, sources = view(db, [source["name"] for source in config["collectors"]], args.all)
                print_view(events, sources, fold=not args.all)
            return 0
        if args.command == "run":
            found = discover_repositories(config_path, state, now)
            if found:
                print("New repositories found and added: " + ", ".join(found))
                config, state = parse_config(config_path)
        with locked_state(state) as db:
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
                # An existing overview shows the change at once instead of after the next run.
                if (state / "status.html").is_file():
                    write_overview(db, config, state / "status.html", now)
                return 0
        return 0
    except BrokenPipeError:
        raise  # handled in cli(): the reader of a pipe went away
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        print(f"Macwarden: {exc}", file=sys.stderr)
        return 2


def cli():
    """Entry point. A closed pipe, as in "macwarden status | head", ends quietly."""
    try:
        code = main()
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        code = 0
    return code


if __name__ == "__main__":
    raise SystemExit(cli())
