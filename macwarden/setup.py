"""Local setup without automatic installation or network access."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .core import prepare_state

DEFAULT_STATE = "~/Library/Application Support/Macwarden"
AGENT_NAME = "local.macwarden"
TOOL_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"


def default_config():
    return Path(DEFAULT_STATE).expanduser() / "monitor.json"


def init_config(path, state, *, repositories=(), lockfiles=(), homebrew=False):
    if path.exists() or path.is_symlink():
        raise ValueError(f"The configuration already exists: {path}")
    if path.parent != state and not path.parent.is_dir():
        raise ValueError("The parent directory of the configuration is missing.")
    repositories = {Path(value).expanduser().resolve() for value in repositories}
    lockfiles = {Path(value).expanduser().resolve() for value in lockfiles}
    if not all(item.is_dir() for item in repositories):
        raise ValueError("At least one Git path is not a directory.")
    if not all(item.is_file() for item in lockfiles):
        raise ValueError("At least one of the given lockfiles is missing.")
    collectors = [
        {"kind": "event_file", "name": "external-alerts", "path": str(state / "external-alerts.ndjson"), "interval_minutes": 15},
    ]
    if lockfiles:
        collectors.append({
            "kind": "osv", "name": "packages", "interval_minutes": 1440, "offline": True, "refresh_db": True,
            "lockfiles": [str(item) for item in sorted(lockfiles)],
        })
    for index, repo in enumerate(sorted(repositories), start=1):
        collectors.append({"kind": "gitleaks", "name": f"git-{index}", "interval_minutes": 1440, "path": str(repo)})
    if homebrew:
        collectors.append({"kind": "homebrew", "name": "homebrew", "interval_minutes": 1440})
    prepare_state(state)
    spool = state / "external-alerts.ndjson"
    try:
        with spool.open("xb"):
            pass
    except FileExistsError:
        info = spool.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("The existing event file must belong to you and have mode 600.") from None
    content = json.dumps({"version": 1, "state_dir": str(state), "collectors": collectors}, indent=2)
    with path.open("x", encoding="utf-8") as file:
        file.write(content + "\n")


def add_local_checks(config_path, *, homebrew=False, verify_apps=()):
    document = json.loads(config_path.read_text(encoding="utf-8"))
    sources = document["collectors"]
    kinds = {source["kind"] for source in sources}
    names = {source["name"] for source in sources}
    additions = []
    if "mac_inventory" not in kinds:
        additions.append({
            "kind": "mac_inventory", "name": "mac-apps-cli", "interval_minutes": 1440,
            "verify_apps": list(dict.fromkeys(verify_apps)),
        })
    if homebrew and "homebrew" not in kinds:
        additions.append({"kind": "homebrew", "name": "homebrew", "interval_minutes": 1440, "timeout_seconds": 240})
    if len(sources) + len(additions) > 64 or names.intersection(source["name"] for source in additions):
        raise ValueError("New local sources collide with the existing configuration.")
    if additions:
        sources.extend(additions)
        write_private_json(config_path, document)
    return [source["name"] for source in additions]


def _free_name(wanted, taken):
    """Turns a folder or domain name into a valid source name that is still free."""
    base = re.sub(r"[^A-Za-z0-9_-]+", "-", wanted).strip("-_")[:48] or "source"
    name, number = base, 2
    while name in taken:
        name, number = f"{base}-{number}", number + 1
    taken.add(name)
    return name


def add_sources(config_path, *, repositories=(), lockfiles=(), domains=(), lookup=None):
    """Adds repositories, lockfiles and domains. Returns (new sources, notes about what was skipped)."""
    document = json.loads(config_path.read_text(encoding="utf-8"))
    sources = document["collectors"]
    taken = {source["name"] for source in sources}
    added, skipped = [], []
    known = {source.get("path") for source in sources if source["kind"] == "gitleaks"}
    for repo in sorted({Path(value).expanduser().resolve() for value in repositories}):
        if not repo.is_dir():
            raise ValueError(f"Not a directory: {repo}")
        if str(repo) in known:
            skipped.append(f"{repo.name} is already being checked.")
            continue
        added.append({"kind": "gitleaks", "name": _free_name(f"git-{repo.name}", taken), "interval_minutes": 1440, "path": str(repo)})
    watched = {item for source in sources if source["kind"] == "osv" for item in source.get("lockfiles", [])}
    fresh = []
    for lockfile in sorted({Path(value).expanduser().resolve() for value in lockfiles}):
        if not lockfile.is_file():
            raise ValueError(f"Lockfile is missing: {lockfile}")
        if str(lockfile) in watched:
            skipped.append(f"{lockfile.name} is already being checked.")
        else:
            fresh.append(str(lockfile))
    if fresh:
        added.append({
            "kind": "osv", "name": _free_name("packages", taken), "interval_minutes": 1440, "offline": True,
            "refresh_db": True, "lockfiles": fresh,
        })
    present = {(source.get("hostname"), source.get("record_type")) for source in sources if source["kind"] == "dns"}
    for domain in dict.fromkeys(value.strip().lower().rstrip(".") for value in domains):
        for kind in ("MX", "NS"):
            if (domain, kind) in present:
                skipped.append(f"{kind} of {domain} is already being checked.")
                continue
            values = lookup(domain, kind) if lookup else []
            if not values:
                skipped.append(f"{domain} has no {kind} record right now. This check was not created.")
                continue
            added.append({
                "kind": "dns", "name": _free_name(f"domain-{domain}-{kind.lower()}", taken), "interval_minutes": 60,
                "hostname": domain, "record_type": kind, "expected": values,
            })
            # The baseline is whatever the resolver says today, so the user has to confirm it once.
            skipped.append(f"Baseline for {kind} of {domain}: {', '.join(values)}. Check that these records are yours.")
    if len(sources) + len(added) > 64:
        raise ValueError("More than 64 sources are not possible.")
    if added:
        sources.extend(added)
        write_private_json(config_path, document)
    return [source["name"] for source in added], skipped


def write_private_json(destination, payload):
    with tempfile.NamedTemporaryFile(
        dir=destination.parent, prefix=".macwarden-", mode="w", encoding="utf-8", delete=False,
    ) as file:
        temporary = Path(file.name)
        try:
            json.dump(payload, file, ensure_ascii=False, indent=2)
            file.write("\n")
            file.flush()
            os.replace(temporary, destination)
        finally:
            temporary.unlink(missing_ok=True)


def agent_plist(config, state, code_dir, *, preview=False, launcher=None):
    # macOS lists an unsigned background item under the file name and icon of its program. With the
    # launcher that is "macwarden", with the bare interpreter it would be "python".
    start = [str(launcher)] if launcher else [sys.executable, "-B", "-m", "macwarden"]
    program = [*start, "--config", str(config), "run", "--html", str(state / "status.html")]
    if preview:
        program.append("--no-notify")
    return plistlib.dumps({
        "Label": AGENT_NAME,
        "ProgramArguments": program,
        "WorkingDirectory": str(code_dir),
        "RunAtLoad": True,
        "StartInterval": 900,
        "StandardOutPath": str(state / "launchd.log"),
        "StandardErrorPath": str(state / "launchd-error.log"),
        "ProcessType": "Background",
        "Umask": 0o077,
    })


def _write_atomic(target, content, mode):
    if target.is_symlink():
        raise ValueError("The prepared program copy was modified. Check the runtime directory.")
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".part-", delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(content)
            file.flush()
            os.chmod(temporary, mode)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)


def write_launcher(runtime):
    """Writes the small start script the background service runs. macOS displays its file name."""
    folder = runtime / "bin"
    if folder.is_symlink():
        raise ValueError("The prepared program copy was modified. Check the runtime directory.")
    folder.mkdir(mode=0o700, exist_ok=True)
    text = (
        "#!/bin/bash\n"
        f"cd {shlex.quote(str(runtime))} || exit 1\n"
        f'exec {shlex.quote(sys.executable)} -B -m macwarden "$@"\n'
    )
    launcher = folder / "macwarden"
    _write_atomic(launcher, text.encode("utf-8"), 0o700)
    return launcher


ICON_SCRIPT = (
    'ObjC.import("AppKit"); function run(a) { var image = $.NSImage.alloc.initWithContentsOfFile(a[0]); '
    "return $.NSWorkspace.sharedWorkspace.setIconForFileOptions(image, a[1], 0) }"
)


def set_file_icon(target, *, run=None):
    """Gives the start script the Macwarden icon, the way Finder assigns a custom icon to a file.

    System Settings shows this icon next to the background item. Returns False if it could not be set;
    the service works the same without it.
    """
    icon = Path(__file__).with_name("macwarden.icns")
    if not icon.is_file():
        return False
    try:
        answer = (run or system)(["/usr/bin/osascript", "-l", "JavaScript", "-e", ICON_SCRIPT, str(icon), str(target)])
    except (OSError, subprocess.SubprocessError):
        return False
    return answer.returncode == 0 and answer.stdout.strip() == "true"


def stage_agent(config, state, *, preview=False):
    prepare_state(state)
    python_home = Path(__file__).parent
    modules = [(path.name, path.read_bytes()) for path in sorted(python_home.glob("*.py"))]
    fingerprint = hashlib.sha256()
    for name, content in modules:
        fingerprint.update(name.encode("ascii") + b"\0" + hashlib.sha256(content).digest())
    runtimes = state / "runtime"
    prepare_state(runtimes)
    runtime = runtimes / fingerprint.hexdigest()[:16]
    if runtime.exists() or runtime.is_symlink():
        prepare_state(runtime)
        package = runtime / "macwarden"
        if package.is_symlink() or any(
            (package / name).is_symlink() or not (package / name).is_file()
            or (package / name).read_bytes() != content for name, content in modules
        ):
            raise ValueError("The prepared program copy was modified. Check the runtime directory.")
    else:
        with tempfile.TemporaryDirectory(prefix="stage-", dir=runtimes) as temporary:
            copy = Path(temporary) / "copy"
            package = copy / "macwarden"
            package.mkdir(parents=True, mode=0o700)
            for name, content in modules:
                (package / name).write_bytes(content)
            copy.rename(runtime)
    launcher = write_launcher(runtime)
    plist = state / f"{AGENT_NAME}.plist"
    with tempfile.NamedTemporaryFile(dir=state, prefix=".agent-", delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(agent_plist(config, state, runtime, preview=preview, launcher=launcher))
            file.flush()
            os.replace(temporary, plist)
        finally:
            temporary.unlink(missing_ok=True)
    return plist


def system(command, timeout=30):
    """Runs a system program with a fixed path and a small environment."""
    return subprocess.run(
        command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(Path.home()), "LANG": "C"},
    )


def agent_loaded(run=system):
    return run(["/bin/launchctl", "print", f"gui/{os.getuid()}/{AGENT_NAME}"]).returncode == 0


def unload_agent(*, run=system, pause=time.sleep):
    """Unloads the agent and waits until launchd has really stopped it."""
    if not agent_loaded(run):
        return False
    run(["/bin/launchctl", "bootout", f"gui/{os.getuid()}/{AGENT_NAME}"])
    for _ in range(40):
        if not agent_loaded(run):
            return True
        pause(0.5)
    raise RuntimeError("The running agent could not be stopped.")


def installed_plist(home=None):
    return Path(home or Path.home()) / "Library" / "LaunchAgents" / f"{AGENT_NAME}.plist"


def load_agent(config, state, *, preview=False, home=None, run=system, pause=time.sleep):
    """Prepares the runtime copy, installs the plist and loads the agent for this login session."""
    target = installed_plist(home)
    if target.is_symlink():
        raise ValueError(f"{target} is a symbolic link and will not be overwritten.")
    unload_agent(run=run, pause=pause)
    staged = stage_agent(config, state, preview=preview)
    set_file_icon(Path(plistlib.loads(staged.read_bytes())["ProgramArguments"][0]), run=run)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".macwarden-", delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(staged.read_bytes())
            file.flush()
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)
    answer = None
    for _ in range(3):
        answer = run(["/bin/launchctl", "bootstrap", f"gui/{os.getuid()}", str(target)])
        if answer.returncode == 0:
            return target
        pause(2)
    reason = (answer.stderr or answer.stdout or "").strip().splitlines()[-1:] or [f"status {answer.returncode}"]
    raise RuntimeError(f"launchctl could not load the agent: {reason[0]}")


def remove_agent(*, home=None, run=system, pause=time.sleep):
    """Unloads the agent and removes its plist. Data and configuration stay in place."""
    was_loaded = unload_agent(run=run, pause=pause)
    target = installed_plist(home)
    had_file = target.is_file() and not target.is_symlink()
    if had_file:
        target.unlink()
    return was_loaded or had_file


def _check_path(value, needs_directory):
    if not isinstance(value, str) or not value:
        return False
    path = Path(value).expanduser()
    if not path.is_absolute():
        return False
    return (path.is_dir() if needs_directory else path.is_file()) and os.access(path, os.R_OK)


def local_check(config, state):
    """Checks local prerequisites and marks external paths that are still untested."""
    tools = {"mac_defender_health": "mdatp", "osv": "osv-scanner", "gitleaks": "gitleaks", "homebrew": "brew", "dns": "dig"}
    checks = []
    for source in config["collectors"]:
        kind, name = source["kind"], source["name"]
        if kind in tools:
            executable = source.get("binary", source.get("executable", tools[kind]))
            if not isinstance(executable, str) or not shutil.which(executable, path=TOOL_PATH):
                checks.append((name, False, f"{tools[kind]} not found."))
                continue
        required = {
            "gitleaks": ((source.get("path"), True),),
            "event_file": ((source.get("path"), False),),
            "advisory_inventory": ((source.get("inventory_path"), False), (source.get("advisories_path"), False)),
        }.get(kind, ())
        if kind == "osv":
            paths = source.get("lockfiles")
            required = [(path, False) for path in paths] if isinstance(paths, list) and paths else [(None, False)]
        if not all(_check_path(value, directory) for value, directory in required):
            checks.append((name, False, "At least one configured path is missing or not readable."))
        elif kind in {"microsoft_defender", "entra_risk", "entra_audit"}:
            has_reference = (
                isinstance(source.get("secret_keychain_service"), str) and bool(source["secret_keychain_service"].strip())
            ) or bool(os.environ.get(str(source.get("secret_env", "MACWARDEN_GRAPH_SECRET"))))
            checks.append((name, None if has_reference else False, "Check Graph access in a live test."
                           if has_reference else "Reference to the application secret is not available."))
        elif kind == "event_file":
            checks.append((name, None, "Hand-over file present. Confirm external senders in a test."))
        elif kind in {"dns", "website"}:
            checks.append((name, None, "Check expected values and reachability with a regular run."))
        else:
            checks.append((name, True, "Local prerequisites present."))
    smtp = config.get("smtp")
    if smtp:
        checks.append(("Email", None, "Configured. Check delivery with smtp-test."))
    else:
        checks.append(("Email", None, "Local operation. No SMTP configured."))
    if sys.platform == "darwin":
        try:
            service = subprocess.run(
                ["/bin/launchctl", "print", f"gui/{os.getuid()}/{AGENT_NAME}"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False,
            )
            loaded = service.returncode == 0
        except (OSError, subprocess.SubprocessError):
            loaded = False
        checks.append(("LaunchAgent", True if loaded else None,
                       "Loaded in this login session." if loaded else "Currently not loaded in this login session."))
    if not state.exists():
        checks.append(("Local", None, "The data directory is created on the first run."))
    return checks
