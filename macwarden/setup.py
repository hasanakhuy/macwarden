"""Local setup without automatic installation or network access."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .core import MAX_SOURCES, prepare_state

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
    collectors = []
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
    content = json.dumps({"version": 1, "state_dir": str(state), "collectors": collectors}, indent=2)
    with path.open("x", encoding="utf-8") as file:
        file.write(content + "\n")


def drop_retired(config_path):
    """Removes sources whose kind no longer exists. Returns their names."""
    from .core import RETIRED_KINDS

    document = json.loads(config_path.read_text(encoding="utf-8"))
    sources = document.get("collectors")
    if not isinstance(sources, list):
        return []
    gone = [source for source in sources if isinstance(source, dict) and source.get("kind") in RETIRED_KINDS]
    if gone:
        document["collectors"] = [source for source in sources if source not in gone]
        write_private_json(config_path, document)
    return [str(source.get("name")) for source in gone]


PYTHON_HOMES = ("~/.local/pipx/venvs", "~/.local/share/uv/tools", "~/Library/Python", "/opt/homebrew/lib", "/usr/local/lib")


def python_roots(sources, home=None):
    """Where Python packages are installed: the usual places for pip, pipx and uv, and the environments inside your repositories."""
    home = Path(home or Path.home())
    places = [Path(str(home) + item[1:]) if item.startswith("~") else Path(item) for item in PYTHON_HOMES]
    for source in sources:
        if source.get("kind") == "gitleaks" and isinstance(source.get("path"), str):
            places.extend(Path(source["path"]) / name for name in (".venv", "venv"))
    return [str(place) for place in places if place.is_dir()][:256]


def refresh_python_roots(config_path, home=None):
    """Adds environments that appeared since the last "enable", for example in a newly added repository."""
    document = json.loads(config_path.read_text(encoding="utf-8"))
    added = []
    for source in document["collectors"]:
        if source.get("kind") == "python_packages" and isinstance(source.get("roots"), list):
            added = [root for root in python_roots(document["collectors"], home) if root not in source["roots"]]
            source["roots"] = (source["roots"] + added)[:256]
    if added:
        write_private_json(config_path, document)
    return added


LOCKFILES = ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt", "package-lock.json", "pnpm-lock.yaml", "yarn.lock")


NOT_YOURS = {"node_modules", "vendor", "venv", "site-packages", "dist", "build", "target", "__pycache__"}


def repository_lockfiles(sources, depth=2, limit=8):
    """The dependency lists of the repositories that are checked and not yet part of a package check.

    A frontend or a service often sits a folder or two below the top, so those are included. Hidden folders
    and folders that hold other people's code are not searched.
    """
    watched = {item for source in sources if source.get("kind") == "osv" for item in source.get("lockfiles", [])}
    found = []

    def walk(place, left, mine):
        try:
            entries = sorted(os.scandir(place), key=lambda entry: entry.name)
        except OSError:
            return
        mine.extend(str(place / name) for name in LOCKFILES if any(entry.name == name and entry.is_file() for entry in entries))
        for entry in entries if left else ():
            if entry.is_dir(follow_symlinks=False) and not entry.name.startswith(".") and entry.name not in NOT_YOURS:
                walk(place / entry.name, left - 1, mine)

    for source in sources:
        if source.get("kind") == "gitleaks" and isinstance(source.get("path"), str):
            mine = []
            walk(Path(source["path"]), depth, mine)
            found.extend(mine[:limit])
    return [item for item in found if item not in watched]


def forget_sources(config_path, wanted):
    """Removes sources by their configured name, by the folder name the overview shows, or all repositories in a folder.

    Returns the names removed.
    A removed repository is remembered, so "enable --repos-under" does not add it again.
    """
    document = json.loads(config_path.read_text(encoding="utf-8"))
    sources = document["collectors"]

    def known_as(source):
        if source.get("kind") == "gitleaks" and source.get("path"):
            path = Path(str(source["path"]))
            return {source["name"], path.name, path.parent.name}
        return {source["name"]}

    gone = [source for source in sources if known_as(source).intersection(wanted)]
    missing = [item for item in wanted if not any(item in known_as(source) for source in gone)]
    if missing:
        raise ValueError("No such source: " + ", ".join(missing))
    if len(gone) == len(sources):
        raise ValueError("At least one source has to stay. To switch everything off: macwarden disable")
    document["collectors"] = [source for source in sources if source not in gone]
    paths = [source["path"] for source in gone if source.get("kind") == "gitleaks" and isinstance(source.get("path"), str)]
    if paths:
        document["skip_repositories"] = sorted(set(document.get("skip_repositories", [])) | set(paths))[:500]
        # Its dependency lists and environments go with it.
        for source in document["collectors"]:
            for field in ("lockfiles", "roots"):
                if isinstance(source.get(field), list):
                    kept = [item for item in source[field] if not any(Path(item).is_relative_to(path) for path in paths)]
                    source[field] = kept if kept or field == "lockfiles" else source[field]
        document["collectors"] = [
            source for source in document["collectors"]
            if not (source.get("kind") == "osv" and source.get("lockfiles") == [])
        ]
    write_private_json(config_path, document)
    return [source["name"] for source in gone]


def watch_folders(config_path, folders):
    """Remembers the folders given to "enable --repos-under", so repositories created there later are picked up."""
    document = json.loads(config_path.read_text(encoding="utf-8"))
    known = [item for item in document.get("watch_folders", []) if isinstance(item, str)]
    fresh = [str(Path(folder).expanduser().resolve()) for folder in folders]
    merged = list(dict.fromkeys(known + fresh))[:16]
    if merged != known:
        document["watch_folders"] = merged
        write_private_json(config_path, document)
    return merged


def discover_repositories(config_path, state, now, every=3600):
    """Adds repositories that appeared below the watched folders. Looks at most once an hour. Returns the new names.

    Only the search for credentials is added. Dependency lists stay a choice made with "enable".
    """
    try:
        document = json.loads(config_path.read_text(encoding="utf-8"))
        folders = [item for item in document.get("watch_folders", []) if isinstance(item, str)]
        if not folders:
            return []
        marker = Path(state) / "discovered"
        if marker.exists() and 0 <= now - marker.stat().st_mtime < every:
            return []
        marker.touch()
        checked = {source.get("path") for source in document["collectors"]} | set(document.get("skip_repositories", []))
        fresh = [
            str(path) for folder in folders if Path(folder).is_dir()
            for path in find_repositories(folder) if str(path) not in checked
        ]
        if not fresh:
            return []
        added, _notes = add_sources(config_path, repositories=fresh)
        refresh_python_roots(config_path)
        return added
    except (OSError, ValueError, KeyError, TypeError):
        return []  # looking for new repositories must never stop a run


def find_repositories(folder, depth=4, limit=200):
    """The Git repositories below a folder. Hidden folders and the inside of a repository are not searched."""
    found = []

    def walk(place, left):
        if len(found) >= limit:
            return
        if (place / ".git").exists():
            found.append(place)
            return
        if left == 0:
            return
        try:
            names = sorted(entry.name for entry in os.scandir(place) if entry.is_dir(follow_symlinks=False))
        except OSError:
            return
        for name in names:
            if not name.startswith(".") and name not in ("node_modules", "venv", "Library"):
                walk(place / name, left - 1)

    root = Path(folder).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"Not a directory: {root}")
    walk(root, depth)
    return found


def add_local_checks(config_path, *, homebrew=False, verify_apps=(), python=False):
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
    if "system_updates" not in kinds:
        additions.append({"kind": "system_updates", "name": "system-updates", "interval_minutes": 60})
    if "open_ports" not in kinds:
        additions.append({"kind": "open_ports", "name": "open-ports", "interval_minutes": 15})
    if "background_items" not in kinds:
        additions.append({"kind": "background_items", "name": "background-items", "interval_minutes": 15})
    if "trusted_certificates" not in kinds:
        additions.append({"kind": "trusted_certificates", "name": "trusted-certificates", "interval_minutes": 60})
    for kind, minutes in (("system_protection", 60), ("startup_files", 15), ("credential_files", 60), ("extensions", 60), ("backups", 360)):
        if kind not in kinds:
            additions.append({"kind": kind, "name": kind.replace("_", "-"), "interval_minutes": minutes})
    roots = python_roots(sources) if python else []
    if roots and "python_packages" not in kinds:
        additions.append({
            "kind": "python_packages", "name": "python-packages", "interval_minutes": 1440, "offline": True,
            "refresh_db": True, "roots": roots,
        })
    if homebrew and "homebrew" not in kinds:
        additions.append({"kind": "homebrew", "name": "homebrew", "interval_minutes": 1440, "timeout_seconds": 240})
    if len(sources) + len(additions) > MAX_SOURCES or names.intersection(source["name"] for source in additions):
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
    left_out = set(document.get("skip_repositories", []))
    for repo in sorted({Path(value).expanduser().resolve() for value in repositories}):
        if not repo.is_dir():
            raise ValueError(f"Not a directory: {repo}")
        if str(repo) in left_out:
            continue  # removed with "forget"; a later --repos-under must not bring it back
        if str(repo) in known:
            skipped.append(f"{repo.name} is already being checked.")
            continue
        added.append({"kind": "gitleaks", "name": _free_name(f"git-{repo.name}", taken), "interval_minutes": 1440, "path": str(repo)})
    extended = False
    watched = {item for source in sources if source["kind"] == "osv" for item in source.get("lockfiles", [])}
    fresh = []
    for lockfile in sorted({Path(value).expanduser().resolve() for value in lockfiles}):
        if not lockfile.is_file():
            raise ValueError(f"Lockfile is missing: {lockfile}")
        if str(lockfile) in watched:
            skipped.append(f"{lockfile.name} is already being checked.")
        else:
            fresh.append(str(lockfile))
    existing = next((source for source in sources if source["kind"] == "osv" and isinstance(source.get("lockfiles"), list)), None)
    if fresh and existing:
        # One package check for all projects, so the overview does not grow by a tile per lockfile.
        existing["lockfiles"].extend(fresh)
        extended = True
    elif fresh:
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
    if len(sources) + len(added) > MAX_SOURCES:
        raise ValueError(f"More than {MAX_SOURCES} sources are not possible.")
    if added or extended:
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


def load_agent(config, state, *, preview=False, home=None, run=system, pause=time.sleep, written=None):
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
    if written:
        # Called before the service starts, so its first run already sees the new file as known.
        written(target)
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
    """Checks local prerequisites and marks what only a real run can confirm."""
    tools = {"osv": "osv-scanner", "gitleaks": "gitleaks", "homebrew": "brew", "dns": "dig"}
    checks = []
    for source in config["collectors"]:
        kind, name = source["kind"], source["name"]
        if kind in tools:
            executable = source.get("executable", tools[kind])
            if not isinstance(executable, str) or not shutil.which(executable, path=TOOL_PATH):
                checks.append((name, False, f"{tools[kind]} not found."))
                continue
        required = {
            "gitleaks": ((source.get("path"), True),),
        }.get(kind, ())
        if kind == "osv":
            paths = source.get("lockfiles")
            required = [(path, False) for path in paths] if isinstance(paths, list) and paths else [(None, False)]
        if not all(_check_path(value, directory) for value, directory in required):
            checks.append((name, False, "At least one configured path is missing or not readable."))
        elif kind == "dns":
            checks.append((name, None, "Check expected values and reachability with a regular run."))
        else:
            checks.append((name, True, "Local prerequisites present."))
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
