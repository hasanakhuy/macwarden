"""Read-only checks of this Mac itself: pending system updates, listening ports, background items and trusted certificates."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import subprocess
import time
from calendar import timegm
from pathlib import Path

LSOF = "/usr/sbin/lsof"
SECURITY = "/usr/bin/security"
CERTIFICATE = re.compile(r"(?m)^Cert \d+: (.+?)\s*$")
MAX_CERTIFICATES = 500
LOOPBACK = {"127.0.0.1", "[::1]", "localhost"}
# What the two listeners are that every current Mac shows, so the first findings explain themselves.
KNOWN_LISTENERS = {
    "ControlCenter": " This is the AirPlay Receiver of macOS; it can be switched off in System Settings under AirDrop & Handoff.",
    "AirPlay Receiver": " This lets other devices play to this Mac; it can be switched off in System Settings under AirDrop & Handoff.",
    "rapportd": " This is part of macOS and serves Handoff and other Continuity features between your Apple devices.",
}
ITEM_FOLDERS = ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons")
MAX_ITEMS = 500
MAX_PLIST = 256 * 1024
UPDATE_SETTINGS = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
UPDATE_SWITCHES = {
    "AutomaticCheckEnabled": "macOS does not look for updates by itself",
    "CriticalUpdateInstall": "Security responses and system files are not installed automatically",
    "ConfigDataInstall": "Security responses and system files are not installed automatically",
}


def listening(output: str) -> list[tuple[str, str]]:
    """Reads lsof output and returns (program, port) for every port that is reachable from other machines."""
    found = set()
    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 3 or fields[-1] != "(LISTEN)":
            continue
        address, _, port = fields[-2].rpartition(":")
        if address in LOOPBACK or not port.isdigit():
            continue
        # Ports from the dynamic range change with every start. Naming them would report the same program again and again.
        found.add((fields[0].replace("\\x20", " "), port if int(port) < 49152 else "a changing port"))
    return sorted(found)


def _open_ports(config: dict) -> list[dict]:
    try:
        result = subprocess.run(
            [LSOF, "+c", "0", "-nP", "-iTCP", "-sTCP:LISTEN"], env={"PATH": "/usr/sbin:/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Open ports: lsof could not be run.") from None
    # lsof ends with status 1 when nothing matches, and prints nothing then.
    if result.returncode not in (0, 1) or (result.returncode == 1 and result.stdout.strip()):
        raise RuntimeError(f"Open ports: lsof failed (status {result.returncode}).")
    found = listening(result.stdout.decode("utf-8", "replace"))
    programs = sorted({program for program, _port in found})
    config["_checked"] = (
        f"Programs that accept connections from other devices: {len(programs)} ({_some(programs)})." if programs
        else "No program accepts connections from other devices."
    )
    return [{
        "key": f"{program}:{port}", "severity": "medium",
        "title": "Program accepts connections from the network",
        "action": "Check that you want this program reachable from other devices. If not, quit it or switch the feature off. "
                  "Acknowledge it if it is intended.",
        "detail": f"{program} listens on {'port ' + port if port.isdigit() else port} on all network interfaces."
                  + KNOWN_LISTENERS.get(program, ""),
    } for program, port in found]


def _some(names, limit=6) -> str:
    names = list(names)
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _items(folders) -> dict[str, tuple[str, str]]:
    """Maps every launchd plist to (fingerprint, description). Nothing found here is started."""
    items = {}
    for folder in folders:
        root = Path(folder).expanduser()
        try:
            names = sorted(entry.name for entry in os.scandir(root) if entry.name.endswith(".plist"))
        except FileNotFoundError:
            continue
        except OSError:
            raise RuntimeError(f"Background items: {root} could not be read.") from None
        for name in names:
            path = root / name
            try:
                if path.stat().st_size > MAX_PLIST:
                    raise OSError
                content = path.read_bytes()
            except OSError:
                # Not readable for this user. The entry still counts, under its file name.
                content = name.encode("utf-8")
            try:
                details = plistlib.loads(content)
                program = details.get("Program") or (details.get("ProgramArguments") or ["?"])[0]
                text = f'{details.get("Label", name)} starts {program}'
            except Exception:  # noqa: BLE001 - a plist can be unparsable in many ways; none of them may stop the check
                # The fingerprint below still covers the content, so a later change is noticed all the same.
                text = f"{name}, content not readable"
            items[str(path)] = (hashlib.sha256(content).hexdigest(), f"{text} ({path})")
            if len(items) > MAX_ITEMS:
                raise RuntimeError("Background items: more entries than expected.")
    return items


def _memory(config: dict) -> Path:
    state = config.get("_state_dir")
    if not isinstance(state, str):
        raise ValueError("Background items: the data directory is not known.")
    digest = hashlib.sha256(str(config.get("name")).encode("utf-8")).hexdigest()[:24]
    return Path(state) / "scan-state" / f"{digest}.json"


def _save(memory: Path, known: dict) -> None:
    memory.parent.mkdir(mode=0o700, exist_ok=True)
    temporary = memory.with_suffix(".part")
    temporary.write_text(json.dumps({"known": known}), encoding="utf-8")
    os.replace(temporary, memory)


def accept_own_item(config: dict, path) -> None:
    """Records Macwarden's own service file as known after "enable" has rewritten it.

    Every update changes that file. Without this, Macwarden would report itself each time.
    """
    memory = _memory(config)
    try:
        known = json.loads(memory.read_text(encoding="utf-8"))["known"]
        known[str(path)] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except (OSError, ValueError, KeyError, TypeError):
        return  # No starting point yet: the first run records everything, this file included.
    _save(memory, known)


def _background_items(config: dict) -> list[dict]:
    folders = config.get("folders", list(ITEM_FOLDERS))
    if not isinstance(folders, list) or not 1 <= len(folders) <= 8 or not all(isinstance(item, str) and item for item in folders):
        raise ValueError("Background items: folders must be a list of one to eight paths.")
    memory = _memory(config)
    current = _items(folders)
    config["_checked"] = f"Background items compared with the state of the first run: {len(current)}, in {len(folders)} folders."
    try:
        known = json.loads(memory.read_text(encoding="utf-8"))["known"]
        if not isinstance(known, dict):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        # First run: what is installed now is the starting point. Only later additions and changes are reported.
        _save(memory, {path: mark for path, (mark, _text) in current.items()})
        return []
    findings = []
    for path, (mark, text) in sorted(current.items()):
        if known.get(path) == mark:
            continue
        changed = path in known
        findings.append({
            "key": f"{path}:{mark[:16]}", "severity": "medium",
            "title": "Background item changed" if changed else "New background item",
            "action": "Check that this belongs to software you installed or updated. If it does, acknowledge it. "
                      "If not, find out which program added it before you remove it.",
            "detail": text,
        })
    return findings


def _system_updates(config: dict) -> list[dict]:
    """Reads what macOS itself found on its last update check. Macwarden contacts no update server."""
    days = config.get("urgent_after_days", 3)
    if type(days) is not int or not 0 <= days <= 90:
        raise ValueError("System updates: urgent_after_days must be between 0 and 90.")
    try:
        with open(config.get("settings_file", UPDATE_SETTINGS), "rb") as file:
            settings = plistlib.loads(file.read(MAX_PLIST * 8))
        if not isinstance(settings, dict):
            raise ValueError
    except Exception:  # noqa: BLE001 - missing, unreadable or not a plist: all mean the check cannot say anything
        raise RuntimeError("System updates: the update settings of macOS could not be read.") from None
    now = int(time.time())
    memory = _memory(config)
    try:
        seen = json.loads(memory.read_text(encoding="utf-8"))["known"]
        if not isinstance(seen, dict):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        seen = {}
    findings, pending = [], {}
    offers = settings.get("FirstOfferDateDictionary")
    offers = offers if isinstance(offers, dict) else {}
    updates = settings.get("RecommendedUpdates")
    for update in updates if isinstance(updates, list) else []:
        if not isinstance(update, dict):
            continue
        name = " ".join(str(update.get("Display Name") or "Update").split())
        version = str(update.get("Display Version") or "")
        label = name if version and version in name else f"{name} {version}".strip()
        first = seen.get(label) if type(seen.get(label)) is int else now
        # macOS notes when it first offered an update. That is earlier than the first time Macwarden saw it.
        for key, offered in offers.items() if version else ():
            try:
                if f"_patch_{version}_" in key:
                    first = min(first, timegm(offered.timetuple()))
            except (AttributeError, TypeError, ValueError, OverflowError):
                continue
        pending[label] = first
        waiting = max(0, (now - first) // 86400)
        system = name.lower().startswith("macos") or update.get("MobileSoftwareUpdate") in (1, True)
        findings.append({
            "key": f"update:{label}",
            # An operating system update that has been waiting for some days is urgent. Everything else can wait a little.
            "severity": "high" if system and waiting >= days else "medium",
            "title": "macOS update is waiting" if system else "Software update is waiting",
            "action": "Install it in System Settings under General, Software Update, and restart if asked.",
            "detail": f"{label} is available" + (f" and has been waiting for {waiting} days." if waiting else "."),
        })
    if pending != seen:
        _save(memory, pending)
    off = sorted({text for key, text in UPDATE_SWITCHES.items() if settings.get(key) in (0, False)})
    try:
        looked = "macOS last looked for updates on " + settings.get("LastSuccessfulDate").strftime("%Y-%m-%d") + "."
    except (AttributeError, TypeError, ValueError):
        looked = "macOS has not recorded when it last looked for updates."
    config["_checked"] = (
        f"{looked} Updates waiting: {len(pending)}. Automatic updates are " + ("partly switched off." if off else "switched on.")
    )
    for text in off:
        findings.append({
            "key": f"setting:{text}", "severity": "medium", "title": "Automatic updates are partly switched off",
            "action": "Switch it on in System Settings under General, Software Update, Automatic Updates.",
            "detail": text + ".",
        })
    checked = settings.get("LastSuccessfulDate")
    try:
        idle = (now - timegm(checked.timetuple())) // 86400
    except (AttributeError, TypeError, ValueError, OverflowError):
        idle = None
    if idle is not None and idle >= 14:
        findings.append({
            "key": "stale-check", "severity": "medium", "title": "macOS has not checked for updates lately",
            "action": "Open System Settings, General, Software Update once, so macOS checks again.",
            "detail": f"The last successful update check was {idle} days ago.",
        })
    return findings


def _trust_settings(admin: bool) -> str:
    """Asks macOS which certificates have their own trust settings, for this user or set by an administrator."""
    try:
        result = subprocess.run(
            [SECURITY, "dump-trust-settings", *(["-d"] if admin else [])], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Trusted certificates: security could not be run.") from None
    output = result.stdout.decode("utf-8", "replace")
    if result.returncode == 0:
        return output
    # With nothing set, the command says so and ends with an error status.
    if "No Trust Settings were found" in output + result.stderr.decode("utf-8", "replace"):
        return ""
    raise RuntimeError(f"Trusted certificates: security failed (status {result.returncode}).")


def _trusted_certificates(config: dict) -> list[dict]:
    """Reports certificates that were given trust settings after the first run. Only their names are compared."""
    current = {}
    for admin, who in ((False, "this user"), (True, "an administrator")):
        for name in CERTIFICATE.findall(_trust_settings(admin)):
            current[f'{"admin" if admin else "user"}:{name}'] = f"{name}, set by {who}"
    if len(current) > MAX_CERTIFICATES:
        raise RuntimeError("Trusted certificates: more entries than expected.")
    names = sorted({text.split(", set by ")[0] for text in current.values()})
    config["_checked"] = (
        f"Certificates with their own trust settings: {len(names)} ({_some(names)})." if names
        else "No certificate has its own trust settings, so only the certificates that come with macOS are trusted."
    )
    memory = _memory(config)
    try:
        known = json.loads(memory.read_text(encoding="utf-8"))["known"]
        if not isinstance(known, dict):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        # First run: what is trusted now is the starting point. Only later additions are reported.
        _save(memory, dict.fromkeys(current, 1))
        return []
    return [{
        "key": f"trust:{key}", "severity": "high", "title": "New certificate with its own trust settings",
        "action": "Check that you or your employer installed it. A certificate you do not know can let someone read "
                  "your encrypted traffic. Remove it in Keychain Access if in doubt, acknowledge it if it is intended.",
        "detail": text + ".",
    } for key, text in sorted(current.items()) if key not in known]


# The four switches of macOS that everything else rests on: (name, program, arguments, text when on, severity when off).
PROTECTIONS = (
    ("FileVault", "/usr/bin/fdesetup", ["status"], "FileVault is On", "high",
     "Without it, anyone holding the Mac can read the disk. Switch it on in System Settings under Privacy & Security."),
    ("System Integrity Protection", "/usr/bin/csrutil", ["status"], "status: enabled", "high",
     "It keeps even an administrator from changing the system. Switch it back on from the recovery system with csrutil enable."),
    ("Gatekeeper", "/usr/sbin/spctl", ["--status"], "assessments enabled", "high",
     "It checks downloaded apps before their first start. Switch it on with: sudo spctl --master-enable"),
    ("The firewall", "/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], "Firewall is enabled", "medium",
     "Switch it on in System Settings under Network, Firewall."),
)


def _system_protection(config: dict) -> list[dict]:
    """Asks macOS whether its own protections are switched on. A switch that cannot be read is named, not guessed."""
    findings, on, unknown = [], [], []
    for name, program, arguments, expected, severity, advice in PROTECTIONS:
        try:
            result = subprocess.run(
                [program, *arguments], env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
            )
            output = (result.stdout + result.stderr).decode("utf-8", "replace")
        except (OSError, subprocess.SubprocessError):
            output = ""
        if expected in output:
            on.append(name)
        elif not output.strip():
            unknown.append(name)
        else:
            findings.append({
                "key": f"protection:{name}", "severity": severity, "title": "A protection of macOS is switched off",
                "action": advice, "detail": f"{name} is not switched on.",
            })
    if not on and not findings:
        raise RuntimeError("System protection: none of the switches could be read.")
    config["_checked"] = "Switched on: " + (_some(on) if on else "none") + "." + (f" Not readable: {_some(unknown)}." if unknown else "")
    return findings


def _backups(config: dict) -> list[dict]:
    """Asks Time Machine whether a backup destination is set up.

    When the last backup ran is not asked: macOS keeps that from a background check without Full Disk Access,
    and the command that would tell tries to mount the backup disk.
    """
    try:
        result = subprocess.run(
            ["/usr/bin/tmutil", "destinationinfo"], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Backups: tmutil could not be run.") from None
    output = (result.stdout + result.stderr).decode("utf-8", "replace")
    names = [" ".join(line.split(":", 1)[1].split()) for line in output.splitlines() if line.startswith("Name") and ":" in line]
    if names:
        config["_checked"] = f"Time Machine destinations: {len(names)} ({_some(names)}). When the last backup ran is not readable."
        return []
    if "No destinations configured" not in output:
        raise RuntimeError(f"Backups: tmutil gave no usable answer (status {result.returncode}).")
    config["_checked"] = "Time Machine has no backup destination."
    return [{
        "key": "no-destination", "severity": "medium", "title": "No Time Machine backup is set up",
        "action": "Set one up in System Settings under General, Time Machine. If you back up in another way, acknowledge this.",
        "detail": "Time Machine has no backup destination. A stolen, broken or encrypted disk would take everything that exists only on this Mac.",
    }]


def _since_first_run(config: dict, current: dict[str, tuple[str, str]], new: str, changed: str, action: str) -> list[dict]:
    """Compares what exists now, as key -> (fingerprint, description), with the first run. Findings stay until acknowledged."""
    memory = _memory(config)
    try:
        known = json.loads(memory.read_text(encoding="utf-8"))["known"]
        if not isinstance(known, dict):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        _save(memory, {key: mark for key, (mark, _text) in current.items()})
        return []
    return [{
        "key": f"{key}:{mark[:16]}", "severity": "medium", "title": changed if key in known else new,
        "action": action, "detail": text,
    } for key, (mark, text) in sorted(current.items()) if known.get(key) != mark]


STARTUP_FILES = (
    "~/.zshenv", "~/.zprofile", "~/.zshrc", "~/.zlogin", "~/.bash_profile", "~/.bashrc", "~/.profile",
    "~/.ssh/authorized_keys", "~/.ssh/config", "~/.gitconfig",
)


def _startup_files(config: dict) -> list[dict]:
    """Files that run or decide something every time you open a terminal, connect or use Git. A change is a finding."""
    files = config.get("files", list(STARTUP_FILES))
    if not isinstance(files, list) or not 1 <= len(files) <= 64 or not all(isinstance(item, str) and item for item in files):
        raise ValueError("Startup files: files must be a list of one to 64 paths.")
    current = {}
    for item in files:
        path = Path(item).expanduser()
        try:
            if path.stat().st_size > MAX_PLIST * 4:
                raise OSError
            current[str(path)] = (hashlib.sha256(path.read_bytes()).hexdigest(), str(path))
        except FileNotFoundError:
            continue
        except OSError:
            current[str(path)] = ("unreadable", f"{path}, not readable")
    config["_checked"] = f"Files compared with the state of the first run: {len(current)} ({_some(sorted(Path(key).name for key in current))})."
    return _since_first_run(
        config, current, "New startup file", "Startup file changed",
        "Open the file and look for a line you did not add. Installers often add one; if it is yours, acknowledge it.",
    )


EXTENSION_FOLDERS = (
    ("VS Code", "~/.vscode/extensions"), ("VS Code Insiders", "~/.vscode-insiders/extensions"),
    ("Cursor", "~/.cursor/extensions"), ("Windsurf", "~/.windsurf/extensions"),
)
BROWSERS = (
    ("Chrome", "~/Library/Application Support/Google/Chrome"), ("Edge", "~/Library/Application Support/Microsoft Edge"),
    ("Brave", "~/Library/Application Support/BraveSoftware/Brave-Browser"), ("Arc", "~/Library/Application Support/Arc/User Data"),
    ("Chromium", "~/Library/Application Support/Chromium"),
)
VERSION_SUFFIX = re.compile(r"-\d+(?:\.\d+)*(?:[-+.][A-Za-z0-9.-]+)?\Z")


def _folders(path: Path) -> list[str]:
    try:
        return sorted(entry.name for entry in os.scandir(path) if entry.is_dir(follow_symlinks=False) and not entry.name.startswith("."))
    except OSError:
        return []


def _extension_name(folder: Path, fallback: str) -> str:
    """The name from the extension's own description, when it states one in plain text. Nothing in it is run."""
    for version in _folders(folder)[-1:]:
        try:
            manifest = folder / version / "manifest.json"
            if manifest.stat().st_size <= MAX_PLIST:
                name = json.loads(manifest.read_text(encoding="utf-8")).get("name")
                if isinstance(name, str) and name.strip() and not name.startswith("__MSG_"):
                    return " ".join(name.split())[:80]
        except (OSError, ValueError, AttributeError):
            pass
    return fallback


def _extensions(config: dict) -> list[dict]:
    """Extensions of editors and browsers, by name. One that appears after the first run is a finding."""
    current, places = {}, set()
    for program, folder in EXTENSION_FOLDERS:
        for name in _folders(Path(folder).expanduser()):
            identity = VERSION_SUFFIX.sub("", name)
            current[f"{program}:{identity}"] = ("installed", f"{identity} in {program}")
            places.add(program)
    for program, folder in BROWSERS:
        base = Path(folder).expanduser()
        for profile in _folders(base):
            for identity in _folders(base / profile / "Extensions"):
                shown = _extension_name(base / profile / "Extensions" / identity, identity)
                current[f"{program}:{identity}"] = ("installed", f"{shown} in {program}")
                places.add(program)
        if len(current) > MAX_ITEMS * 2:
            raise RuntimeError("Extensions: more entries than expected.")
    config["_checked"] = f"Extensions known: {len(current)}" + (f", in {_some(sorted(places))}." if places else ".")
    return _since_first_run(
        config, current, "New editor or browser extension", "Editor or browser extension changed",
        "Check that you installed it. An extension reads what the editor or browser shows. Remove it if in doubt, acknowledge it if it is yours.",
    )


CREDENTIAL_FILES = (
    "~/.databrickscfg", "~/.netrc", "~/.npmrc", "~/.pypirc", "~/.git-credentials", "~/.aws/credentials", "~/.kube/config",
    "~/.docker/config.json", "~/.config/gh/hosts.yml", "~/.terraform.d/credentials.tfrc.json",
    "~/.azure/msal_token_cache.json", "~/.azure/service_principal_entries.json",
)
NOT_A_KEY = {"config", "authorized_keys", "known_hosts", "known_hosts.old", "environment"}


def _credential_files(config: dict) -> list[dict]:
    """Files that usually hold tokens or keys. Only their permissions are looked at, never their content."""
    files = config.get("files", list(CREDENTIAL_FILES))
    if not isinstance(files, list) or len(files) > 64 or not all(isinstance(item, str) and item for item in files):
        raise ValueError("Credential files: files must be a list of up to 64 paths.")
    paths = [Path(item).expanduser() for item in files]
    try:
        paths += [
            Path(entry.path) for entry in os.scandir(Path("~/.ssh").expanduser())
            if entry.is_file(follow_symlinks=False) and not entry.name.endswith(".pub") and entry.name not in NOT_A_KEY
        ]
    except OSError:
        pass
    found, findings = 0, []
    for path in sorted(set(paths)):
        try:
            mode = path.stat().st_mode
        except OSError:
            continue
        found += 1
        if mode & 0o077:
            findings.append({
                "key": f"open:{path}", "severity": "medium", "title": "File with credentials is readable by others",
                "action": f"Make it readable only by you: chmod 600 {path}",
                "detail": f"{path} has the permissions {mode & 0o777:o}. Other users and programs running as them can read it.",
            })
    config["_checked"] = f"Files with credentials found: {found}. Readable by others: {len(findings)}. Their content is not read."
    return findings


def collect(config: dict) -> list[dict]:
    """Return what is pending, exposed or newly started, as findings the user can act on or acknowledge."""
    more = {
        "system_protection": _system_protection, "startup_files": _startup_files,
        "extensions": _extensions, "credential_files": _credential_files, "backups": _backups,
    }
    if config["kind"] in more:
        return more[config["kind"]](config)
    if config["kind"] == "trusted_certificates":
        return _trusted_certificates(config)
    if config["kind"] == "system_updates":
        return _system_updates(config)
    if config["kind"] == "open_ports":
        return _open_ports(config)
    if config["kind"] == "background_items":
        return _background_items(config)
    raise ValueError("Unknown system source.")
