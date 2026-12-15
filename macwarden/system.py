"""Read-only checks of what this Mac exposes and starts: listening network ports and background items."""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import subprocess
from pathlib import Path

LSOF = "/usr/sbin/lsof"
LOOPBACK = {"127.0.0.1", "[::1]", "localhost"}
# What the two listeners are that every current Mac shows, so the first findings explain themselves.
KNOWN_LISTENERS = {
    "ControlCenter": " This is the AirPlay Receiver of macOS; it can be switched off in System Settings under AirDrop & Handoff.",
    "rapportd": " This is part of macOS and serves Handoff and other Continuity features between your Apple devices.",
}
ITEM_FOLDERS = ("~/Library/LaunchAgents", "/Library/LaunchAgents", "/Library/LaunchDaemons")
MAX_ITEMS = 500
MAX_PLIST = 256 * 1024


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
    return [{
        "key": f"{program}:{port}", "severity": "medium",
        "title": "Program accepts connections from the network",
        "action": "Check that you want this program reachable from other devices. If not, quit it or switch the feature off. "
                  "Acknowledge it if it is intended.",
        "detail": f"{program} listens on {'port ' + port if port.isdigit() else port} on all network interfaces."
                  + KNOWN_LISTENERS.get(program, ""),
    } for program, port in listening(result.stdout.decode("utf-8", "replace"))]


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


def collect(config: dict) -> list[dict]:
    """Return what is exposed or newly started, as findings the user can acknowledge."""
    if config["kind"] == "open_ports":
        return _open_ports(config)
    if config["kind"] == "background_items":
        return _background_items(config)
    raise ValueError("Unknown system source.")
