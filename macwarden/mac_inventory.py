"""Read installed macOS app and CLI metadata without running discovered programs."""

import hashlib
import os
import plistlib
import stat
import subprocess
from collections import defaultdict
from itertools import islice
from pathlib import Path
from xml.parsers.expat import ExpatError


APP_DIRS = ("/Applications", "~/Applications")
CLI_DIRS = ("/opt/homebrew/bin", "/usr/local/bin", "~/.local/bin", "~/.cargo/bin")
MAX_APPS = 500
MAX_CLI_ENTRIES = 4_000
MAX_PLIST = 2 * 1024 * 1024
MAX_VERIFY = 12
BREW_ROOTS = (Path("/opt/homebrew"), Path("/usr/local"))
APP_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _text(value, size=160):
    if not isinstance(value, str):
        return None
    return "".join(char if char.isprintable() else " " for char in value).strip()[:size] or None


def _directories(config, key, defaults):
    values = config.get(key, list(defaults))
    if not isinstance(values, list) or len(values) > 16:
        raise ValueError(f"{key} must be a list of at most 16 local paths.")
    roots = []
    for value in values:
        if not isinstance(value, str) or not value or "\0" in value:
            raise ValueError(f"Invalid local path in {key}.")
        path = Path(value).expanduser()
        if not path.is_absolute():
            raise ValueError(f"{key} needs absolute paths or paths starting with ~/.")
        roots.append(path)
    return list(dict.fromkeys(roots))


def _verify_names(config):
    values = config.get("verify_apps", [])
    if not isinstance(values, list) or len(values) > MAX_VERIFY or any(
        not isinstance(value, str) or not value or len(value) > 200 or "/" in value or "\0" in value
        for value in values
    ):
        raise ValueError(f"verify_apps takes up to {MAX_VERIFY} exact app names or bundle IDs.")
    return {value.casefold() for value in values}


def _whose_package(target):
    for root in BREW_ROOTS:
        if target.is_relative_to(root):
            parts = target.relative_to(root).parts
            if len(parts) >= 4 and parts[0] in {"Cellar", "Caskroom"}:
                return ("homebrew" if parts[0] == "Cellar" else "homebrew_cask", parts[1], parts[2])
    return "local", None, None


def _signal(kind, path, severity, title, action, detail):
    key = hashlib.sha256(os.fsencode(path)).hexdigest()[:24]
    return {
        "key": f"{kind}:{key}", "severity": severity, "title": title, "action": action,
        "detail": _text(detail, 550),
    }


def _entries(path, limit, coverage, *, required):
    try:
        with os.scandir(path) as iterator:
            entries = list(islice(iterator, limit + 1))
    except FileNotFoundError:
        coverage["missing_dirs"].append(str(path))
        if required:
            coverage["errors"].append(f"Configured directory is missing: {path}")
        return [], 0
    except OSError:
        coverage["errors"].append(f"Directory not reliably readable: {path}")
        return [], 0
    if len(entries) > limit:
        coverage["errors"].append(f"Inventory limit reached: {path}")
    return sorted(entries[:limit], key=lambda item: item.name.casefold()), min(len(entries), limit)


def _app_metadata(path):
    app = os.open(path, APP_FLAGS)
    try:
        contents = os.open("Contents", APP_FLAGS, dir_fd=app)
        try:
            descriptor = os.open("Info.plist", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=contents)
            with os.fdopen(descriptor, "rb") as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PLIST:
                    raise ValueError("Not a regular, small Info.plist")
                data = source.read(MAX_PLIST + 1)
                if len(data) > MAX_PLIST:
                    raise ValueError("Info.plist too large")
                document = plistlib.loads(data)
                if not isinstance(document, dict):
                    raise ValueError("Info.plist is not a mapping")
                return document
        finally:
            os.close(contents)
    finally:
        os.close(app)


def _signature(path):
    try:
        check = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--deep", "--strict", "--verbose=2", str(path)],
            cwd="/", env={"LANG": "C", "PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    if check.returncode == 0:
        return "valid_on_disk"
    error = check.stderr[-8192:].lower()
    # An unsigned embedded component does not imply the whole bundle is unsigned.
    if b"code object is not signed at all" in error and b"in subcomponent" not in error:
        return "unsigned"
    if any(marker in error for marker in (
        b"sealed resource is missing or invalid", b"code or signature have been modified",
        b"code or signature has been modified",
    )):
        return "integrity_error"
    return "inconclusive"


def _apps(roots, verify, coverage, findings, *, required):
    remaining = MAX_APPS
    checked = 0
    matched = set()
    rows = []
    for root in roots:
        if root.is_symlink():
            coverage["errors"].append(f"App directory is a symbolic link: {root}")
            continue
        entries, consumed = _entries(root, remaining, coverage, required=required)
        remaining -= consumed
        for entry in entries:
            if not entry.name.casefold().endswith(".app"):
                continue
            path = Path(entry.path)
            if entry.is_symlink():
                coverage["skipped_app_symlinks"].append(str(path))
                continue
            try:
                if not entry.is_dir(follow_symlinks=False):
                    continue
                metadata = _app_metadata(path)
            except (OSError, ValueError, ExpatError, plistlib.InvalidFileException, RecursionError, OverflowError):
                coverage["errors"].append(f"App metadata not readable: {path}")
                metadata = {}
            name, bundle_id = _text(entry.name), _text(metadata.get("CFBundleIdentifier"))
            matches = verify.intersection({entry.name.casefold(), (bundle_id or "").casefold()})
            matched.update(matches)
            signature = "not_checked"
            if matches and checked < MAX_VERIFY:
                checked += 1
                signature = _signature(path)
                if signature == "integrity_error":
                    findings.append(_signal(
                        "signature", path, "high", "App code signature could not be verified",
                        "Do not open the app again. Check the installation source and signature and escalate if tampering is confirmed.", str(path),
                    ))
                elif signature == "unsigned":
                    findings.append(_signal(
                        "signature", path, "medium", "Selected app is unsigned",
                        "Check whether this installation is unsigned on purpose. Compare its origin with the expected source.", str(path),
                    ))
                elif signature != "valid_on_disk":
                    coverage["errors"].append(f"Signature check inconclusive: {path}")
            elif matches:
                coverage["errors"].append(f"Limit for signature checks reached: {path}")
            build = _text(metadata.get("CFBundleVersion"))
            rows.append({
                "name": name, "path": str(path), "bundle_id": bundle_id,
                "version": _text(metadata.get("CFBundleShortVersionString")) or build,
                "build": build, "signature": signature,
            })
    coverage["signature_targets_missing"] = sorted(verify - matched)
    coverage["signature_checks"] = checked
    if coverage["signature_targets_missing"]:
        findings.append({
            "key": "signature-targets-missing", "severity": "medium", "title": "Selected apps are missing from the inventory",
            "action": "Check the install location or bundle ID and confirm expected changes.",
            "detail": _text(" · ".join(coverage["signature_targets_missing"]), 550),
        })
    return rows


def _check_permissions(metadata, path, kind, findings):
    if metadata.st_mode & stat.S_IWOTH:
        severity, group = "high", "all local users"
    elif metadata.st_mode & stat.S_IWGRP:
        severity, group = "medium", "the assigned group"
    else:
        return
    findings.append(_signal(
        kind, path, severity, "CLI path has extended write permissions",
        "Check ownership and permissions. With unknown write access, use the tool again only once that is clarified.",
        f"{path} is writable by {group} (GID {metadata.st_gid}, mode {stat.S_IMODE(metadata.st_mode):04o}).",
    ))


def _cli(roots, coverage, findings, *, required):
    names = defaultdict(set)
    checked_targets = set()
    rows = []
    remaining = MAX_CLI_ENTRIES
    for root in roots:
        entries, consumed = _entries(root, remaining, coverage, required=required)
        remaining -= consumed
        try:
            mode = root.stat()
            if stat.S_ISDIR(mode.st_mode):
                _check_permissions(mode, root, "cli-dir-mode", findings)
        except FileNotFoundError:
            pass  # _entries already reported absent directories with the caller's policy.
        except OSError:
            if entries:  # _entries already reported a failure to open the directory.
                coverage["errors"].append(f"CLI directory could not be checked: {root}")
        for entry in entries:
            if entry.name.startswith("."):
                continue
            path = Path(entry.path)
            try:
                target = path.resolve(strict=True)
                info = target.stat()
            except FileNotFoundError:
                if entry.is_symlink():
                    coverage["broken_cli_links"].append(str(path))
                continue
            except (OSError, RuntimeError):
                coverage["errors"].append(f"CLI entry could not be checked: {path}")
                continue
            if not stat.S_ISREG(info.st_mode) or not info.st_mode & 0o111:
                continue
            if target not in checked_targets:
                _check_permissions(info, target, "cli-file-mode", findings)
                checked_targets.add(target)
            source, package, version = _whose_package(target)
            name = _text(entry.name)
            if not name:
                continue
            prior = names[name]
            rows.append({
                "name": name, "path": str(path), "target": str(target), "source": source,
                "package": package, "version": version,
                "shadowed": bool(prior and target not in prior),
            })
            prior.add(target)
    return rows


def inventory(config):
    """Return bounded, local software metadata and coverage for the requested scope."""
    app_dirs = _directories(config, "app_dirs", APP_DIRS)
    cli_dirs = _directories(config, "cli_dirs", CLI_DIRS)
    if not app_dirs and not cli_dirs:
        raise ValueError("Configure at least one app or CLI directory.")
    coverage = {"missing_dirs": [], "errors": [], "skipped_app_symlinks": [], "broken_cli_links": []}
    findings = []
    apps = _apps(app_dirs, _verify_names(config), coverage, findings, required="app_dirs" in config)
    cli = _cli(cli_dirs, coverage, findings, required="cli_dirs" in config)
    coverage["app_dirs"] = [str(path) for path in app_dirs]
    coverage["cli_dirs"] = [str(path) for path in cli_dirs]
    coverage["complete"] = not coverage["errors"]
    if not coverage["complete"]:
        findings.append({
            "key": "inventory-coverage", "severity": "medium", "title": "Mac inventory partly limited",
            "action": "Check read permissions and configured paths. See the details of the local inventory.",
            "detail": _text(" · ".join(coverage["errors"][:4]), 550), "incomplete": True,
        })
    return {"apps": apps, "cli": cli, "coverage": coverage, "findings": findings}


def collect(config):
    """Return persistent permission, signature, and coverage findings as monitor signals."""
    return inventory(config)["findings"]
