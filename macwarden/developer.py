"""Read-only adapters for local software inventory and Git secret scans."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


TOOL_PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
FINDINGS_EXIT = 42
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}\Z")
SCAN_ERROR = re.compile(r"(?im)(?:^|\s)(?:error\b(?:[:= ]|$)|\blevel=(?:error|fatal)\b)")
OSV_VERSION = re.compile(rb"(?m)^osv-scanner version: v?(\d+)\.(\d+)\.(\d+)(?:\+[^\s]+)?\r?$")


def _stable_key(*parts: object) -> str:
    values = json.dumps(parts, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(values.encode("utf-8")).hexdigest()


def _path(value: object, field: str) -> Path:
    if not isinstance(value, str) or not value.strip() or "\0" in value:
        raise ValueError(f"Developer scan: {field} must be a local path.")
    try:
        return Path(value).expanduser().resolve()
    except (OSError, RuntimeError):
        raise ValueError(f"Developer scan: {field} could not be resolved.") from None


def _local_text(value: object, limit: int = 150) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(character if character.isprintable() else " " for character in value)[:limit].strip()


def _trusted(executable: str, tool: str) -> str:
    """Refuses to start a program that someone other than you or root could have replaced."""
    try:
        target = Path(executable).resolve(strict=True)
        metadata = target.stat()
    except (OSError, RuntimeError):
        raise RuntimeError(f"{tool}: program not found.") from None
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid not in (0, os.getuid()) or metadata.st_mode & stat.S_IWOTH:
        raise RuntimeError(f"{tool}: not started, because {target} is writable by others or belongs to another user.")
    return executable


def _scan(
    config: dict, tool: str, arguments: list[str], *, cwd: Path, environment: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    override = config.get("executable")
    executable = shutil.which(tool, path=TOOL_PATH)
    if override is not None:
        if not isinstance(override, str) or not Path(override).is_absolute():
            raise ValueError(f"{tool}: executable must be an absolute path.")
        executable = str(_path(override, "executable"))
    if executable is None:
        raise RuntimeError(f"{tool}: program not found.")
    _trusted(executable, tool)

    timeout = config.get("timeout_seconds", 120)
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise ValueError(f"{tool}: timeout_seconds must be between 1 and 3600.")

    # Keep monitor secrets, Git credentials, proxy tokens and shell startup code out of the tools' environment.
    env = {"HOME": str(Path.home()), "PATH": TOOL_PATH, "LC_ALL": "C"}
    env.update(environment or {})
    try:
        return subprocess.run(
            [executable, *arguments], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{tool}: time limit exceeded.") from None
    except OSError:
        raise RuntimeError(f"{tool}: the program could not be started.") from None


def _read_json(result: subprocess.CompletedProcess, tool: str):
    try:
        return json.loads(result.stdout)
    except (ValueError, RecursionError):
        raise RuntimeError(f"{tool}: no valid JSON report received.") from None


def _objects(value: object, tool: str) -> list[dict]:
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise RuntimeError(f"{tool}: unknown format in the JSON report.")
    return value


def _high_score(value: object) -> bool:
    if isinstance(value, str) and value.strip().casefold() in {"high", "critical", "important"}:
        return True
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return False
    try:
        return 7 <= float(value) <= 10
    except ValueError:
        return False


def _advisory_event(advisory: str, name: str, version: str, category: str, priority: bool) -> dict:
    malicious = advisory.startswith("MAL-")
    return {
        "key": _stable_key(category, name, version, advisory),
        "severity": "high" if malicious else "medium" if priority else "low",
        "title": "Known malicious version found" if malicious else "Known package vulnerability found",
        "detail": f"{name} · {version or 'version unknown'} · {advisory}",
        "action": (
            "Check whether it was installed or run. If it ran, isolate the machine and revoke reachable secrets."
            if malicious else "Review the affected usage and move to a fixed package version."
        ),
        "url": f"https://osv.dev/vulnerability/{advisory}",
    }


def _identifiers(values: object) -> set[str]:
    if not isinstance(values, list):
        return set()
    return {value for value in values if isinstance(value, str) and ADVISORY_ID.fullmatch(value)}


def _osv_event(package: dict, ids: set[str], records: list[dict], score: object) -> dict | None:
    identifiers = ids | set().union(*(_identifiers(record.get("aliases")) for record in records))
    if not identifiers:
        return None
    advisory = min(identifiers, key=lambda value: (not value.startswith("MAL-"), not value.startswith("CVE-"), value))
    official_ids = _identifiers([record.get("id") for record in records]) or ids
    priority = _high_score(score)
    for record in records:
        # Scanner v2 computes CVSS (including vectors) on the advisory group. Older reports
        # may supply a textual ecosystem severity instead. Unknown severity stays in the digest.
        for field in ("database_specific", "ecosystem_specific"):
            metadata = record.get(field)
            if isinstance(metadata, dict) and _high_score(metadata.get("severity")):
                priority = True

    name = _local_text(package.get("name"), 180) or "Unknown package"
    version = _local_text(package.get("version"), 100)
    ecosystem = _local_text(package.get("ecosystem"), 50) or "OSV"
    event = _advisory_event(advisory, name, version, ecosystem, priority)
    if advisory not in official_ids and official_ids:
        event["url"] = f"https://osv.dev/vulnerability/{min(official_ids)}"
    return event


def _osv(config: dict) -> list[dict]:
    configured = config.get("lockfiles")
    if not isinstance(configured, list) or not configured:
        raise ValueError("osv-scanner: list at least one lockfile under lockfiles.")
    lockfiles = {_path(value, "lockfiles") for value in configured}
    if not all(path.is_file() for path in lockfiles):
        raise ValueError("osv-scanner: at least one explicitly selected lockfile is missing.")
    return _osv_scan(config, lockfiles)


DISTRIBUTION = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?\Z")
RELEASE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.!+_-]{0,63}\Z")
MAX_DISTRIBUTIONS = 20000
SKIP_FOLDERS = {"node_modules", "__pycache__", ".git", "include", "bin", "share"}


def _site_packages(root: Path, depth: int = 5):
    """Finds the folders Python installs packages into, below one environment or a folder of environments."""
    if root.name == "site-packages":
        yield root
        return
    if depth == 0:
        return
    try:
        entries = sorted(entry.name for entry in os.scandir(root) if entry.is_dir(follow_symlinks=False))
    except OSError:
        return
    for name in entries:
        if name not in SKIP_FOLDERS:
            yield from _site_packages(root / name, depth - 1)


def installed_packages(roots) -> dict[tuple[str, str], set[str]]:
    """Maps (name, version) of every installed Python package to the environments it sits in. Nothing is imported or run."""
    found: dict[tuple[str, str], set[str]] = {}
    for root in roots:
        for folder in _site_packages(Path(root).expanduser()):
            # lib/python3.x/site-packages: two levels up is the environment itself.
            home = folder.parents[2] if len(folder.parents) > 2 else folder
            place = "/".join(home.parts[-2:])
            try:
                names = [entry.name for entry in os.scandir(folder) if entry.name.endswith(".dist-info")]
            except OSError:
                continue
            for entry in names:
                name, _, version = entry[: -len(".dist-info")].rpartition("-")
                # Only plain names and versions get into the list the scanner reads, so a folder name cannot smuggle in an option.
                if not DISTRIBUTION.match(name) or not RELEASE.match(version):
                    continue
                found.setdefault((re.sub(r"[-_.]+", "-", name).lower(), version), set()).add(place)
                if len(found) > MAX_DISTRIBUTIONS:
                    raise RuntimeError("Python packages: more packages than expected.")
    return found


def _python_packages(config: dict) -> list[dict]:
    roots = config.get("roots")
    if not isinstance(roots, list) or not 1 <= len(roots) <= 256 or not all(isinstance(item, str) and item for item in roots):
        raise ValueError("Python packages: roots must be a list of folders.")
    packages = installed_packages(_path(item, "roots") for item in roots)
    places = sorted({place for found in packages.values() for place in found})
    config["_checked"] = f"Installed packages read: {len(packages)}, in {len(places)} environments" + (
        " (" + ", ".join(places[:6]) + (f" and {len(places) - 6} more" if len(places) > 6 else "") + ")." if places else "."
    )
    if not packages:
        return []
    with tempfile.TemporaryDirectory(prefix="macwarden-python-") as temporary:
        listing = _path(temporary, "roots") / "requirements.txt"
        listing.write_text("".join(f"{name}=={version}\n" for name, version in sorted(packages)), encoding="utf-8")
        events = _osv_scan(config, {listing}, named=False)
    # An environment easily holds hundreds of advisories. One finding per installed version keeps the list readable.
    merged, others = {}, []
    for event in events:
        parts = (event.get("detail") or "").split(" · ")
        if len(parts) == 3 and event["severity"] != "high":
            merged.setdefault((parts[0], parts[1]), []).append((parts[2], event))
        else:
            others.append(event)  # a known malicious version, or a note that the scan was incomplete
    ranks = {"low": 0, "medium": 1}
    for (name, version), found in sorted(merged.items()):
        found.sort(key=lambda item: (-ranks[item[1]["severity"]], item[0]))
        ids = [advisory for advisory, _event in found]
        places = sorted(packages.get((re.sub(r"[-_.]+", "-", name).lower(), version), ()))
        where = ", ".join(places[:3]) + (f" and {len(places) - 3} more" if len(places) > 3 else "")
        others.append({
            # The advisories are part of the key: a new one makes this a new finding, even after you acknowledged the old one.
            "key": _stable_key("python", name, version, sorted(ids)),
            "severity": found[0][1]["severity"],
            "title": "Installed Python package has known vulnerabilities",
            "action": "Update the package where it is installed, or delete the environment if you no longer use it.",
            "detail": f"{name} {version}: {len(ids)} known, for example {ids[0]}." + (f" Installed in {where}." if where else ""),
            "url": found[0][1].get("url"),
        })
    return others


def _project(folder: Path) -> str:
    """The name to show for a dependency list: its repository, also when the list sits in a subfolder."""
    for place in (folder, *list(folder.parents)[:3]):
        if (Path("/") / place / ".git").exists():
            return place.name
    return folder.name


def _osv_scan(config: dict, lockfiles: set[Path], named: bool = True) -> list[dict]:
    tool = "osv-scanner"
    offline = config.get("offline", True)
    if type(offline) is not bool:
        raise ValueError("osv-scanner: offline must be true or false.")
    refresh_db = config.get("refresh_db", False)
    if type(refresh_db) is not bool or (refresh_db and not offline):
        raise ValueError("osv-scanner: refresh_db must be true or false and requires offline mode.")
    cache = _path(config["db_cache"], "db_cache") if config.get("db_cache") is not None else None
    env = {"GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "CARGO_NET_OFFLINE": "true"}
    if cache:
        env["OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"] = str(cache)

    with tempfile.TemporaryDirectory(prefix="macwarden-osv-") as temporary:
        isolated = Path(temporary)
        policy = isolated / "osv-scanner.toml"
        policy.write_text("# Use scanner defaults; ignore per-project exclusions.\n", encoding="utf-8")
        arguments = [
            "scan", "source", "--format", "json", "--all-packages", "--no-resolve", "--no-call-analysis=all",
            "--config", str(policy),
        ]
        if offline:
            arguments.append("--offline")
        if refresh_db:
            _check_osv_refresh_version(config, isolated, env)
            arguments.append("--download-offline-databases")
        for path in sorted(lockfiles):
            arguments.extend(["-L", str(path)])
        result = _scan(config, tool, arguments, cwd=isolated, environment=env)

    if result.returncode not in {0, 1}:
        raise RuntimeError(f"osv-scanner: scan failed (status {result.returncode}). Check the lockfiles and the offline database.")
    parsed = _read_json(result, tool)
    if not isinstance(parsed, dict):
        raise RuntimeError("osv-scanner: unknown format in the JSON report.")

    events = []
    covered = set()
    ecosystems = set()
    has_findings = False
    projects: dict[str, set[str]] = {}
    for location in _objects(parsed.get("results"), tool):
        packages = _objects(location.get("packages"), tool)
        source = location.get("source")
        start = len(events)
        if packages and isinstance(source, dict) and isinstance(source.get("path"), str):
            reported = Path(source["path"])
            # Some scanner versions report paths relative to their filesystem scan root.
            for candidate in {Path("/") / reported, isolated / reported}:
                covered.update(lockfiles.intersection({_path(str(candidate), "Berichtspfad")}))
        for package_entry in packages:
            package = package_entry.get("package")
            if not isinstance(package, dict):
                raise RuntimeError("osv-scanner: package metadata is missing from the JSON report.")
            ecosystem = package.get("ecosystem")
            if ecosystem in ("npm", "PyPI"):
                ecosystems.add(ecosystem)
            records = _objects(package_entry.get("vulnerabilities") or [], tool)
            has_findings |= bool(records)
            groups = _objects(package_entry.get("groups") or [], tool)
            mapped: set[str] = set()
            for group in groups:
                ids = _identifiers(group.get("ids"))
                members = [record for record in records if record.get("id") in ids]
                identifiers = ids | _identifiers(group.get("aliases"))
                event = _osv_event(package, identifiers, members, group.get("max_severity"))
                if event is not None:
                    events.append(event)
                mapped.update(ids)
            for record in records:
                if record.get("id") not in mapped:
                    event = _osv_event(package, _identifiers([record.get("id")]), [record], None)
                    if event is not None:
                        events.append(event)

        # Which project a finding belongs to, so you know where to update.
        folder = _project(Path(source["path"]).parent) if isinstance(source, dict) and isinstance(source.get("path"), str) else ""
        for event in events[start:]:
            projects.setdefault(event["key"], set()).add(folder)
    for event in events if named else ():
        folders = sorted(projects.get(event["key"], set()) - {""})
        if folders:
            event["asset"] = ("In " + ", ".join(folders[:3]) + (f" and {len(folders) - 3} more" if len(folders) > 3 else ""))[:120]

    if named:
        listed = sum(len(_objects(location.get("packages"), tool)) for location in _objects(parsed.get("results"), tool))
        config["_checked"] = f"Dependency lists read: {len(lockfiles)}. Packages with a known vulnerability: {listed}."
    if not covered or (result.returncode == 1 and not has_findings):
        raise RuntimeError("osv-scanner: no confirmed scan. Check the lockfiles and the offline database.")
    unread = sorted(path for path in lockfiles - covered if not _nothing_listed(path))
    if unread or SCAN_ERROR.search(result.stderr.decode("utf-8", errors="replace")):
        shown = ", ".join("/".join(path.parts[-3:]) for path in unread[:4])
        events.append({
            "key": "lockfile-coverage",
            "severity": "medium",
            "incomplete": True,
            "title": "Package check incomplete",
            "action": "Check the lockfile format and the OSV database for every ecosystem in use.",
            "detail": (
                f"Not read: {shown}" + (f" and {len(unread) - 4} more" if len(unread) > 4 else "") + "."
                if unread else "The scanner reported an error while reading the dependency lists."
            ),
        })
    if offline and _offline_database_problem(cache, ecosystems, verify_age=not refresh_db):
        events.append({
            "key": "offline-database-availability",
            "severity": "medium",
            "incomplete": True,
            "title": "Local OSV database is missing or outdated",
            "action": "Update the public OSV database and repeat the package check.",
        })
    return events


def _nothing_listed(path: Path) -> bool:
    """True for a dependency list that names no package: a requirements.txt that only points to other files,
    or the package-lock.json of a project without dependencies. The scanner has nothing to report for
    it, which is not a failure."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
    except OSError:
        return False
    if path.name == "requirements.txt":
        return not any(line.strip() and not line.lstrip().startswith(("#", "-")) for line in text.splitlines())
    if path.name == "package-lock.json":
        try:
            document = json.loads(text)
        except ValueError:
            return False
        if not isinstance(document, dict):
            return False
        packages, older = document.get("packages", {}), document.get("dependencies", {})
        # The entry with the empty name is the project itself.
        return isinstance(packages, dict) and not set(packages) - {""} and not older
    return False


def _check_osv_refresh_version(config: dict, cwd: Path, env: dict[str, str]) -> None:
    # Older builds could allow additional network plugins during download. Use a release
    # with the network-plugin fix and validation of downloaded archives.
    result = _scan(config, "osv-scanner", ["--version"], cwd=cwd, environment=env)
    match = OSV_VERSION.search(result.stdout)
    if result.returncode or match is None or tuple(map(int, match.groups())) < (2, 7, 1):
        raise RuntimeError("osv-scanner: automatic database download requires version 2.7.1 or newer.")


def _offline_database_problem(cache: Path | None, ecosystems: set[str], *, verify_age: bool) -> bool:
    fallback = "Library/Caches" if sys.platform == "darwin" else ".cache"
    roots = [cache] if cache else [Path.home() / fallback, Path("/tmp")]
    cutoff = time.time() - 7 * 24 * 60 * 60
    for ecosystem in ecosystems:
        for root in roots:
            try:
                modified = (root / "osv-scalibr" / ecosystem / "all.zip").stat().st_mtime
            except OSError:
                continue
            if verify_age and modified < cutoff:
                return True
            break
        else:
            return True
    return False


GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
    # A repository carries its own Git configuration, and some settings name a program for Git to start.
    # These overrides rank above the repository's file, so reading a repository never starts one of them.
    "GIT_CONFIG_COUNT": "3",
    "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false",
    "GIT_CONFIG_KEY_1": "log.showSignature", "GIT_CONFIG_VALUE_1": "false",
    "GIT_CONFIG_KEY_2": "core.hooksPath", "GIT_CONFIG_VALUE_2": "/dev/null",
}
OBJECT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")


def _git(path: Path, arguments: list[str], stdin: bytes | None = None) -> bytes | None:
    """Reads metadata from a repository. Returns None if Git is missing or fails."""
    executable = shutil.which("git", path=TOOL_PATH)
    if executable is None:
        return None
    try:
        _trusted(executable, "git")
        result = subprocess.run(
            [executable, "-C", str(path), *arguments],
            env={"HOME": str(Path.home()), "PATH": TOOL_PATH, "LC_ALL": "C", **GIT_ENV},
            input=stdin, stdin=None if stdin is not None else subprocess.DEVNULL,
            capture_output=True, timeout=30, check=False,
        )
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return None
    return result.stdout if result.returncode == 0 else None


def _git_tips(path: Path) -> set[str] | None:
    """All tips of the repository: every reference and HEAD."""
    refs = _git(path, ["for-each-ref", "--format=%(objectname)"])
    if refs is None:
        return None
    head = _git(path, ["rev-parse", "--verify", "--quiet", "HEAD"]) or b""
    lines = (refs + b"\n" + head).decode("ascii", errors="replace").split()
    return {line for line in lines if OBJECT_ID.fullmatch(line)} or None


def _git_known(path: Path, tips: list[str]) -> bool:
    """Checks whether the remembered tips are still in the repository, for example after a history cleanup."""
    answer = _git(path, ["cat-file", "--batch-check"], stdin="".join(f"{tip}\n" for tip in tips).encode("ascii"))
    return answer is not None and b"missing" not in answer and len(answer.splitlines()) == len(tips)


# Raised when the way findings are judged changes, so every repository is searched in full once more.
MEMORY_FORMAT = 2
# Rules that match a shape, not a known kind of key. Their findings are possible secrets, not urgent ones.
GUESSING_RULES = {"generic-api-key"}
# Fields that look like keys and are not: values Azure Data Factory writes into a repository by design,
# and the Application Insights key, which every visitor of a web page receives anyway.
HARMLESS_FIELDS = {"encryptedcredential", "customizedcheckpointkey", "instrumentationkey"}
# A field named like an identifier (client_id, tokenId) holds an identifier. Only the guessing rule is told so.
IDENTIFIER = re.compile(r"(?:[_-][Ii][Dd]|[a-z]Id|[A-Z]_?ID)\Z")
FIELD = re.compile(r"""([A-Za-z_][A-Za-z0-9_.-]{1,60})["']?\s*[:=]\s*["']?REDACTED""")


def _scan_memory(config: dict) -> Path | None:
    state = config.get("_state_dir")
    if not isinstance(state, str) or config.get("incremental", True) is not True:
        return None
    digest = hashlib.sha256(str(config.get("name")).encode("utf-8")).hexdigest()[:24]
    return Path(state) / "scan-state" / f"{digest}.json"


def _load_memory(memory: Path | None, path: Path) -> dict | None:
    if memory is None:
        return None
    try:
        saved = json.loads(memory.read_text(encoding="utf-8"))
        tips, findings, full_at = saved["tips"], saved["findings"], saved["full_at"]
        if (saved.get("format") != MEMORY_FORMAT or saved.get("path") != str(path) or type(full_at) is not int or not isinstance(findings, list)
                or not isinstance(tips, list) or not tips or len(tips) > 5000
                or not all(isinstance(tip, str) and OBJECT_ID.fullmatch(tip) for tip in tips)
                or not all(isinstance(item, dict) and isinstance(item.get("key"), str) for item in findings)):
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return saved


def _save_memory(memory: Path | None, path: Path, tips: set[str], findings: list[dict], full_at: int) -> None:
    if memory is None:
        return
    try:
        memory.parent.mkdir(mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            dir=memory.parent, prefix=".scan-", mode="w", encoding="utf-8", delete=False,
        ) as file:
            temporary = Path(file.name)
            json.dump({
                "format": MEMORY_FORMAT, "path": str(path), "tips": sorted(tips), "findings": findings, "full_at": full_at,
            }, file)
        temporary.replace(memory)
    except OSError:
        pass


def _gitleaks(config: dict) -> list[dict]:
    """One finding per repository, however many places the scanner reports. A single place keeps its own wording."""
    urgent, possible, others = [], [], []
    for event in _gitleaks_findings(config):
        if event.get("incomplete"):
            others.append(event)
        elif (event.get("detail") or "").split(" · ")[0] in GUESSING_RULES:
            possible.append({
                **event, "severity": "medium", "title": "Possible secret found",
                "action": "This pattern is a guess. Look at the place; if it is a real key, revoke or rotate it at its issuer.",
            })
        else:
            urgent.append(event)
    return others + _one_per_repository(urgent, "Potentially exposed secrets found") \
        + _one_per_repository(possible, "Possible secrets found")


def _one_per_repository(secrets: list[dict], title: str) -> list[dict]:
    if len(secrets) < 2:
        return secrets
    files: dict[str, int] = {}
    for event in secrets:
        name = (event.get("detail") or "").split(" · ")[-1].rsplit(":", 1)[0] or "unnamed file"
        files[name] = files.get(name, 0) + 1
    busiest = sorted(files.items(), key=lambda item: (-item[1], item[0]))[:3]
    return [{
        # The places are part of the key: a new one makes this a new finding, even after you acknowledged the old one.
        "key": _stable_key("secrets", sorted(event["key"] for event in secrets)),
        "severity": secrets[0]["severity"],
        "title": title,
        "detail": f"{len(secrets)} places in {len(files)} files, most of them in "
                  + ", ".join(f"{name} ({count})" for name, count in busiest) + ".",
        "action": "Review them locally and revoke or rotate a real secret at its issuer. "
                  "If this is a project you only cloned, acknowledge it.",
    }]


def _gitleaks_findings(config: dict) -> list[dict]:
    tool = "gitleaks"
    path = _path(config.get("path"), "path")
    if not path.is_dir():
        raise ValueError("gitleaks: the configured directory is missing.")
    mode = config.get("mode", "git")
    if mode not in ("git", "dir"):
        raise ValueError("gitleaks: mode must be git or dir.")
    full_days = config.get("full_scan_days", 7)
    if type(full_days) is not int or not 1 <= full_days <= 90:
        raise ValueError("gitleaks: full_scan_days must be between 1 and 90.")

    # Between two full scans the scan only looks at commits added since the last run.
    # Earlier findings stay remembered until the next full scan.
    memory = _scan_memory(config) if mode == "git" else None
    tips = _git_tips(path) if memory else None
    saved = _load_memory(memory, path) if tips else None
    now = int(time.time())
    fresh = bool(saved) and 0 <= now - saved["full_at"] < full_days * 86400 and _git_known(path, saved["tips"])
    # Files you named yourself in the configuration, for data that only looks like keys. The repository cannot set this.
    ignored = config.get("ignore_files", [])
    if not isinstance(ignored, list) or len(ignored) > 32 or not all(isinstance(item, str) and item for item in ignored):
        raise ValueError("gitleaks: ignore_files must be a list of up to 32 file paths inside the repository.")
    # Remembered findings carry only the file name, so that is what a later "ignore_files" is matched against.
    names = {Path(item).name for item in ignored}
    carried = [
        item for item in (saved["findings"] if fresh else [])
        if (item.get("detail") or "").split(" · ")[-1].rsplit(":", 1)[0] not in names
    ]
    if fresh and set(saved["tips"]) == tips:
        config["_checked"] = "No new commits since the last search of the history."
        return [dict(item) for item in carried]
    exclusions = " --not " + " ".join(saved["tips"]) if fresh else ""

    with tempfile.TemporaryDirectory(prefix="macwarden-gitleaks-") as temporary:
        isolated = Path(temporary)
        arguments = [
            mode, "--redact=100", "--no-banner", "--no-color", "--ignore-gitleaks-allow",
            "--report-format=json", "--report-path=-", f"--exit-code={FINDINGS_EXIT}",
        ]
        if mode == "git":
            arguments.append("--log-opts=--all --full-history --no-ext-diff --no-textconv" + exclusions)
        arguments.extend(["--", str(path)])
        result = _scan(config, tool, arguments, cwd=isolated, environment={
            "GITLEAKS_CONFIG_TOML": "[extend]\nuseDefault = true\n", **GIT_ENV,
        })

    # Gitleaks cannot build web links for some remotes, such as Azure DevOps over SSH, and logs that as an error.
    # The scan itself is complete, so that line must not count as a failed scan.
    stderr = "\n".join(
        line for line in result.stderr.decode("utf-8", errors="replace").splitlines() if "skipping finding links" not in line
    )
    if result.returncode not in {0, 1, FINDINGS_EXIT}:
        raise RuntimeError(f"gitleaks: scan failed (status {result.returncode}).")
    commits = re.search(r"(\d+) commits scanned", stderr)
    config["_checked"] = (
        (f"Commits searched: {commits.group(1)}" if commits else "History searched")
        + (", the whole history." if not fresh else ", those added since the last search.")
    )
    parsed = _read_json(result, tool)
    findings = _objects([] if parsed is None else parsed, tool)
    if (result.returncode == FINDINGS_EXIT and not findings) or (result.returncode == 1 and not findings):
        raise RuntimeError("gitleaks: no verifiable scan report. Check the Git repository or the Gitleaks version.")

    fields = config.get("ignore_fields", [])
    if not isinstance(fields, list) or len(fields) > 32 or not all(isinstance(item, str) and item for item in fields):
        raise ValueError("gitleaks: ignore_fields must be a list of up to 32 field names.")
    harmless = HARMLESS_FIELDS | {item.lower() for item in fields}
    events = []
    for finding in findings:
        filename = finding.get("File")
        if filename in ignored:
            continue
        # The report arrives with the value blacked out. What is left names the field the value stands in.
        named = FIELD.search(finding.get("Match")) if isinstance(finding.get("Match"), str) else None
        if named and named.group(1).lower() in harmless:
            continue
        if named and finding.get("RuleID") in GUESSING_RULES and IDENTIFIER.search(named.group(1)):
            continue
        basename = _local_text(Path(filename).name) if isinstance(filename, str) else ""
        rule = _local_text(finding.get("RuleID"), 80) or "Gitleaks"
        line = finding.get("StartLine")
        location = f"{basename}:{line}" if basename and type(line) is int else basename
        fingerprint = finding.get("Fingerprint")
        key = _stable_key("secret", fingerprint or [finding.get(field) for field in ("Commit", "File", "RuleID", "StartLine", "StartColumn")])
        events.append({
            "key": key,
            "severity": "high",
            "title": "Potentially exposed secret found",
            "detail": f"{rule} · {location}" if location else rule,
            "action": "Review the finding locally and revoke or rotate a real secret at its issuer.",
        })
    seen = {event["key"] for event in events}
    events.extend(dict(item) for item in carried if item["key"] not in seen)
    if result.returncode == 1 or "partial scan" in stderr.casefold() or SCAN_ERROR.search(stderr):
        events.append({
            "key": "git-scan-coverage",
            "severity": "medium",
            "incomplete": True,
            "title": "Secret scan incomplete",
            "action": "Check access to the repository and the local Git and Gitleaks scan.",
        })
    elif tips:
        _save_memory(memory, path, tips, events, saved["full_at"] if fresh else now)
    return events


def _homebrew(config: dict) -> list[dict]:
    tool = "brew"
    with tempfile.TemporaryDirectory(prefix="macwarden-brew-") as temporary:
        result = _scan(config, tool, ["vulns", "--json"], cwd=Path(temporary), environment={
            "HOMEBREW_NO_ANALYTICS": "1",
            "HOMEBREW_NO_AUTO_UPDATE": "1",
            "HOMEBREW_NO_ENV_HINTS": "1",
        })
    if result.returncode not in {0, 1}:
        raise RuntimeError(f"brew vulns: query failed (status {result.returncode}).")
    parsed = _read_json(result, tool)
    if not isinstance(parsed, dict) or type(parsed.get("complete")) is not bool:
        raise RuntimeError("brew vulns: the JSON report with coverage data is missing. Check the Homebrew version.")

    unverified = parsed.get("outdated_without_sbom", [])
    if not isinstance(unverified, list) or not all(isinstance(item, str) for item in unverified):
        raise RuntimeError("brew vulns: coverage data could not be read.")
    events = []
    for formula in _objects(parsed.get("findings"), tool):
        identifier = formula.get("formula")
        if not isinstance(identifier, str) or identifier in unverified:
            continue
        name = _local_text(identifier) or "Unknown formula"
        version = _local_text(formula.get("version"), 100)
        for advisory in _objects(formula.get("vulnerabilities"), tool):
            advisory_ids = _identifiers([advisory.get("id")])
            if advisory_ids:
                events.append(_advisory_event(advisory_ids.pop(), name, version, "Homebrew", _high_score(advisory.get("severity"))))

    # brew vulns returns the skipped formulae as a list of names, older versions as a count.
    skipped = parsed.get("skipped_formulae")
    skipped = len(skipped) if isinstance(skipped, list) else skipped if type(skipped) is int else 0
    only_skipped = (
        config.get("tolerate_skipped") is True
        and not parsed["complete"]
        and not unverified
        and not parsed.get("unscanned_formulae")
        and skipped > 0
    )
    if only_skipped:
        # brew vulns cannot check formulae without a usable source address at all.
        # With tolerate_skipped the run counts as complete and the gap stays visible as a note.
        events.append({
            "key": "formula-coverage-skipped",
            "severity": "low",
            "title": "Homebrew cannot check some formulae",
            "action": "See the list with brew vulns --list-skipped. No action needed while the count stays stable.",
            "detail": f"{skipped} formulae without a usable source address.",
        })
    elif not parsed["complete"] or (result.returncode != 0 and not events):
        events.append({
            "key": "formula-coverage",
            "severity": "medium",
            "incomplete": True,
            "title": "Homebrew check incomplete",
            "action": "Check skipped formulae and installed versions with brew vulns --list-skipped.",
        })
    return events


def collect(config: dict) -> list[dict]:
    """Return advisory, exposure and coverage events without saving raw tool reports."""
    adapters = {"osv": _osv, "python_packages": _python_packages, "gitleaks": _gitleaks, "homebrew": _homebrew}
    adapter = adapters.get(config.get("kind"))
    if adapter is None:
        raise ValueError("Unknown developer source.")
    priorities = {"low": 0, "medium": 1, "high": 2}
    events: dict[str, dict] = {}
    for event in adapter(config):
        current = events.get(event["key"])
        if current is None or priorities[event["severity"]] > priorities[current["severity"]]:
            events[event["key"]] = event
    return list(events.values())
