from __future__ import annotations

import html
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from .core import LABELS, group_events

# The report needs no script. <details> handles expanding and collapsing.
CSS = """
:root {
    color-scheme: light dark;
    --page: #eef1f5; --tile: #ffffff; --sunken: #f5f7fa; --line: #dfe4eb; --ink: #131820; --muted: #5c6675;
    --calm: #0f7a55; --calm-wash: #e3f4ec; --warn: #8f5e00; --warn-wash: #fbf0d4;
    --alarm: #bf3027; --alarm-wash: #fde8e5; --quiet: #4f5b6a; --quiet-wash: #e9edf2; --link: #1d5fd0;
    font-family: ui-rounded, "SF Pro Rounded", -apple-system, BlinkMacSystemFont, "Helvetica Neue", sans-serif;
    font-size: 16px; line-height: 1.45; background: var(--page); color: var(--ink);
}
@media (prefers-color-scheme: dark) {
    :root {
        --page: #0d1015; --tile: #161a21; --sunken: #1b2029; --line: #262c37; --ink: #eef1f5; --muted: #8f99a8;
        --calm: #46d39a; --calm-wash: #12261f; --warn: #f3bb4a; --warn-wash: #2b2210;
        --alarm: #ff7a6e; --alarm-wash: #33191a; --quiet: #a3aebc; --quiet-wash: #1f252f; --link: #7fb2ff;
    }
}
* { box-sizing: border-box; }
body { margin: 0; }
h1, h2, h3, p, ul, dl, dd, dt { margin: 0; padding: 0; }
ul { list-style: none; }
a { color: var(--link); text-underline-offset: .16em; }
a:focus-visible, summary:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; border-radius: .4rem; }
code { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: .8em; }
.page { width: min(100% - 2.5rem, 76rem); margin-inline: auto; padding-block: 1.5rem 3rem; }
.bar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: .5rem 1rem; margin-bottom: 1rem; }
.bar strong { font-size: 1rem; font-weight: 700; }
.bar span { color: var(--muted); font-size: .84rem; }
.tile { background: var(--tile); border: 1px solid var(--line); border-radius: 1.1rem; padding: 1.15rem 1.25rem; min-width: 0; }
.top { display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: .9rem; }
.verdict { grid-column: span 7; display: flex; gap: 1.1rem; align-items: center; padding: 1.5rem 1.6rem; border-color: transparent; background: var(--wash); }
.verdict-calm { --tone: var(--calm); --wash: var(--calm-wash); }
.verdict-warn { --tone: var(--warn); --wash: var(--warn-wash); }
.verdict-alarm { --tone: var(--alarm); --wash: var(--alarm-wash); }
.verdict svg { flex: none; width: 3.4rem; height: 3.4rem; color: var(--tone); }
h1 { font-size: clamp(1.45rem, 2.6vw, 2.05rem); line-height: 1.15; font-weight: 720; letter-spacing: -.015em; }
.verdict p { margin-top: .4rem; color: var(--muted); font-size: .9rem; }
.verdict p.also { color: var(--ink); }
.figures { grid-column: span 5; display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .9rem; }
.figures > :last-child:nth-child(odd) { grid-column: 1 / -1; }
.figure { display: flex; flex-direction: column; justify-content: space-between; gap: .35rem; }
.figure dt { color: var(--muted); font-size: .84rem; }
.figure dd { font-size: 2rem; line-height: 1; font-weight: 720; font-variant-numeric: tabular-nums; }
.figure dd small { font-size: 1rem; font-weight: 500; color: var(--muted); }
.figure.is-alarm dd { color: var(--alarm); }
.figure.is-warn dd { color: var(--warn); }
.figure.is-calm dd { color: var(--calm); }
.runs { grid-column: 1 / -1; display: flex; flex-wrap: wrap; gap: .4rem 2.2rem; align-items: center; padding-block: .85rem; font-size: .9rem; color: var(--muted); }
.runs b { color: var(--ink); font-weight: 650; font-variant-numeric: tabular-nums; }
section { margin-top: 2rem; }
h2 { font-size: 1.15rem; font-weight: 700; }
.lede { color: var(--muted); font-size: .88rem; margin-top: .15rem; max-width: 46rem; }
.stack { margin-top: .8rem; display: grid; gap: .7rem; }
.urgent { background: var(--alarm-wash); border: 1px solid transparent; border-radius: .9rem; padding: .75rem 1.1rem; }
.urgent > summary { display: grid; grid-template-columns: 4.6rem minmax(0, 1fr) auto 1rem; gap: .8rem; align-items: baseline; }
.urgent > summary::after { content: "+"; color: var(--muted); font-weight: 600; text-align: right; }
.urgent[open] > summary::after { content: "\\2212"; }
.urgent .what { font-weight: 700; }
.urgent .count { color: var(--muted); font-size: .84rem; }
.do { margin-top: .65rem; font-size: .95rem; }
.do strong { font-weight: 700; }
summary { cursor: pointer; list-style: none; }
summary::-webkit-details-marker { display: none; }
.row { background: var(--tile); border: 1px solid var(--line); border-radius: .9rem; }
.row > summary { display: grid; grid-template-columns: 4.6rem minmax(0, 1fr) auto 1rem; gap: .8rem; align-items: baseline; padding: .75rem 1.1rem; }
.row > summary::after { content: "+"; color: var(--muted); font-weight: 600; text-align: right; }
.row[open] > summary::after { content: "\\2212"; }
.chip { display: inline-block; font-size: .76rem; font-weight: 700; border-radius: 99rem; padding: .12rem .6rem; text-align: center; }
.lvl-10 { color: var(--quiet); background: var(--quiet-wash); }
.lvl-20 { color: var(--warn); background: var(--warn-wash); }
.lvl-30, .lvl-40 { color: var(--tile); background: var(--alarm); }
.what { font-weight: 650; overflow-wrap: anywhere; }
.what small { font-weight: 400; color: var(--muted); font-size: .86em; }
.count { color: var(--muted); font-size: .84rem; white-space: nowrap; font-variant-numeric: tabular-nums; }
.inside { padding: .1rem 1.1rem 1rem 6.5rem; font-size: .9rem; overflow-wrap: anywhere; }
.urgent .inside { padding: .6rem 0 0; }
.inside ul { margin-top: .5rem; display: grid; gap: .25rem; }
.inside li { color: var(--muted); }
.inside li .ref { color: var(--ink); }
.ack { margin-top: .65rem; color: var(--muted); font-size: .84rem; }
.ack code { color: var(--ink); background: var(--sunken); padding: .15rem .45rem; border-radius: .4rem; user-select: all; }
.more > summary { margin-top: .8rem; padding: .75rem 1.1rem; background: var(--tile); border: 1px solid var(--line); border-radius: .9rem; font-weight: 650; }
.more > summary::after { content: " show"; color: var(--link); font-weight: 400; }
.more[open] > summary::after { content: " hide"; }
.sources { margin-top: .6rem; display: grid; grid-template-columns: repeat(auto-fill, minmax(17.5rem, 1fr)); gap: .9rem; }
.source { display: flex; flex-direction: column; gap: .55rem; }
.source header { display: flex; align-items: center; gap: .55rem; }
.source .dot { flex: none; width: .62rem; height: .62rem; border-radius: 50%; background: var(--tone); }
.source h3 { flex: 1; min-width: 0; font-size: 1rem; font-weight: 700; overflow-wrap: anywhere; }
.source .pill { flex: none; font-size: .76rem; font-weight: 700; color: var(--tone); background: var(--wash); border-radius: 99rem; padding: .12rem .6rem; }
.state-ok { --tone: var(--calm); --wash: var(--calm-wash); }
.state-waiting { --tone: var(--quiet); --wash: var(--quiet-wash); }
.state-error { --tone: var(--alarm); --wash: var(--alarm-wash); }
.state-open { --tone: var(--warn); --wash: var(--warn-wash); }
.sources.slim { grid-template-columns: repeat(auto-fill, minmax(15rem, 1fr)); gap: .45rem; }
.source.slim { padding: .5rem .85rem; border-radius: .7rem; gap: .3rem; }
.source.slim h3 { font-size: .9rem; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; overflow-wrap: normal; }
.source.slim .dot { width: .5rem; height: .5rem; }
.fold { margin-top: .9rem; }
.fold > summary { display: flex; align-items: center; gap: .55rem; padding: .75rem 1.1rem; background: var(--tile); border: 1px solid var(--line); border-radius: .9rem; }
.fold > summary .dot { flex: none; width: .62rem; height: .62rem; border-radius: 50%; background: var(--tone); }
.fold > summary .size { flex: 1; color: var(--muted); font-size: .86rem; }
.fold > summary .pill { flex: none; font-size: .76rem; font-weight: 700; color: var(--tone); background: var(--wash); border-radius: 99rem; padding: .12rem .6rem; }
.fold > summary::after { content: "+"; color: var(--muted); font-weight: 600; }
.fold[open] > summary::after { content: "\\2212"; }
.tier { margin-top: 1.4rem; font-size: 1rem; font-weight: 700; display: flex; flex-wrap: wrap; align-items: baseline; gap: .2rem .7rem; }
.tier span { color: var(--muted); font-size: .86rem; font-weight: 400; }
.source { position: relative; }
.source:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.detail { position: absolute; z-index: 5; top: calc(100% + .55rem); left: -1px; right: -1px; background: var(--tile); border: 1px solid var(--line);
    border-radius: .9rem; padding: .95rem 1.1rem; font-size: .88rem; box-shadow: 0 .6rem 1.6rem rgb(0 0 0 / .16);
    opacity: 0; visibility: hidden; transition: opacity .12s ease, visibility .12s; }
.detail::before { content: ""; position: absolute; top: -.42rem; left: 1.5rem; width: .75rem; height: .75rem; background: inherit;
    border-left: 1px solid var(--line); border-top: 1px solid var(--line); transform: rotate(45deg); }
.source:hover, .source:focus { z-index: 6; }
.source:hover .detail, .source:focus .detail { opacity: 1; visibility: visible; }
.detail p { color: var(--muted); }
.detail .last { margin-top: .55rem; color: var(--ink); overflow-wrap: anywhere; }
.detail .last strong { font-weight: 650; }
@media (prefers-reduced-motion: reduce) { .detail { transition: none; } }
@media (hover: none) { .detail { position: static; opacity: 1; visibility: visible; box-shadow: none; border: 0; border-top: 1px solid var(--line); border-radius: 0; padding: .7rem 0 0; }
    .detail::before { display: none; } }
.source .about { color: var(--muted); font-size: .9rem; flex: 1; }
.source .when { color: var(--muted); font-size: .84rem; font-variant-numeric: tabular-nums; }
.source .problem { color: var(--alarm); font-size: .86rem; overflow-wrap: anywhere; }
.facts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem .8rem; margin-top: .7rem; padding-top: .7rem; border-top: 1px solid var(--line); }
.facts dt { color: var(--muted); font-size: .76rem; }
.facts dd { font-size: .92rem; font-weight: 600; font-variant-numeric: tabular-nums; }
.foot { margin-top: 2.5rem; color: var(--muted); font-size: .84rem; max-width: 46rem; }
.empty { margin-top: .8rem; color: var(--muted); font-size: .95rem; }
@media (max-width: 62rem) {
    .verdict, .figures { grid-column: 1 / -1; }
    .figures { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
@media (max-width: 38rem) {
    .page { width: calc(100% - 1.5rem); }
    .figures { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .verdict svg { display: none; }
    .row > summary { grid-template-columns: 4.2rem minmax(0, 1fr) 1rem; }
    .count { display: none; }
    .inside { padding-left: 1.1rem; }
}
@media print { details > *:not(summary) { display: block; } .page { width: 100%; } }
"""

PACKAGE_TITLE = "Known package vulnerability found"


def stamp(value):
    return datetime.fromtimestamp(value).astimezone().strftime("%Y-%m-%d %H:%M %Z") if value is not None else "pending"


def esc(value):
    return html.escape(str(value), quote=True)


def plural(count, one, many):
    return f"{count} {one if count == 1 else many}"


def safe_link(value, label):
    if value:
        try:
            parts = urlsplit(value)
            if parts.scheme == "https" and parts.hostname and not (parts.username or parts.password):
                return f'<a href="{esc(value)}" rel="noreferrer">{esc(label)}</a>'
        except ValueError:
            pass
    return esc(label)


def package_parts(event):
    """Splits "name · version · id" from package findings. Other findings return None."""
    detail = event["detail"] or ""
    parts = [part.strip() for part in detail.split(" · ")]
    if event["title"] == PACKAGE_TITLE and len(parts) == 3 and all(parts):
        return parts
    return None


def ack_hint(events):
    numbers = " ".join(str(event["id"]) for event in sorted(events, key=lambda item: item["id"]))
    return f'<p class="ack">Acknowledge with <code>macwarden ack {numbers}</code></p>'


def urgent_bundles(events):
    """Urgent findings as the cards of the overview: related ones together, and one card per source and kind of finding."""
    bundles = {}
    for group in group_events([event for event in events if event["level"] >= 30]).values():
        key = (tuple(sorted({event["source"] for event in group})), group[0]["title"])
        bundles.setdefault(key, []).extend(group)
    return list(bundles.values())


def urgent_cards(groups, names=None):
    names = names or {}
    cards = []
    for group in groups:
        lead = group[0]
        sources = sorted({names.get(event["source"], event["source"]) for event in group})
        notes = []
        for event in group[:URGENT_LINES]:
            pieces = [f"#{event['id']}"]
            if event["asset"]:
                pieces.append(esc(event["asset"]))
            if event["occurred_at"]:
                pieces.append("event time " + esc(event["occurred_at"]))
            pieces.append("recorded " + esc(stamp(event["first_seen"])))
            line = ", ".join(pieces)
            if event["detail"]:
                line += f'<br><span class="ref">{esc(event["detail"])}</span>'
            link = safe_link(event["url"], "View at the source") if event["url"] else ""
            notes.append(f"<li>{line}{' ' + link if link.startswith('<a') else ''}</li>")
        if len(group) > URGENT_LINES:
            notes.append(f"<li>and {len(group) - URGENT_LINES} more of this kind</li>")
        # One row per source and kind of finding. A single incident is open, several start closed and open on click.
        cards.append(
            f'<details class="urgent"{" open" if len(groups) == 1 else ""}><summary>'
            f'<span class="chip lvl-{lead["level"]}">{LABELS[lead["level"]]}</span>'
            f'<span class="what">{esc(lead["title"])}</span>'
            f'<span class="count">{esc(", ".join(sources))}{f" · {len(group)} findings" if len(group) > 1 else ""}</span></summary>'
            f'<p class="do"><strong>Do first:</strong> {esc(lead["action"])}</p>'
            f'<div class="inside" style="padding-left:0"><ul>{"".join(notes)}</ul>{ack_hint(group)}</div></details>'
        )
    # A handful is readable at a glance. Beyond that the rest waits behind one row.
    first, rest = cards[:URGENT_SHOWN], cards[URGENT_SHOWN:]
    more = (
        f'<details class="more"><summary>{len(rest)} more urgent {"incident" if len(rest) == 1 else "incidents"}</summary>'
        f'<div class="stack" style="margin-top:.8rem">{"".join(rest)}</div></details>' if rest else ""
    )
    return f'<div class="stack">{"".join(first)}</div>{more}'


URGENT_SHOWN = 8
URGENT_LINES = 6


def routine_bundles(events):
    """Groups findings below level high into the rows of the overview: one per severity and kind of finding."""
    bundles = {}
    for event in events:
        bundles.setdefault((event["level"], event["title"]), []).append(event)
    return bundles


def routine_rows(events, names=None):
    """One expandable row per kind of finding. Inside, the checks that reported it, and each package once."""
    names = names or {}
    rows = []
    for (level, title), members in sorted(routine_bundles(events).items(), key=lambda item: (-item[0][0], -len(item[1]), item[0][1])):
        by_source = {}
        for event in members:
            by_source.setdefault(names.get(event["source"], event["source"]), []).append(event)
        parts = []
        for where, found in sorted(by_source.items(), key=lambda item: (-len(item[1]), item[0])):
            packages, projects = {}, {}
            for event in found:
                package = package_parts(event)
                if package:
                    packages.setdefault((package[0], package[1]), []).append(safe_link(event["url"], package[2]))
                    projects[(package[0], package[1])] = event["asset"] or ""
            if packages and sum(len(links) for links in packages.values()) == len(found):
                lines = [
                    f'{esc(name)} <small>{esc(version)}</small> <span class="ref">'
                    f'{", ".join(links[:4])}{f" and {len(links) - 4} more" if len(links) > 4 else ""}</span>'
                    f'{" <small>" + esc(projects[(name, version)]) + "</small>" if projects[(name, version)] else ""}'
                    for (name, version), links in sorted(packages.items(), key=lambda item: (-len(item[1]), item[0]))
                ]
            else:
                lines = [
                    f'#{event["id"]} <span class="ref">{esc(event["detail"] or "No further details.")}</span>'
                    f'{" " + safe_link(event["url"], "Source") if event["url"] else ""}' for event in found
                ]
            # With several checks behind one row, each line starts with the check it comes from.
            lead = f"<strong>{esc(where)}</strong> " if len(by_source) > 1 else ""
            parts.extend(f"<li>{lead}{line}</li>" for line in lines)
        count = esc(next(iter(by_source))) if len(by_source) == 1 else f"{len(by_source)} checks"
        if len(members) > 1:
            count += f" · {len(members)} findings"
        rows.append(
            f'<details class="row"><summary><span class="chip lvl-{level}">{LABELS[level]}</span>'
            f'<span class="what">{esc(title)}</span><span class="count">{count}</span></summary>'
            f'<div class="inside"><p>{esc(members[0]["action"])}</p><ul>{"".join(parts)}</ul>{ack_hint(members)}</div></details>'
        )
    return f'<div class="stack">{"".join(rows)}</div>'


# What a check does, as a sentence with a verb. A bare "Credentials in the Git history" next to "Healthy"
# reads as if credentials had been found.
SUBJECTS = {
    "mac_inventory": "Checks installed apps and command line tools",
    "homebrew": "Looks for known vulnerabilities in Homebrew packages",
    "system_updates": "Looks for macOS updates that are waiting",
    "open_ports": "Lists programs that accept connections from the network",
    "background_items": "Watches for new or changed programs that start by themselves",
    "gitleaks": "Searches the Git history for credentials",
    "trusted_certificates": "Watches which certificates this Mac is told to trust",
    "system_protection": "Checks that the protections of macOS are switched on",
    "startup_files": "Watches the files that run when you open a terminal or connect",
    "extensions": "Watches for new extensions in editors and browsers",
    "credential_files": "Checks who can read the files that hold your tokens and keys",
    "backups": "Checks that a Time Machine backup is set up",
    "python_packages": "Looks for known vulnerabilities in installed Python packages",
    "osv": "Looks for known vulnerabilities in the packages your projects depend on",
}


def subject(collector):
    """Says in a phrase what the source checks. The name of the repository or domain is the title, so it is not repeated here."""
    kind = collector.get("kind")
    if kind == "osv" and collector.get("lockfiles"):
        folders = sorted({Path(str(item)).parent.name for item in collector["lockfiles"]})
        return "Looks for known vulnerabilities in the packages of " + (", ".join(folders) if len(folders) <= 2 else f"{len(folders)} projects")
    if kind == "dns":
        record = collector.get("record_type", "DNS")
        return {
            "MX": "Compares the mail servers of the domain with what you expect",
            "NS": "Compares the name servers of the domain with what you expect",
        }.get(record, f"Compares the {record} records of the domain with what you expect")
    return SUBJECTS.get(kind, "Custom check")


def label(collector):
    """The title of a source: the folder name of the repository or the domain itself, exactly as the user knows it."""
    kind = collector.get("kind")
    if kind == "gitleaks" and collector.get("path"):
        return Path(str(collector["path"])).name
    if kind == "osv":
        return "dependencies"
    if kind == "dns" and collector.get("hostname"):
        return f'{collector["hostname"]} {collector.get("record_type", "")}'.strip()
    return collector.get("name", "")


def labels(collectors):
    return {item.get("name"): label(item) or item.get("name") for item in collectors or []}


def rhythm(minutes):
    if minutes == 60:
        return "Hourly"
    if minutes == 1440:
        return "Daily"
    if minutes % 1440 == 0:
        return f"Every {minutes // 1440} days"
    if minutes % 60 == 0:
        return f"Every {minutes // 60} hours"
    return f"Every {minutes} minutes"


def field(row, name):
    try:
        return row[name]
    except (KeyError, IndexError):
        return None


def brief(value, now=None):
    """Short time: on the same day only the clock time, otherwise with the date."""
    if value is None:
        return "never"
    moment = datetime.fromtimestamp(value).astimezone()
    today = datetime.fromtimestamp(now).astimezone().date() if now is not None else None
    return moment.strftime("%H:%M" if moment.date() == today else "%d %b %H:%M")


# How much a check matters, as the three groups of the overview. "priority" on a source overrides it.
TIERS = (
    (1, "Most important", "This Mac itself. A finding here deserves a look the same day."),
    (2, "Important", "The software installed on it."),
    (3, "Additional", "Your own projects and domains."),
)
TIER_OF = {
    "system_protection": 1, "system_updates": 1, "open_ports": 1, "background_items": 1, "startup_files": 1,
    "trusted_certificates": 1,
    "mac_inventory": 2, "homebrew": 2, "python_packages": 2, "extensions": 2, "credential_files": 2, "backups": 2,
    "osv": 3, "gitleaks": 3, "dns": 3,
}
EXPLAIN = {
    "system_updates": "Uses what macOS found on its own last check and contacts no update server. A macOS update turns urgent after a few days.",
    "open_ports": "Each one is a finding until you acknowledge it, so every listener is approved once. Programs that only listen on this Mac itself are left out.",
    "background_items": "Compared with the state of the first run, because this is how unwanted software makes itself stay.",
    "trusted_certificates": "Compared with the state of the first run. A certificate you did not add can let someone read your encrypted traffic. Only the names are compared.",
    "python_packages": "Reads which packages pip, pipx and uv installed, in your projects and for your user, and compares them with the public vulnerability database. Nothing is imported or run.",
    "system_protection": "FileVault, System Integrity Protection, Gatekeeper and the firewall. A switch like these can flip with an update or an installer, and nothing else tells you.",
    "startup_files": "Compared with the state of the first run. A line added to your shell profile or to the keys allowed to log in is how unwanted software comes back without an entry among the background items.",
    "extensions": "Compared with the state of the first run, by name. An extension sees what the editor or browser shows, and one you did not install is worth a look.",
    "credential_files": "Looks only at the permissions of files such as .databrickscfg, .netrc and your private SSH keys. Their content is never read.",
    "backups": "Asks Time Machine whether a backup destination exists. When the last backup ran is not covered: macOS does not let a background check read that.",
    "mac_inventory": "Looks for paths that others can write to and at the code signature of apps you name. Nothing that is found gets started.",
    "homebrew": "Homebrew does the lookup and fetches the public vulnerability database for it.",
    "osv": "Compared with the public vulnerability database. A known malicious version is urgent, a known vulnerability is not.",
    "gitleaks": "Between full scans only new commits are searched. Findings are stored without the secret itself.",
    "dns": "Compared with the records you expect. A change can mean that mail or the whole domain is being redirected.",
}


def tile_state(source, findings):
    """The pill of a tile and its colour: failed, pending, urgent, open or healthy."""
    urgent = sum(event["level"] >= 30 for event in findings)
    if source["error"]:
        return "Failed", "error"
    if source["last_success"] is None:
        return "Pending", "waiting"
    if urgent:
        return f"{urgent} urgent", "error"
    if findings:
        return f"{len(findings)} open", "open"
    return "Healthy", "ok"


FOLD_FROM = 7  # tiles in one group before repositories are folded by their parent folder


def place(path, roots):
    """Which row a repository belongs to and what it is called there.

    Below a watched folder that is the first folder underneath, so a copy two levels down sits in the same row
    as its neighbours and carries the folders in between in its name. Elsewhere it is the parent folder.
    """
    path = Path(str(path))
    for root in roots or ():
        try:
            parts = path.relative_to(Path(str(root))).parts
        except ValueError:
            continue
        if len(parts) > 1:
            return parts[0], "/".join(parts[1:])
        if parts:
            return Path(str(root)).name, parts[0]
    return path.parent.name, path.name


def folded(members, known, by_source, tile, compact=None, roots=None):
    """Tiles of one group. With many repositories, those in the same folder collapse into one row that opens on click."""
    parents, titles = {}, {}
    for item in members:
        collector = known.get(item["name"]) or {}
        if collector.get("kind") == "gitleaks" and collector.get("path"):
            row, titles[item["name"]] = place(collector["path"], roots)
            parents.setdefault(row, []).append(item)
    folds = {name: items for name, items in parents.items() if len(items) >= 2} if len(members) >= FOLD_FROM else {}
    inside = {item["name"] for items in folds.values() for item in items}
    parts = []
    loose = "".join(tile(item) for item in members if item["name"] not in inside)
    if loose:
        parts.append(f'<div class="sources">{loose}</div>')
    rank = {"error": 0, "open": 1, "waiting": 2, "ok": 3}
    for name, items in sorted(folds.items()):
        # What needs attention first, then by name, so a repository is found where the alphabet puts it.
        items = sorted(items, key=lambda item: (
            rank[tile_state(item, by_source.get(item["name"], []))[1]], titles[item["name"]].lower()))
        states = [tile_state(item, by_source.get(item["name"], [])) for item in items]
        findings = [event for item in items for event in by_source.get(item["name"], [])]
        failed = sum(text == "Failed" for text, _ in states)
        urgent = sum(event["level"] >= 30 for event in findings)
        if failed:
            status, state = f"{failed} failed", "error"
        elif urgent:
            status, state = f"{urgent} urgent", "error"
        elif findings:
            status, state = f"{len(findings)} open", "open"
        elif any(text == "Pending" for text, _ in states):
            status, state = "Pending", "waiting"
        else:
            status, state = "Healthy", "ok"
        parts.append(
            f'<details class="fold state-{state}"{" open" if state in ("error", "open") else ""}><summary><span class="dot"></span>'
            f'<strong>{esc(name)}</strong><span class="size">{len(items)} repositories, searched for credentials</span>'
            f'<span class="pill">{status}</span></summary>'
            f'<div class="sources slim">{"".join((compact or tile)(item, titles[item["name"]]) for item in items)}</div></details>'
        )
    return "".join(parts)


def source_tile(source, collector, now, findings, note="", compact=False, title=None):
    """One tile: what the source checks, its state and when it last ran. Hovering opens a second card with how it works, what it looked at last time and its schedule."""
    status, state = tile_state(source, findings)
    about = f'<p class="about">{esc(subject(collector))}</p>' if collector and not compact else ""
    problem = f'<p class="problem">{esc(source["error"])}</p>' if source["error"] else ""
    checked = ""
    detail = ""
    explanation = EXPLAIN.get(collector.get("kind")) if collector else None
    if explanation:
        minutes = collector.get("interval_minutes", 30)
        facts = [("Schedule", rhythm(minutes)), ("Last checked", brief(source["last_success"], now) if source["last_success"] is not None else "not yet")]
        attempt = field(source, "last_attempt")
        if attempt is not None:
            moment = attempt + minutes * 60
            facts.append(("Due again", brief(moment, now) if now is None or moment > now else "on the next run"))
        rows = "".join(f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>" for label, value in facts)
        last = f'<p class="last"><strong>Last time:</strong> {esc(note)}</p>' if note else ""
        detail = f'<div class="detail" role="note"><p>{esc(explanation)}</p>{last}<dl class="facts">{rows}</dl></div>'
    name = esc(title or (label(collector) if collector else source["name"]))
    if compact:
        # Inside a folded row: one line per repository. The dot carries "healthy", a pill appears only for anything else.
        pill = "" if state == "ok" else f'<span class="pill">{status}</span>'
        return (
            f'<article class="tile source slim state-{state}" tabindex="0"><header><span class="dot"></span>'
            f'<h3 title="{name}">{name}</h3>{pill}</header>{problem}{detail}</article>'
        )
    return (
        f'<article class="tile source state-{state}" tabindex="0"><header><span class="dot"></span>'
        f'<h3>{name}</h3><span class="pill">{status}</span></header>'
        f'{about}{problem}{checked}{detail}</article>'
    )


def source_rows(sources, collectors=None, now=None, events=(), checked=None, roots=None):
    """The sources as tiles, grouped by how much they matter. Within a group, what needs attention comes first."""
    if not sources:
        return '<p class="empty">No source is configured.</p>'
    known = {item.get("name"): item for item in collectors or []}
    by_source = {}
    for event in events:
        by_source.setdefault(event["source"], []).append(event)

    def tier(source):
        collector = known.get(source["name"]) or {}
        return collector.get("priority") or TIER_OF.get(collector.get("kind"), 3)

    def attention(source):
        findings = by_source.get(source["name"], [])
        worst = max((event["level"] for event in findings), default=0)
        return (0 if source["error"] else 1 if worst >= 30 else 2 if findings else 3, -len(findings))

    groups = []
    for number, title, lede in TIERS:
        members = sorted((source for source in sources if tier(source) == number), key=attention)
        if not members:
            continue
        def tile(item, compact=False, title=None):
            return source_tile(item, known.get(item["name"]), now, by_source.get(item["name"], []),
                               (checked or {}).get(item["name"], ""), compact, title)

        tiles = folded(members, known, by_source, tile, lambda item, title: tile(item, True, title), roots)
        groups.append(f'<h3 class="tier">{title}<span>{lede}</span></h3>{tiles}')
    # Without configuration details, as in an old call, everything lands in one group without a heading.
    return "".join(groups) if collectors else f'<div class="sources">{"".join(source_tile(item, None, now, by_source.get(item["name"], [])) for item in sources)}</div>'


def verdict(urgent, routine, failed):
    more = f'<p class="also">{plural(routine, "more item", "more items")} to handle when convenient.</p>' if urgent and routine else ""
    if urgent:
        text = "1 incident needs your attention now." if urgent == 1 else f"{urgent} incidents need your attention now."
        tone = "alarm"
    elif failed:
        text = "Nothing urgent, but monitoring has gaps."
        tone = "warn"
    elif routine:
        text = f"Nothing urgent. {plural(routine, 'item', 'items')} to work through."
        tone = "calm"
    else:
        text = "All quiet. No open findings."
        tone = "calm"
    also = f'<p class="also">{plural(failed, "source delivers", "sources deliver")} no data right now.</p>' if failed else ""
    return tone, text, more + also


SHIELDS = {
    "calm": '<path d="M9 12.5l2.2 2.2L15.2 10" stroke-linecap="round" stroke-linejoin="round"/>',
    "warn": '<path d="M12 8.2v4.6M12 15.9v.1" stroke-linecap="round"/>',
    "alarm": '<path d="M12 8.2v4.6M12 15.9v.1" stroke-linecap="round"/>',
}


def shield(tone):
    return (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">'
        '<path d="M12 3l7 2.6v5.6c0 4.3-2.8 8-7 9.8-4.2-1.8-7-5.5-7-9.8V5.6L12 3z" stroke-linejoin="round"/>'
        f'{SHIELDS[tone]}</svg>'
    )


def figure(label, value, tone=""):
    return f'<div class="tile figure{" is-" + tone if tone else ""}"><dt>{esc(label)}</dt><dd>{value}</dd></div>'


def write_report(
    destination, events, sources, now, *, demo=False, collectors=None, acknowledged=None, checked=None, roots=None,
):
    urgent_groups = urgent_bundles(events)
    medium = [event for event in events if event["level"] == 20]
    low = [event for event in events if event["level"] < 20]
    failed = sum(bool(source["error"]) for source in sources)
    healthy = sum(source["last_success"] is not None and not source["error"] for source in sources)
    names = labels(collectors)
    medium_rows = routine_rows(medium, names) if medium else ""
    low_rows = routine_rows(low, names) if low else ""
    routine = len(routine_bundles(medium + low))
    tone, headline, also = verdict(len(urgent_groups), routine, failed)
    origin = "Demo with sample data" if demo else "local report"
    # An open tab reloads itself every five minutes. The demo stays static.
    refresh = "" if demo else '<meta http-equiv="refresh" content="300">'

    # The headline already says how much is urgent and how much can wait. The figures add what it does not say.
    figures = []
    if acknowledged is not None:
        figures.append(figure("Acknowledged", acknowledged))
    figures.append(figure(
        "Checks working", f'{healthy}<small> of {len(sources)}</small>',
        "calm" if sources and healthy == len(sources) else "alarm" if failed else "",
    ))
    runs = [f'<span>Last run <b>{esc(brief(now, now))}</b></span>']
    if collectors and not demo:
        runs.append(f'<span>Next automatic run around <b>{esc(brief(now + 900, now))}</b></span>')
        runs.append('<span>The agent starts at every login and then every 15 minutes.</span>')

    sections = []
    if urgent_groups:
        sections.append(
            '<section aria-labelledby="urgent"><h2 id="urgent">Act now</h2>'
            f'{urgent_cards(urgent_groups, names)}</section>'
        )
    if medium:
        sections.append(
            '<section aria-labelledby="routine"><h2 id="routine">Handle when convenient</h2>'
            f'<p class="lede">{plural(len(medium), "finding", "findings")}, one row per kind of finding. '
            f'Click a row for details.</p>{medium_rows}</section>'
        )
    if low:
        sections.append(
            '<section aria-labelledby="notes"><h2 id="notes">For your information</h2>'
            f'<details class="more"><summary>{plural(len(low), "note", "notes")} of low severity</summary>'
            f'{low_rows}</details></section>'
        )
    sections.append(
        '<section aria-labelledby="sources"><h2 id="sources">What is checked</h2>'
        '<p class="lede">Each tile is one check and its state. Point at a tile, or tab to it, for a card with how the check works, '
        'what it looked at last time and when it runs again. If the Mac sleeps, the agent catches up afterwards.</p>'
        f'{source_rows(sources, collectors, now, events, checked, roots)}</section>'
    )
    document = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f'{refresh}'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'\">"
        f'<title>Macwarden</title><style>{CSS}</style></head><body><main class="page">'
        f'<div class="bar"><strong>Macwarden</strong>'
        f'<span>{origin[0].upper() + origin[1:]}, as of {esc(stamp(now))}'
        f'{"" if demo else ". The page reloads every five minutes"}.</span></div>'
        f'<div class="top"><header class="tile verdict verdict-{tone}">{shield(tone)}<div>'
        f'<h1>{esc(headline)}</h1>{also}'
        f'{"" if events else "<p>As soon as a source reports something, it appears here.</p>"}</div></header>'
        f'<dl class="figures">{"".join(figures)}</dl>'
        f'<div class="tile runs">{"".join(runs)}</div></div>'
        f'{"".join(sections)}'
        '<p class="foot">Macwarden reports what its checks find when they run. It does not watch in real time and '
        'blocks nothing, so a quiet page is not proof of a clean Mac.</p></main></body></html>'
    )
    destination = Path(destination)
    descriptor, temporary = tempfile.mkstemp(prefix=".macwarden-", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(document)
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def write_status(destination, events, sources, now, *, collectors=None):
    """Writes the state as a small JSON file. The menu bar item reads only this file."""
    known = {item.get("name"): item for item in collectors or []}
    names = labels(collectors)
    urgent = urgent_bundles(events)  # the same cards as on the page, so the menu bar counts alike
    rows = []
    for source in sources:
        collector = known.get(source["name"], {})
        state = "error" if source["error"] else "waiting" if source["last_success"] is None else "ok"
        rows.append({
            "name": names.get(source["name"], source["name"]), "state": state, "subject": subject(collector) if collector else "",
            "rhythm": rhythm(collector.get("interval_minutes", 30)) if collector else "",
            "last_success": source["last_success"],
        })
    failed = sum(row["state"] == "error" for row in rows)
    # The same count as on the page, so the menu bar and the overview never disagree.
    routine = len(routine_bundles([event for event in events if event["level"] < 30]))
    tone, headline, _ = verdict(len(urgent), routine, failed)
    payload = {
        "version": 1, "generated": now, "tone": tone, "headline": headline,
        "urgent": len(urgent), "routine": routine, "failed": failed,
        "open": [
            {"level": LABELS[group[0]["level"]], "title": group[0]["title"], "source": names.get(group[0]["source"], group[0]["source"])}
            for group in urgent[:6]
        ],
        "sources": rows,
    }
    destination = Path(destination)
    descriptor, temporary = tempfile.mkstemp(prefix=".macwarden-", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(payload, file, ensure_ascii=False)
        os.replace(temporary, destination)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
