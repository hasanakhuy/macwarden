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
.urgent { background: var(--alarm-wash); border: 1px solid transparent; border-radius: 1.1rem; padding: 1.15rem 1.3rem; }
.urgent h3 { font-size: 1.15rem; font-weight: 700; line-height: 1.25; margin-top: .5rem; }
.urgent .from { color: var(--muted); font-size: .84rem; margin-top: .15rem; }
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
.sources { margin-top: .8rem; display: grid; grid-template-columns: repeat(auto-fill, minmax(17.5rem, 1fr)); gap: .9rem; }
.source { display: flex; flex-direction: column; gap: .55rem; }
.source header { display: flex; align-items: center; gap: .55rem; }
.source .dot { flex: none; width: .62rem; height: .62rem; border-radius: 50%; background: var(--tone); }
.source h3 { flex: 1; min-width: 0; font-size: 1rem; font-weight: 700; overflow-wrap: anywhere; }
.source .pill { flex: none; font-size: .76rem; font-weight: 700; color: var(--tone); background: var(--wash); border-radius: 99rem; padding: .12rem .6rem; }
.state-ok { --tone: var(--calm); --wash: var(--calm-wash); }
.state-waiting { --tone: var(--quiet); --wash: var(--quiet-wash); }
.state-error { --tone: var(--alarm); --wash: var(--alarm-wash); }
.source .about { color: var(--muted); font-size: .9rem; flex: 1; }
.source .problem { color: var(--alarm); font-size: .86rem; overflow-wrap: anywhere; }
.facts { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: .5rem .8rem; padding-top: .7rem; border-top: 1px solid var(--line); }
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


def urgent_cards(groups):
    cards = []
    for group in groups:
        lead = group[0]
        sources = sorted({event["source"] for event in group})
        notes = []
        for event in group:
            pieces = [f"#{event['id']}", esc(event["source"])]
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
        cards.append(
            f'<article class="urgent"><span class="chip lvl-{lead["level"]}">{LABELS[lead["level"]]}</span>'
            f'<h3>{esc(lead["title"])}</h3><p class="from">Reported by {esc(", ".join(sources))}</p>'
            f'<p class="do"><strong>Do first:</strong> {esc(lead["action"])}</p>'
            f'<div class="inside" style="padding-left:0"><ul>{"".join(notes)}</ul>{ack_hint(group)}</div></article>'
        )
    return f'<div class="stack">{"".join(cards)}</div>'


def routine_bundles(events):
    """Groups findings below level high: one bundle per package, otherwise one per source and title."""
    bundles = {}
    for event in events:
        parts = package_parts(event)
        key = (event["level"], event["source"], event["title"], *(parts[:2] if parts else ("", "")))
        bundles.setdefault(key, []).append(event)
    return bundles


def routine_rows(events):
    """Groups medium and low findings per package or per title into one expandable row."""
    bundles = routine_bundles(events)
    rows = []
    for (level, source, title, name, version), members in sorted(
        bundles.items(), key=lambda item: (-item[0][0], -len(item[1]), item[0][3] or item[0][2])
    ):
        if name:
            what = f'{esc(name)} <small>{esc(version)}</small>'
            count = plural(len(members), "vulnerability", "vulnerabilities")
            items = "".join(
                f'<li>#{event["id"]} <span class="ref">{safe_link(event["url"], package_parts(event)[2])}</span></li>'
                for event in members
            )
        else:
            what = esc(title)
            count = esc(source)
            items = "".join(
                f'<li>#{event["id"]} <span class="ref">{esc(event["detail"] or "No further details.")}</span>'
                f'{" " + safe_link(event["url"], "Source") if event["url"] else ""}</li>'
                for event in members
            )
        rows.append(
            f'<details class="row"><summary><span class="chip lvl-{level}">{LABELS[level]}</span>'
            f'<span class="what">{what}</span><span class="count">{count}</span></summary>'
            f'<div class="inside"><p>{esc(members[0]["action"])}</p><ul>{items}</ul>{ack_hint(members)}</div></details>'
        )
    return f'<div class="stack">{"".join(rows)}</div>'


SUBJECTS = {
    "event_file": "Alerts you enter by hand",
    "mac_inventory": "Installed apps and command line tools on this Mac",
    "homebrew": "Known vulnerabilities in Homebrew packages",
    "mac_defender_health": "State of the Defender sensor on this Mac",
    "microsoft_defender": "Defender incidents in the Microsoft 365 tenant",
    "entra_audit": "Role and app changes in the Microsoft 365 tenant",
    "entra_risk": "Risky users in the Microsoft 365 tenant",
    "advisory_inventory": "Malware reports for extensions, MCP servers and casks",
}


def subject(collector):
    """Says in a phrase what the source checks."""
    kind = collector.get("kind")
    if kind == "dns":
        return f'{collector.get("record_type", "DNS")} records of the domain {collector.get("hostname", "")}'
    if kind == "website":
        return f'Content of {urlsplit(str(collector.get("url", ""))).hostname or "the website"}'
    if kind == "gitleaks":
        return f'Credentials in the Git history of {Path(str(collector.get("path", ""))).name}'
    if kind == "osv":
        folders = sorted({Path(str(item)).parent.name for item in collector.get("lockfiles", [])})
        return "Known vulnerabilities in the packages of " + (", ".join(folders) or "the lockfiles")
    return SUBJECTS.get(kind, "Custom check")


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


def source_rows(sources, collectors=None, now=None, open_counts=None):
    """One tile per source: what it checks, how often, when last, when again and how much is open."""
    if not sources:
        return '<p class="empty">No source is configured.</p>'
    known = {item.get("name"): item for item in collectors or []}
    open_counts = open_counts or {}
    tiles = []
    for source in sources:
        if source["error"]:
            status, state = "Failed", "error"
        elif source["last_success"] is None:
            status, state = "Pending", "waiting"
        else:
            status, state = "Healthy", "ok"
        collector = known.get(source["name"])
        about = f'<p class="about">{esc(subject(collector))}</p>' if collector else '<p class="about"></p>'
        problem = f'<p class="problem">{esc(source["error"])}</p>' if source["error"] else ""
        facts = []
        if collector:
            minutes = collector.get("interval_minutes", 30)
            facts.append(("Schedule", rhythm(minutes)))
            facts.append(("Last checked", brief(source["last_success"], now)))
            attempt = field(source, "last_attempt")
            if attempt is not None:
                moment = attempt + minutes * 60
                facts.append(("Due again", brief(moment, now) if now is None or moment > now else "on the next run"))
        else:
            facts.append(("Last checked", brief(source["last_success"], now)))
        facts.append(("Open findings", str(open_counts.get(source["name"], 0))))
        rows = "".join(f"<div><dt>{esc(label)}</dt><dd>{esc(value)}</dd></div>" for label, value in facts)
        tiles.append(
            f'<article class="tile source state-{state}"><header><span class="dot"></span>'
            f'<h3>{esc(source["name"])}</h3><span class="pill">{status}</span></header>'
            f'{about}{problem}<dl class="facts">{rows}</dl></article>'
        )
    return f'<div class="sources">{"".join(tiles)}</div>'


def verdict(urgent, routine, failed):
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
    return tone, text, also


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
    destination, events, sources, now, *, demo=False, collectors=None, acknowledged=None,
):
    urgent_groups = list(group_events([event for event in events if event["level"] >= 30]).values())
    medium = [event for event in events if event["level"] == 20]
    low = [event for event in events if event["level"] < 20]
    failed = sum(bool(source["error"]) for source in sources)
    healthy = sum(source["last_success"] is not None and not source["error"] for source in sources)
    medium_rows = routine_rows(medium) if medium else ""
    low_rows = routine_rows(low) if low else ""
    routine = len(routine_bundles(medium + low))
    tone, headline, also = verdict(len(urgent_groups), routine, failed)
    origin = "Demo with sample data" if demo else "local report"
    # An open tab reloads itself every five minutes. The demo stays static.
    refresh = "" if demo else '<meta http-equiv="refresh" content="300">'
    open_counts = {}
    for event in events:
        open_counts[event["source"]] = open_counts.get(event["source"], 0) + 1

    figures = [
        figure("Urgent", len(urgent_groups), "alarm" if urgent_groups else ""),
        figure("No rush", routine, "warn" if routine else ""),
    ]
    if acknowledged is not None:
        figures.append(figure("Acknowledged", acknowledged))
    figures.append(figure(
        "Sources healthy", f'{healthy}<small> of {len(sources)}</small>',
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
            f'{urgent_cards(urgent_groups)}</section>'
        )
    if medium:
        sections.append(
            '<section aria-labelledby="routine"><h2 id="routine">Handle when convenient</h2>'
            f'<p class="lede">{plural(len(medium), "finding", "findings")}, grouped by package or topic. '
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
        '<p class="lede">Each tile is one source with its schedule, its last check and when it is due again. '
        'If the Mac sleeps, the agent catches up on the checks afterwards.</p>'
        f'{source_rows(sources, collectors, now, open_counts)}</section>'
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
    urgent = list(group_events([event for event in events if event["level"] >= 30]).values())
    rows = []
    for source in sources:
        collector = known.get(source["name"], {})
        state = "error" if source["error"] else "waiting" if source["last_success"] is None else "ok"
        rows.append({
            "name": source["name"], "state": state, "subject": subject(collector) if collector else "",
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
            {"level": LABELS[group[0]["level"]], "title": group[0]["title"], "source": group[0]["source"]}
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
