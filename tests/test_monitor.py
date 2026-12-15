import contextlib
import io
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import os
import subprocess
import sys
import time

from macwarden import core, developer, external, microsoft
from macwarden.__main__ import main, view


BASE_TIME = 1_800_000_000


def event(key, severity="high", **values):
    return dict(
        key=key, severity=severity, title="Security alert", action="Check the source.",
        **values,
    )


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.config = {"smtp": {}, "correlation_window_hours": 24, "digest_interval_hours": 168}
        self.deliveries = []

    def send(self, settings, subject, body):
        self.deliveries.append((subject, body))

    def test_grouping_deduplication_and_severity_upgrade(self):
        with core.locked_state(self.directory) as db:
            core.record_snapshot(db, "Defender", [event("mac", correlation="shared", detail="CONFIDENTIAL")], BASE_TIME)
            core.record_snapshot(db, "Audit", [event("tenant", correlation="shared")], BASE_TIME)
            self.assertEqual(core.notify(db, self.config, BASE_TIME, sender=self.send), 1)
            self.assertIn("Audit, Defender", self.deliveries[0][1])
            self.assertNotIn("CONFIDENTIAL", self.deliveries[0][1])
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 1, sender=self.send), 0)
            core.record_snapshot(db, "Third", [event("customer", correlation="shared")], BASE_TIME + 80)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 80, sender=self.send), 0)
            core.record_snapshot(db, "Defender", [event("mac", "critical", correlation="shared")], BASE_TIME + 100)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 100, sender=self.send), 1)
            self.assertIn("Critical", self.deliveries[-1][1])

    def test_failed_or_partial_scan_preserves_findings_and_warns_after_threshold(self):
        source = {"name": "packages", "interval_minutes": 10, "failure_after_minutes": 120}

        def broken(_source):
            raise RuntimeError("Database missing.")

        with core.locked_state(self.directory) as db:
            core.record_snapshot(db, "packages", [event("existing")], BASE_TIME)
            partial = [event("new", incomplete=True)]
            self.assertEqual(
                core.poll(db, [source], BASE_TIME + 1, force=True, receiver=lambda _source: partial), ["packages"]
            )
            core.poll(db, [source], BASE_TIME + 7201, force=True, receiver=broken)
            rows = db.execute("SELECT event_key FROM events WHERE active=1 ORDER BY event_key").fetchall()
            self.assertEqual([row["event_key"] for row in rows], ["existing", "new", "source-failed"])
            self.assertEqual(db.execute("SELECT last_success FROM sources").fetchone()[0], BASE_TIME)
            core.poll(db, [source], BASE_TIME + 7300, force=True, receiver=lambda _source: [])
            self.assertEqual(db.execute("SELECT count(*) FROM events WHERE active=1").fetchone()[0], 0)

    def test_email_failure_is_retried_and_resolved_issues_can_recur(self):
        def fail(*args):
            raise RuntimeError("Simulated SMTP failure.")

        with core.locked_state(self.directory) as db:
            core.record_snapshot(db, "Mac", [event("sensor")], BASE_TIME)
            with self.assertRaises(RuntimeError):
                core.notify(db, self.config, BASE_TIME, sender=fail)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 1, sender=self.send), 1)
            core.record_snapshot(db, "Mac", [], BASE_TIME + 2)
            core.record_snapshot(db, "Mac", [event("sensor")], BASE_TIME + 3)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 3, sender=self.send), 1)

    def test_digest_quiet_until_due_and_low_stays_local(self):
        with core.locked_state(self.directory) as db:
            core.record_snapshot(db, "Scope", [event("middle", "medium"), event("low", "low")], BASE_TIME)
            self.assertEqual(core.notify(db, self.config, BASE_TIME, sender=self.send), 0)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 604799, sender=self.send), 0)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 604800, sender=self.send), 1)
            self.assertIn("weekly summary", self.deliveries[0][0])
            self.assertNotIn("Low", self.deliveries[0][1])
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 604801, sender=self.send), 0)

    def test_audit_record_leaving_lookback_is_still_in_digest(self):
        with core.locked_state(self.directory) as db:
            core.notify(db, self.config, BASE_TIME, sender=self.send)
            core.record_snapshot(db, "Audit", [event("consent", "medium")], BASE_TIME + 300)
            core.record_snapshot(db, "Audit", [], BASE_TIME + 259500)
            self.assertEqual(core.notify(db, self.config, BASE_TIME + 604800, sender=self.send), 1)
            self.assertIn("no longer reported", self.deliveries[0][1])

    def test_local_notice_shows_each_urgent_incident_once_and_retries_after_failure(self):
        config = {"local_notify": True, "collectors": [{"name": "feed"}]}
        urgent = {"key": "a", "severity": "high", "title": "Urgent", "action": "Check."}
        quiet = {"key": "b", "severity": "medium", "title": "Quiet", "action": "Check."}
        shown = []

        def broken(*_):
            raise RuntimeError("no display")

        with core.locked_state(self.directory / "local") as db:
            core.record_snapshot(db, "feed", [urgent, quiet], 100)
            self.assertEqual(core.local_notify(db, {**config, "local_notify": False}, sender=lambda *a: shown.append(a)), 0)
            self.assertEqual(core.local_notify(db, config, sender=broken), 0)
            opened = []
            self.assertEqual(core.local_notify(db, config, sender=lambda *a: shown.append(a), opener=opened.append), 1)
            self.assertEqual(opened, [])
            self.assertEqual(core.local_notify(db, config, sender=lambda *a: shown.append(a)), 0)
            core.record_snapshot(db, "feed", [quiet], 200)
            core.record_snapshot(db, "feed", [urgent, quiet], 300)
            popup = {**config, "local_notify_open": True}
            self.assertEqual(core.local_notify(db, popup, report="x.html", sender=lambda *a: shown.append(a), opener=opened.append), 1)
            self.assertEqual(opened, ["x.html"])
        self.assertEqual(len(shown), 2)
        self.assertEqual(shown[0][0], "Macwarden: High severity")
        self.assertEqual(shown[0][1], "Urgent")
        self.assertEqual(shown[0][2], "Source feed. First: Check.")
        self.assertEqual(core._notice_text("[x] " + "a" * 300, 20), "Alert: [x] aaaaaaaaaaaaaaa…")
        self.assertNotIn("Quiet", str(shown))

    def test_package_stays_local_and_dependency_free(self):
        """The design rule as a test: standard library only, no shell, no listening socket, no dependencies."""
        import ast
        import tomllib
        root = Path(__file__).resolve().parents[1]
        modules = sorted((root / "macwarden").glob("*.py"))
        self.assertGreater(len(modules), 5)
        for module in modules:
            tree = ast.parse(module.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module]
                for name in names:
                    self.assertIn(name.split(".")[0], sys.stdlib_module_names, f"{module.name} imports {name}")
                if isinstance(node, ast.keyword) and node.arg == "shell":
                    self.fail(f"{module.name} passes shell= to a subprocess")
                if isinstance(node, ast.Attribute) and node.attr in {"listen", "bind", "serve_forever"}:
                    self.fail(f"{module.name} uses .{node.attr}")
                if (isinstance(node, ast.Attribute) and node.attr in {"system", "popen"}
                        and isinstance(node.value, ast.Name) and node.value.id == "os"):
                    self.fail(f"{module.name} uses os.{node.attr}")
                if isinstance(node, ast.Name) and node.id in {"eval", "exec", "pickle", "socketserver"}:
                    self.fail(f"{module.name} uses {node.id}")
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        self.assertFalse(project.get("dependencies"))
        self.assertFalse(project.get("optional-dependencies"))

    def test_quick_run_checks_only_light_sources_before_they_are_due(self):
        sources = [
            {"kind": "dns", "name": "light", "interval_minutes": 60},
            {"kind": "gitleaks", "name": "heavy", "interval_minutes": 1440},
        ]
        called = []

        def receiver(source):
            called.append(source["name"])
            return []

        with core.locked_state(self.directory / "quick") as db:
            core.poll(db, sources, 1000, receiver=receiver)
            core.poll(db, sources, 1060, receiver=receiver)
            core.poll(db, sources, 1120, force_kinds=core.LIGHT_KINDS, receiver=receiver)
            core.poll(db, sources, 1180, force=True, receiver=receiver)
        self.assertEqual(called, ["light", "heavy", "light", "light", "heavy"])

    def test_secret_scan_only_looks_at_new_commits_between_full_scans(self):
        repo = self.directory / "repo"
        repo.mkdir()
        config = {"kind": "gitleaks", "name": "git", "path": str(repo), "_state_dir": str(self.directory / "mem")}
        (self.directory / "mem").mkdir()
        first, second = "a" * 40, "b" * 40
        calls = []

        def scan(_config, _tool, arguments, **_):
            calls.append(next(item for item in arguments if item.startswith("--log-opts=")))
            hits = [] if len(calls) > 1 else [{"File": "x.env", "RuleID": "generic-api-key", "StartLine": 3, "Fingerprint": "f1"}]
            code = developer.FINDINGS_EXIT if hits else 0
            return subprocess.CompletedProcess([], code, stdout=json.dumps(hits).encode(), stderr=b"")

        with patch.object(developer, "_scan", side_effect=scan), patch.object(developer, "_git_known", return_value=True):
            with patch.object(developer, "_git_tips", return_value={first}):
                found = developer.collect(config)
                again = developer.collect(config)
            with patch.object(developer, "_git_tips", return_value={second}):
                later = developer.collect(config)
            with patch.object(developer, "_git_tips", return_value={second}), patch.object(developer.time, "time", return_value=time.time() + 8 * 86400):
                developer.collect(config)
        self.assertEqual(len(found), 1)
        self.assertEqual([item["key"] for item in again], [item["key"] for item in found])
        self.assertEqual([item["key"] for item in later], [item["key"] for item in found])
        self.assertEqual(len(calls), 3)
        self.assertNotIn("--not", calls[0])
        self.assertTrue(calls[1].endswith(" --not " + first))
        self.assertNotIn("--not", calls[2])

    def test_status_file_feeds_the_menu_bar_item(self):
        from macwarden import menubar
        from macwarden.report import write_status
        state = self.directory / "state"
        state.mkdir()
        launcher = "/tmp/Plugin Folder/macwarden.15s.sh"
        from macwarden._icons import IMAGES

        def title(output):
            return output.splitlines()[0]

        self.assertEqual(title(menubar.render(state, launcher)), f' | image="{IMAGES["stale"]}"')
        now = int(time.time())
        collectors = [{"kind": "dns", "name": "domain-mx", "interval_minutes": 60, "hostname": "company.example", "record_type": "MX"}]
        with core.locked_state(self.directory / "menu") as db:
            core.record_snapshot(db, "domain-mx", [], now)
            events, sources = view(db, ["domain-mx"])
            write_status(state / "status.json", events, sources, now, collectors=collectors)
            calm = menubar.render(state, launcher, now)
            core.record_snapshot(db, "domain-mx", [
                {"key": "k", "severity": "high", "title": "DNS | differs", "action": "Check."},
            ], now)
            events, sources = view(db, ["domain-mx"])
            write_status(state / "status.json", events, sources, now, collectors=collectors)
            alarm = menubar.render(state, launcher, now)
        self.assertEqual(title(calm), f' | image="{IMAGES["ok"]}"')
        self.assertIn("domain-mx: healthy", calm)
        self.assertIn("MX records of the domain company.example. Hourly", calm)
        self.assertIn(f'Quick check | bash="{launcher}" param1="quick" terminal="false" refresh="true"', calm)
        self.assertIn(f'Full check | bash="{launcher}" param1="full"', calm)
        self.assertEqual(title(alarm), f'1 | image="{IMAGES["alarm"]}"')
        self.assertEqual(len(set(IMAGES.values())), 4)
        self.assertIn("High: DNS / differs (domain-mx)", alarm)
        self.assertEqual(sum(text.count("|") > 1 for text in alarm.splitlines()), 0)
        self.assertIn("Is the agent still running?", menubar.render(state, launcher, now + 3600))
        # A finished manual check is visible in the menu bar for a moment, a running one as long as it runs.
        (state / "manual-done").touch()
        done = menubar.render(state, launcher)
        self.assertEqual(title(done), f'1 checked | image="{IMAGES["alarm"]}"')
        self.assertIn("Checked just now, at ", done)
        self.assertNotIn("checked", title(menubar.render(state, launcher, int(time.time()) + 60)))
        (state / "manual-run").touch()
        self.assertIn(":arrow.triangle.2.circlepath: checking", title(menubar.render(state, launcher)))

    def test_scanners_are_not_started_when_others_could_have_replaced_them(self):
        tool = self.directory / "gitleaks"
        tool.write_text("#!/bin/sh\necho started\n", encoding="utf-8")
        tool.chmod(0o755)
        link = self.directory / "link"
        link.symlink_to(tool)
        self.assertEqual(developer._trusted(str(link), "gitleaks"), str(link))
        tool.chmod(0o757)
        with self.assertRaisesRegex(RuntimeError, "writable by others"):
            developer._trusted(str(link), "gitleaks")
        with self.assertRaisesRegex(RuntimeError, "writable by others"):
            developer._scan({"executable": str(tool)}, "gitleaks", ["version"], cwd=self.directory)
        tool.chmod(0o755)
        self.assertEqual(developer._scan({"executable": str(tool)}, "gitleaks", [], cwd=self.directory).stdout, b"started\n")
        with self.assertRaisesRegex(RuntimeError, "not found"):
            developer._trusted(str(self.directory / "missing"), "gitleaks")

    def test_menu_bar_and_overview_count_open_items_the_same_way(self):
        from macwarden import menubar
        from macwarden.report import write_report, write_status
        state = self.directory / "state"
        state.mkdir()
        package = lambda name, advisory, severity: {  # noqa: E731
            "key": name + advisory, "severity": severity, "title": "Known package vulnerability found",
            "action": "Update.", "detail": f"{name} · 1.0 · {advisory}",
        }
        signals = [
            package("libxml2", "OSV-1", "medium"), package("libxml2", "OSV-2", "medium"), package("jpeg-xl", "OSV-3", "medium"),
            package("libyaml", "OSV-4", "low"), package("libyaml", "OSV-5", "low"),
        ]
        with core.locked_state(self.directory / "db") as db:
            core.record_snapshot(db, "homebrew", signals, BASE_TIME)
            events, sources = view(db, ["homebrew"])
            write_report(state / "status.html", events, sources, BASE_TIME)
            write_status(state / "status.json", events, sources, BASE_TIME)
        status = json.loads((state / "status.json").read_text(encoding="utf-8"))
        page = (state / "status.html").read_text(encoding="utf-8")
        # Five findings in three packages: both places say three.
        self.assertEqual(status["routine"], 3)
        self.assertEqual(status["headline"], "Nothing urgent. 3 items to work through.")
        self.assertIn(status["headline"], page)
        self.assertIn('<dt>No rush</dt><dd>3</dd>', page)
        menu = menubar.render(state, None, BASE_TIME)
        self.assertEqual(menu.count("3 items"), 1)
        self.assertNotIn("without urgency", menu)

    def test_enable_and_disable_set_up_agent_and_menu_bar_without_touching_an_existing_config(self):
        from macwarden import __main__ as cli
        from macwarden import menubar
        home = self.directory / "home"
        (home / "Applications" / "SwiftBar.app").mkdir(parents=True)
        state = home / "Library" / "Application Support" / "Macwarden"
        config = state / "monitor.json"
        repository = self.directory / "My Project"
        repository.mkdir()
        system = FakeSystem()
        # A plugin folder that was set earlier and no longer exists is replaced.
        system.preferences["PluginDirectory"] = str(self.directory / "no-longer-there")
        opened = []

        def switch_on(*extra):
            args = cli.build_parser().parse_args(
                ["--config", str(config), "enable", "--state-dir", str(state), "--no-homebrew", *extra]
            )
            with patch.object(cli.sys, "platform", "darwin"), contextlib.redirect_stdout(io.StringIO()) as output:
                # The fake service writes the first report as soon as it is loaded.
                system.on_bootstrap = lambda: (state / "status.json").write_text(
                    json.dumps({"generated": int(time.time()) + 5}), encoding="utf-8")
                self.assertEqual(cli.enable(args, run=system, home=home, pause=lambda _s: None, opener=opened.append), 0)
            return output.getvalue()

        text = switch_on()
        self.assertIn("Enabled.", text)
        document = json.loads(config.read_text(encoding="utf-8"))
        self.assertEqual([source["kind"] for source in document["collectors"]], ["event_file", "mac_inventory"])
        self.assertIs(document["local_notify"], True)
        plist = home / "Library" / "LaunchAgents" / "local.macwarden.plist"
        self.assertEqual(plist.stat().st_mode & 0o777, 0o600)
        agent = plistlib.loads(plist.read_bytes())
        self.assertNotIn("--no-notify", agent["ProgramArguments"])
        # macOS shows the file name of the program in System Settings, so it must not be the interpreter.
        self.assertEqual(Path(agent["ProgramArguments"][0]).name, "macwarden")
        # The start script gets the Macwarden icon, which System Settings shows next to the entry.
        self.assertEqual(system.icons[-1][1], agent["ProgramArguments"][0])
        self.assertTrue(system.icons[-1][0].endswith("macwarden.icns") and Path(system.icons[-1][0]).is_file())
        started = subprocess.run([agent["ProgramArguments"][0], "--version"], capture_output=True, text=True, cwd="/")
        self.assertEqual((started.returncode, started.stdout.split()[0]), (0, "macwarden"))
        self.assertEqual(system.loaded, True)
        self.assertEqual(opened, [state / "status.html"])
        folder = home / "Library" / "Macwarden-MenuBar"
        self.assertEqual(system.preferences["PluginDirectory"], str(folder))
        plugin = folder / menubar.PLUGIN_FILE
        self.assertTrue(os.access(plugin, os.X_OK))
        self.assertEqual(system.started, "SwiftBar")

        # The generated launcher really runs: first the display, then an immediate check, then the display again.
        (state / "status.json").unlink()
        shown = subprocess.run(["/bin/bash", str(plugin)], capture_output=True, text=True, check=True).stdout
        self.assertIn(" | image=", shown.splitlines()[0])
        self.assertIn(f'bash="{plugin}" param1="quick"', shown)
        subprocess.run(["/bin/bash", str(plugin), "quick"], capture_output=True, text=True, check=False)
        self.assertTrue((state / "status.html").is_file())
        self.assertFalse((state / "manual-run").exists())
        shown = subprocess.run(["/bin/bash", str(plugin)], capture_output=True, text=True, check=True).stdout
        # The real inventory of the machine running the tests may report findings, which puts a count
        # in front. What matters here is that the finished check is visible.
        self.assertIn("checked | image=", shown.splitlines()[0])
        self.assertIn("Open overview", shown)
        self.assertIn("external-alerts: healthy", shown)

        # "Full check" returns at once and leaves the work to a background run, visible as "checking".
        (state / "manual-done").unlink()
        began = time.monotonic()
        subprocess.run(["/bin/bash", str(plugin), "full"], capture_output=True, text=True, check=True, timeout=20)
        self.assertLess(time.monotonic() - began, 5)
        for _ in range(300):
            if (state / "manual-done").exists() and not (state / "manual-run").exists():
                break
            time.sleep(0.2)
        else:
            self.fail("the background check did not finish")

        # Enabling a second time: the configuration stays, a repository is added, the service is reloaded.
        document["digest_interval_hours"] = 24
        config.write_text(json.dumps(document), encoding="utf-8")
        text = switch_on("--repo", str(repository), "--repo", str(repository))
        again = json.loads(config.read_text(encoding="utf-8"))
        self.assertEqual(again["digest_interval_hours"], 24)
        self.assertEqual(again["collectors"][-1], {
            "kind": "gitleaks", "name": "git-My-Project", "interval_minutes": 1440, "path": str(repository.resolve()),
        })
        self.assertIn("bootout", " ".join(system.calls))
        self.assertIn("My Project is already being checked.", switch_on("--repo", str(repository)))

        with patch.object(cli.sys, "platform", "darwin"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.disable(run=system, home=home, pause=lambda _s: None), 0)
        self.assertFalse(plist.exists())
        self.assertFalse(plugin.exists())
        self.assertFalse(system.loaded)
        self.assertTrue(config.is_file())
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(main(["enable"]) if sys.platform != "darwin" else 2, 2)
        if sys.platform != "darwin":
            self.assertIn("only on macOS", errors.getvalue())

    def test_domains_get_their_current_records_as_baseline(self):
        from macwarden.setup import add_sources
        config = self.directory / "monitor.json"
        config.write_text(json.dumps({"version": 1, "state_dir": str(self.directory / "state"), "collectors": [
            {"kind": "event_file", "name": "external-alerts", "path": str(self.directory / "x.ndjson")},
        ]}), encoding="utf-8")
        answers = {("company.example", "MX"): ["10 mail.company.example"], ("company.example", "NS"): []}
        added, skipped = add_sources(config, domains=["Company.Example.", "company.example"], lookup=lambda host, kind: answers[(host, kind)])
        self.assertEqual(added, ["domain-company-example-mx"])
        self.assertEqual(len(skipped), 2)
        self.assertIn("Baseline for MX of company.example: 10 mail.company.example.", skipped[0])
        self.assertIn("no NS record", skipped[1])
        source = core.parse_config(config)[0]["collectors"][-1]
        self.assertEqual((source["hostname"], source["record_type"], source["expected"]), ("company.example", "MX", ["10 mail.company.example"]))
        self.assertEqual(add_sources(config, domains=["company.example"], lookup=lambda host, kind: answers[(host, kind)])[0], [])

    def test_manual_check_waits_once_for_a_running_pass_and_clears_its_marker(self):
        from macwarden.__main__ import manual_check
        state = self.directory / "state"
        config = {"collectors": [{"kind": "event_file", "name": "q", "interval_minutes": 15, "path": str(self.directory / "q")}]}
        waits = []
        with core.locked_state(state):
            with self.assertRaises(core.Busy):
                manual_check(config, state, pause=waits.append)
        self.assertEqual(waits, [20])
        self.assertFalse((state / "manual-run").exists())

    def test_removed_source_no_longer_appears_or_sends(self):
        config = dict(self.config, collectors=[{"name": "active-source"}])
        with core.locked_state(self.directory) as db:
            core.record_snapshot(db, "removed-source", [event("old")], BASE_TIME)
            core.record_snapshot(db, "Status/removed-source", [event("failure")], BASE_TIME)
            core.record_snapshot(db, "active-source", [event("new")], BASE_TIME)
            self.assertEqual(len(view(db, ["active-source"])[0]), 1)
            self.assertEqual(len(view(db, ["active-source"], show_all=True)[0]), 3)
            self.assertEqual(core.notify(db, config, BASE_TIME, sender=self.send), 1)
            self.assertNotIn("removed-source", self.deliveries[0][1])

    def test_start_profile_and_native_staging_are_offline_and_do_not_overwrite_config(self):
        state = self.directory / "Application Support" / "Macwarden"
        repository = self.directory / "project"
        repository.mkdir()
        lockfile = repository / "package-lock.json"
        lockfile.write_text("{}", encoding="utf-8")
        config = state / "monitor.json"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            args = ["--config", str(config), "init", "--state-dir", str(state), "--repo", str(repository),
                    "--lockfile", str(lockfile), "--homebrew"]
            self.assertEqual(main(args), 0)
            self.assertEqual(main(args), 2)
            self.assertEqual(main(["--config", str(config), "stage-agent", "--no-notify"]), 0)
            self.assertEqual(main(["--config", str(config), "stage-agent", "--no-notify"]), 0)
        document = json.loads(config.read_text(encoding="utf-8"))
        self.assertEqual([source["kind"] for source in document["collectors"]], ["event_file", "osv", "gitleaks", "homebrew"])
        self.assertEqual((state / "external-alerts.ndjson").stat().st_mode & 0o777, 0o600)
        agent = plistlib.loads((state / "local.macwarden.plist").read_bytes())
        runtime = Path(agent["WorkingDirectory"])
        self.assertTrue((runtime / "macwarden" / "__main__.py").is_file())
        self.assertIn("--no-notify", agent["ProgramArguments"])
        self.assertIn(str(state / "status.html"), agent["ProgramArguments"])

    def test_cli_ingest_run_report_ack_and_agent_template(self):
        events = self.directory / "service.ndjson"
        config = self.directory / "monitor.json"
        report = self.directory / "report.html"
        state = self.directory / "state"
        config.write_text(json.dumps({
            "version": 1, "state_dir": str(state),
            "collectors": [{"kind": "event_file", "name": "feed", "path": str(events)}],
        }), encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            for command in [
                ["ingest", "feed", "canary", "sample-001", "--occurred-at", "2026-12-01T10:00:00Z"],
                ["ingest", "feed", "canary", "sample-001"],
                ["run", "--force", "--no-notify", "--html", str(report)],
            ]:
                self.assertEqual(main(["--config", str(config), *command]), 0)
            body = report.read_text(encoding="utf-8")
            self.assertEqual(body.count("Security canary was triggered"), 1)
            self.assertIn("2026-12-01T10:00:00+00:00", body)
            self.assertNotIn("sample-001", body)
            self.assertEqual(main(["--config", str(config), "ack", "1"]), 0)
            self.assertEqual(main(["--config", str(config), "report", str(report)]), 0)
            self.assertNotIn("Security canary was triggered", report.read_text(encoding="utf-8"))
        with plist_capture() as output:
            self.assertEqual(main(["--config", str(config), "launchd"]), 0)
            agent = plistlib.loads(output.getvalue())
        self.assertIn(str(config.resolve()), agent["ProgramArguments"])
        self.assertNotIn("EnvironmentVariables", agent)


class FakeSystem:
    """Stands in for launchctl and defaults. Remembers whether the service is loaded."""

    def __init__(self):
        self.loaded = False
        self.calls = []
        self.preferences = {}
        self.icons = []
        self.on_bootstrap = None

    def __call__(self, command, timeout=30):
        self.calls.append(" ".join(command))
        program, action = Path(command[0]).name, command[1]
        code, output = 0, ""
        if program == "launchctl":
            if action == "print":
                code = 0 if self.loaded else 113
            elif action == "bootout":
                self.loaded = False
            elif action == "bootstrap":
                if self.loaded or not Path(command[3]).is_file():
                    code = 5
                else:
                    self.loaded = True
                    if self.on_bootstrap:
                        self.on_bootstrap()
        elif program == "defaults":
            if action == "read":
                output = self.preferences.get(command[3], "")
                code = 0 if output else 1
            else:
                self.preferences[command[3]] = command[5]
        elif program == "osascript":
            self.icons.append(tuple(command[-2:]))
            output = "true"
        elif program == "pgrep":
            code = 1
        elif program == "open":
            self.started = command[-1]
        else:
            raise AssertionError(command)
        return subprocess.CompletedProcess(command, code, output + "\n" if output else "", "")


@contextlib.contextmanager
def plist_capture():
    raw = io.BytesIO()
    text = io.TextIOWrapper(raw)
    try:
        with contextlib.redirect_stdout(text):
            yield raw
    finally:
        text.detach()


class SourceTests(unittest.TestCase):
    def test_graph_uses_incident_id_and_does_not_store_remote_display_text(self):
        config = {
            "kind": "microsoft_defender", "tenant_id": "00000000-0000-0000-0000-000000000001"
        }
        with patch.object(microsoft, "_graph_items", return_value=[
            {"id": "43", "status": "active", "severity": "high", "displayName": "RAWCONTENT"},
            {"id": "44", "status": "resolved", "severity": "high"},
        ]):
            found = microsoft.collect(config)
        self.assertEqual(len(found), 1)
        self.assertNotIn("RAWCONTENT", str(found))
        self.assertIn("/incident2/43/overview", found[0]["url"])
        self.assertIn("?tid=" + config["tenant_id"], found[0]["url"])

    def test_https_drift_and_exact_advisory_version(self):
        with patch.object(external, "_download", return_value=b"other"):
            found = external.collect({
                "kind": "website", "url": "https://company.example/release.txt", "expected_sha256": "0" * 64
            })
        self.assertEqual(found[0]["severity"], "high")
        self.assertNotIn("other", str(found))
        with tempfile.TemporaryDirectory() as location:
            inventory, advisories = Path(location) / "inventory.json", Path(location) / "advisories.ndjson"
            inventory.write_text('[{"kind":"vscode","id":"Example.Extension","version":"1.0.1"}]')
            advisories.write_text(
                '{"id":"miss","kind":"vscode","tool_id":"example.extension","version":"1.0.0"}\n'
                '{"id":"hit","kind":"vscode","tool_id":"example.extension","version":"1.0.1"}\n'
            )
            findings = external.collect({
                "kind": "advisory_inventory", "inventory_path": str(inventory), "advisories_path": str(advisories)
            })
        self.assertEqual(len(findings), 1)
        self.assertIn("1.0.1", findings[0]["detail"])

    def test_homebrew_skipped_formulae_are_tolerated_only_on_request(self):
        def report(**fields):
            base = {"complete": False, "skipped_formulae": 42, "outdated_without_sbom": [],
                    "unscanned_formulae": {}, "findings": []}
            base.update(fields)
            return subprocess.CompletedProcess([], 0, stdout=json.dumps(base).encode(), stderr=b"")

        with patch.object(developer, "_scan", return_value=report()):
            strict = developer.collect({"kind": "homebrew", "name": "homebrew"})
            relaxed = developer.collect({"kind": "homebrew", "name": "homebrew", "tolerate_skipped": True})
        self.assertTrue(strict[0]["incomplete"])
        self.assertEqual([item["key"] for item in relaxed], ["formula-coverage-skipped"])
        self.assertNotIn("incomplete", relaxed[0])
        self.assertEqual(relaxed[0]["severity"], "low")
        with patch.object(developer, "_scan", return_value=report(skipped_formulae=["m4", "sqlite"])):
            named = developer.collect({"kind": "homebrew", "name": "homebrew", "tolerate_skipped": True})
        self.assertEqual(named[0]["key"], "formula-coverage-skipped")
        self.assertIn("2 formulae", named[0]["detail"])
        # Other gaps remain an incomplete run even with tolerate_skipped.
        for fields in ({"outdated_without_sbom": ["curl"]}, {"unscanned_formulae": {"tap/x": "untrusted"}}):
            with patch.object(developer, "_scan", return_value=report(**fields)):
                found = developer.collect({"kind": "homebrew", "name": "homebrew", "tolerate_skipped": True})
            self.assertTrue(found[-1]["incomplete"])


if __name__ == "__main__":
    unittest.main()
