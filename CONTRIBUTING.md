# Contributing

Thanks for looking into Macwarden. It is a small project with a narrow goal, so a few rules keep it that way.

## Ground rules

- **Standard library only.** No runtime dependencies, no shell, no listening socket. A test enforces this; please do not relax it.
- **Read-only.** Checks observe and report. They do not change, block or delete anything on the system.
- **Small.** A new check should be worth its lines. If it needs a new external tool, that tool must be optional and started only when the user configures the matching source.
- **English** for code, messages and documentation.

## Working on the code

```sh
git clone https://github.com/hasanakhuy/macwarden
cd macwarden
python3 -m unittest discover -s tests
python3 -m macwarden demo --html demo.html
```

The tests need no network and no macOS; they also run on Linux. Add or adjust a test for every change in behaviour.

To try your checkout on a Mac: `pipx install --force --editable .` and then `macwarden enable`. The background service works with a copy of the program, so run `macwarden enable` again after each change you want it to pick up.

## Before you open a pull request

```sh
python3 -m unittest discover -s tests
python3 tools/check_publish.py
```

The second command looks for user paths, email addresses, private network addresses, identifiers and keys in every file Git would add. Your own search terms such as name or company go line by line into `.private-patterns`, which Git ignores. With `--history` it also checks earlier revisions and the author details.

Describe what the change does and why, and add a line to `CHANGELOG.md`.

## Reporting bugs

Open an issue with the output of `macwarden --version`, your macOS version and what you expected to happen. Leave out anything from your overview that you would not want public: it lists the software and findings of your Mac.

Vulnerabilities in Macwarden itself go through [SECURITY.md](SECURITY.md), not through public issues.
