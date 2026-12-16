#!/bin/bash
# Maintainer tool: test, publish and install the version named in macwarden/__init__.py, in one go.
#   tools/release.sh "what changed"
#   tools/release.sh --fast "what changed"
# It stops at the first problem: a failing test, a tag that exists already, a red run on GitHub.
# With --fast the tests run here under every installed Python, and the tag is set without waiting for GitHub.
# GitHub still runs them; a red run then means a follow-up release, so use it for small changes.
set -euo pipefail
cd "$(dirname "$0")/.."

fast=""
if [ "${1:-}" = "--fast" ]; then fast=1; shift; fi
message="${1:-}"
[ -n "$message" ] || { echo 'Usage: tools/release.sh [--fast] "what changed"'; exit 2; }
python=$(command -v python3.11 || command -v python3)
version=$("$python" -c 'import pathlib, re; print(re.search(r"__version__ = \"([^\"]+)\"", pathlib.Path("macwarden/__init__.py").read_text()).group(1))')
tag="v$version"

if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "The tag $tag exists already. Raise the version in macwarden/__init__.py and CHANGELOG.md first."; exit 1
fi
grep -q "^## $version " CHANGELOG.md || { echo "CHANGELOG.md has no section for $version."; exit 1; }

echo "== Tests"
if [ -n "$fast" ]; then
    for candidate in python3.11 python3.12 python3.13 python3.14 python3.15; do
        if command -v "$candidate" >/dev/null; then
            "$candidate" -m unittest discover -s tests 2>&1 | tail -1 | sed "s/^/$candidate: /"
        fi
    done
else
    "$python" -m unittest discover -s tests
fi

echo "== Personal details"
# Known hits, such as your own account name in the repository address, are remembered once and then pass silently.
hits=$("$python" tools/check_publish.py | sed -E 's/:[0-9]+  /  /' | grep -v ' files checked' | sort -u || true)
if [ -n "$hits" ] && [ "$hits" != "$(cat .publish-baseline 2>/dev/null || true)" ]; then
    echo "$hits"
    read -r -p "These hits are new or changed. Publish anyway and remember them? [y/N] " answer
    [ "$answer" = "y" ] || exit 1
    printf '%s\n' "$hits" > .publish-baseline
fi

echo "== Commit and push"
git add -A
git diff --cached --quiet || git commit -qm "$version: $message"
git push -q
commit=$(git rev-parse HEAD)

[ -n "$fast" ] || echo "== Waiting for the tests on GitHub"
run=""
[ -z "$fast" ] || run="skipped"
for _ in $(seq 1 30); do
    [ -z "$run" ] || break
    run=$(gh run list --workflow tests.yml --commit "$commit" --json databaseId -q '.[0].databaseId' 2>/dev/null || true)
    [ -n "$run" ] || sleep 2
done
[ -n "$run" ] || { echo "No test run appeared for $commit. Nothing was tagged."; exit 1; }
if [ -z "$fast" ]; then
    gh run watch "$run" --exit-status >/dev/null || { echo "The tests failed on GitHub. Nothing was tagged: gh run view $run --log-failed"; exit 1; }
fi

echo "== Tag and release $tag"
git tag "$tag"
git push -q origin "$tag"
notes=$(awk -v v="$version" '$0 ~ "^## " v " " {on = 1; next} /^## / {on = 0} on' CHANGELOG.md)
gh release create "$tag" --title "Macwarden $version" --notes "$notes" >/dev/null

echo "== Reload here"
# This folder is the released code now. Installed once as a link to it, nothing has to be fetched again.
if ! pipx runpip macwarden show macwarden 2>/dev/null | grep -q "^Editable project location"; then
    pipx install --force --editable . >/dev/null
fi
macwarden enable --no-open --no-wait >/dev/null
macwarden --version
[ -z "$fast" ] || echo "Not waited for GitHub. Check later: gh run list --workflow tests.yml --limit 1"
