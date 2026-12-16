#!/bin/bash
# Maintainer tool: test, publish and install the version named in macwarden/__init__.py, in one go.
#   tools/release.sh "what changed"
# It stops at the first problem: a failing test, a tag that exists already, a red run on GitHub.
set -euo pipefail
cd "$(dirname "$0")/.."

message="${1:-}"
[ -n "$message" ] || { echo 'Usage: tools/release.sh "what changed"'; exit 2; }
python=$(command -v python3.11 || command -v python3)
version=$("$python" -c 'import pathlib, re; print(re.search(r"__version__ = \"([^\"]+)\"", pathlib.Path("macwarden/__init__.py").read_text()).group(1))')
tag="v$version"

if git rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    echo "The tag $tag exists already. Raise the version in macwarden/__init__.py and CHANGELOG.md first."; exit 1
fi
grep -q "^## $version " CHANGELOG.md || { echo "CHANGELOG.md has no section for $version."; exit 1; }

echo "== Tests"
"$python" -m unittest discover -s tests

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

echo "== Waiting for the tests on GitHub"
run=""
for _ in $(seq 1 30); do
    run=$(gh run list --workflow tests.yml --commit "$commit" --json databaseId -q '.[0].databaseId' 2>/dev/null || true)
    [ -n "$run" ] && break
    sleep 2
done
[ -n "$run" ] || { echo "No test run appeared for $commit. Nothing was tagged."; exit 1; }
gh run watch "$run" --exit-status >/dev/null || { echo "The tests failed on GitHub. Nothing was tagged: gh run view $run --log-failed"; exit 1; }

echo "== Tag and release $tag"
git tag "$tag"
git push -q origin "$tag"
notes=$(awk -v v="$version" '$0 ~ "^## " v " " {on = 1; next} /^## / {on = 0} on' CHANGELOG.md)
gh release create "$tag" --title "Macwarden $version" --notes "$notes" >/dev/null

echo "== Install $tag here"
repository=$(gh repo view --json nameWithOwner -q .nameWithOwner)
pipx install --force "git+https://github.com/$repository@$tag" >/dev/null
macwarden enable --no-open --no-wait >/dev/null
macwarden --version
