#!/usr/bin/env bash
# Check that HEAD can be released as the given tag. release.yml runs this first, and you can run it
# locally before tagging.
#
#     tools/release-check.sh vX.Y.Z
#
# It checks that:
# - the tag is vX.Y.Z, and Cargo.toml is at X.Y.Z;
# - Cargo.lock is up to date (release.yml publishes with --locked);
# - CHANGELOG.md has a non-empty "## X.Y.Z - YYYY-MM-DD" section;
# - HEAD is on origin's main.
#
# It reports every failed check, not just the first. Needs cargo, jq and git.
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 vX.Y.Z" >&2
    exit 2
fi
tag=$1
cd "$(dirname "$0")/.."

failed=0
fail() {
    echo "release-check: $*" >&2
    failed=1
}

if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "release-check: tag '$tag' is not vX.Y.Z" >&2
    exit 1
fi
version=${tag#v}

found=$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[0].version')
if [ "$found" != "$version" ]; then
    fail "Cargo.toml is at version '$found', not $version"
fi

# cargo test and cargo build rewrite a stale lockfile without a word; cargo publish --locked won't.
if ! lock_error=$(cargo metadata --locked --format-version 1 2>&1 >/dev/null); then
    fail "Cargo.lock is out of date: run cargo update --workspace and commit it"$'\n'"$lock_error"
fi

if ! grep -Eq "^## ${version//./\\.} - [0-9]{4}-[0-9]{2}-[0-9]{2}\$" CHANGELOG.md; then
    fail "CHANGELOG.md has no '## $version - YYYY-MM-DD' section"
# The notes come from the section, so it must have a body; release-notes.sh says why if not.
elif ! tools/release-notes.sh "$version" >/dev/null; then
    fail "release-notes.sh can't write the notes for $version"
fi

if ! git fetch --quiet --no-tags origin main; then
    fail "could not fetch origin's main"
elif ! git merge-base --is-ancestor HEAD FETCH_HEAD; then
    fail "HEAD ($(git rev-parse --short HEAD)) is not on origin's main"
fi

if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "release-check: $tag ok at $(git rev-parse --short HEAD)"
