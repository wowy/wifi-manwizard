#!/usr/bin/env bash
# Print the GitHub release notes for a version: its CHANGELOG.md section, then links to the crate.
# release.yml uses this as the release body.
#
#     tools/release-notes.sh X.Y.Z
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 X.Y.Z" >&2
    exit 2
fi
version=$1
cd "$(dirname "$0")/.."

# The section's body, up to the next version's heading. GitHub renders each newline in a release body
# as a line break, so the changelog's hard-wrapped lines are joined back: a line continues the one
# before it unless either is blank, it starts a list item, heading, quote, table row or code fence, or
# it is inside a code block. $(...) drops the blank lines at the end, and sed those at the start.
changes=$(awk -v heading="## $version - " '
    function flush() { if (have) print buf; have = 0 }
    index($0, heading) == 1 { inside = 1; next }
    !inside { next }
    /^ *```/ { flush(); print; fence = !fence; next }
    fence { print; next }
    /^## / { exit }
    /^ *$/ { flush(); print ""; next }
    /^ *([-*+] |[0-9]+\. |#+( |$)|>|\|)/ || !have || !joinable {
        flush(); buf = $0; have = 1; joinable = $0 !~ /^ *(#+( |$)|>|\|)/; next
    }
    { sub(/^ +/, ""); buf = buf " " $0 }
    END { flush() }
' CHANGELOG.md | sed -e '/./,$!d')
if [ -z "$changes" ]; then
    echo "release-notes: CHANGELOG.md has no section for $version, or it is empty" >&2
    exit 1
fi

cat <<NOTES
$changes

## Crate

[wifi-manwizard $version](https://crates.io/crates/wifi-manwizard/$version) ([docs](https://docs.rs/wifi-manwizard/$version))

\`\`\`sh
cargo add wifi-manwizard@$version
\`\`\`
NOTES
