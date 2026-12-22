#!/usr/bin/env bash
# Build the RPM from a commit (default HEAD), not from the working tree.
#   packaging/rpm/build.sh [commit]
# The packages go to target/rpm/. RELEASE sets the release number (default:
# the one in the spec). Needs rpmbuild, cargo and network access.
set -euo pipefail
cd "$(dirname "$0")/../.."
REV=${1:-HEAD}
TOP=$PWD/target/rpm/build
SPEC=packaging/rpm/mcr.spec
VERSION=$(git show "$REV:$SPEC" | awk '/^Version:/ {print $2}')
CARGO=$(git show "$REV:Cargo.toml" | sed -n 's/^version = "\(.*\)"/\1/p' | head -1)
[ "$VERSION" = "$CARGO" ] || { echo "version: $VERSION in the spec, $CARGO in Cargo.toml" >&2; exit 1; }
rm -rf "$TOP"; mkdir -p "$TOP"/{SOURCES,SPECS}
git archive --prefix="mcr-$VERSION/" -o "$TOP/SOURCES/mcr-$VERSION.tar.gz" "$REV"
git show "$REV:packaging/systemd/mcrd.sysusers" > "$TOP/SOURCES/mcrd.sysusers"
git show "$REV:$SPEC" > "$TOP/SPECS/mcr.spec"
[ -n "${RELEASE:-}" ] && sed -i "s/^Release:.*/Release:        $RELEASE%{?dist}/" "$TOP/SPECS/mcr.spec"
rpmbuild --define "_topdir $TOP" -ba "$TOP/SPECS/mcr.spec"
cp "$TOP"/RPMS/*/*.rpm "$TOP"/SRPMS/*.rpm target/rpm/
ls -l target/rpm/*.rpm
