#!/bin/sh
# Packs target/release/ferry and its man page into an RPM package.
#
#   tools/build-rpm.sh dist                  writes dist/ferry-X.Y.Z-1.<arch>.rpm,
#                                            X.Y.Z from Cargo.toml
#   tools/build-rpm.sh dist 0.5.0~1a2b3c4    the same, under that version
#
# It runs on RHEL 10 or a rebuild of it, after `cargo build --release
# --locked`, and needs rpm-build. The package is for the machine's own
# architecture, and for a glibc at least as new as the one ferry uses
# here, so build on the oldest release it's for.
#
# It installs the program and nothing that runs by itself: the README has
# a systemd unit.
set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: tools/build-rpm.sh OUTPUT_DIR [VERSION]" >&2
    exit 2
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)

cd "$(dirname "$0")/.."
version=${2:-$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' Cargo.toml)}

if [ ! -x target/release/ferry ]; then
    echo "build-rpm: target/release/ferry is missing: run \`cargo build --release --locked\` first" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# mktemp's folder is private, and the package's own folders aren't.
umask 022
files="$work/files"
mkdir -p "$files"
install -m 755 target/release/ferry "$files/ferry"
gzip -9nc doc/ferry.1 >"$files/ferry.1.gz"
install -m 644 LICENSE "$files/LICENSE"

# rpmbuild finds the libraries ferry loads by itself, from the program:
# `libc.so.6(GLIBC_2.34)(64bit)` and the like.
cat >"$work/ferry.spec" <<SPEC
Name:           ferry
Version:        $version
Release:        1
Summary:        Very simple HTTPS reverse proxy
License:        MIT
URL:            https://github.com/octoth0rpe/ferry

# The program is built already, by cargo: rpmbuild packs it as it is,
# with no debuginfo package and no stripping.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

%description
ferry puts HTTPS in front of an app, with your own certificate or one
from its local CA. On a real server it redirects port 80 to 443,
answers certbot's challenges, and loads renewed certificates by itself.

%install
install -d %{buildroot}%{_bindir} %{buildroot}%{_mandir}/man1 %{buildroot}%{_licensedir}/ferry
install -m 755 $files/ferry %{buildroot}%{_bindir}/ferry
install -m 644 $files/ferry.1.gz %{buildroot}%{_mandir}/man1/ferry.1.gz
install -m 644 $files/LICENSE %{buildroot}%{_licensedir}/ferry/LICENSE

%files
%{_bindir}/ferry
%{_mandir}/man1/ferry.1.gz
%license %{_licensedir}/ferry/LICENSE
SPEC

rpmbuild --quiet -bb \
    --define "_topdir $work/rpmbuild" \
    --define "_rpmdir $out" \
    --define '_build_name_fmt %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm' \
    "$work/ferry.spec" >&2
ls "$out"/ferry-"$version"-1.*.rpm
