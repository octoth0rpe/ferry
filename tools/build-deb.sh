#!/bin/sh
# Packs target/release/ferry and its man page into a Debian package.
#
#   tools/build-deb.sh dist                  writes dist/ferry_X.Y.Z_<arch>.deb,
#                                            X.Y.Z from Cargo.toml
#   tools/build-deb.sh dist 0.5.0~1a2b3c4    the same, under that version
#
# It runs on Debian, after `cargo build --release --locked`, and needs
# dpkg-dev. The package is for the machine's own architecture, and for a
# glibc at least as new as the one ferry uses here, so build on the
# oldest release it's for.
#
# It installs the program and nothing that runs by itself: the README has
# a systemd unit.
set -eu

if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: tools/build-deb.sh OUTPUT_DIR [VERSION]" >&2
    exit 2
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)

cd "$(dirname "$0")/.."
version=${2:-$(sed -n 's/^version = "\([0-9.]*\)"$/\1/p' Cargo.toml)}
arch=$(dpkg --print-architecture)

if [ ! -x target/release/ferry ]; then
    echo "build-deb: target/release/ferry is missing: run \`cargo build --release --locked\` first" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root="$work/root"
# mktemp's folder is private, and the package's own folders aren't.
umask 022
mkdir -p "$root/DEBIAN" "$root/usr/bin" "$root/usr/share/man/man1" "$root/usr/share/doc/ferry"
install -m 755 target/release/ferry "$root/usr/bin/ferry"
gzip -9nc doc/ferry.1 >"$root/usr/share/man/man1/ferry.1.gz"
install -m 644 LICENSE "$root/usr/share/doc/ferry/copyright"

# The libraries ferry loads, each with the oldest version that has what it
# uses. dpkg-shlibdeps reads a source package's debian/control, so it gets
# one that says nothing.
mkdir -p "$work/source/debian"
printf 'Source: ferry\n\nPackage: ferry\nArchitecture: any\n' >"$work/source/debian/control"
depends=$(cd "$work/source" && dpkg-shlibdeps -O "$root/usr/bin/ferry" | sed -n 's/^shlibs:Depends=//p')
if [ -z "$depends" ]; then
    echo "build-deb: dpkg-shlibdeps found no libraries ferry needs, and it needs libc6" >&2
    exit 1
fi

cat >"$root/DEBIAN/control" <<CONTROL
Package: ferry
Version: $version
Architecture: $arch
Maintainer: octoth0rpe <octoth0rpe@users.noreply.github.com>
Installed-Size: $(du -sk "$root/usr" | cut -f1)
Depends: $depends
Section: web
Priority: optional
Homepage: https://github.com/octoth0rpe/ferry
Description: very simple HTTPS reverse proxy
 ferry puts HTTPS in front of an app, with your own certificate or one
 from its local CA. On a real server it redirects port 80 to 443,
 answers certbot's challenges, and loads renewed certificates by itself.
CONTROL

deb="$out/ferry_${version}_${arch}.deb"
dpkg-deb --build --root-owner-group "$root" "$deb" >&2
printf '%s\n' "$deb"
