#!/bin/sh
# Installs a ferry package and sends requests through it, on a system that
# has never had ferry: a fresh container, as root. It installs packages,
# so don't run it on a machine you keep.
#
#   tools/check-deb.sh dist/ferry_0.5.0_arm64.deb
set -eu

if [ $# -ne 1 ]; then
    echo "usage: tools/check-deb.sh PACKAGE.deb" >&2
    exit 2
fi
# apt takes a path only when it has a `/` in it.
deb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install --yes "$deb"
ferry --version
# For this check, after the package, so the package is shown to install
# and start without them.
apt-get install --yes --no-install-recommends curl openssl python3

work=$(mktemp -d)
app=
proxy=
stop() {
    for process in $proxy $app; do
        kill "$process" 2>/dev/null || true
        wait "$process" 2>/dev/null || true
    done
    rm -rf "$work"
}
trap stop EXIT
fail() {
    echo "check-deb: $1; ferry's log:" >&2
    cat "$work/log" >&2
    exit 1
}

cd "$work"
mkdir -p site acme/.well-known/acme-challenge
echo "through ferry" >site/index.html
echo "token.thumbprint" >acme/.well-known/acme-challenge/token
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout key.pem -out cert.pem 2>/dev/null
cat >ferry.toml <<'CONFIG'
cert = "cert.pem"
key = "key.pem"

[[proxy]]
listen = "127.0.0.1:28080/28443"
upstream = 28000

[advanced]
acme_webroot = "acme"
CONFIG
ferry -t -c ferry.toml

python3 -m http.server 28000 --bind 127.0.0.1 --directory site >/dev/null 2>&1 &
app=$!
ferry -c ferry.toml >log 2>&1 &
proxy=$!

# curl checks the certificate, as a browser would.
tries=0
until curl --fail --silent --cacert cert.pem --dump-header head --output page https://localhost:28443/; do
    tries=$((tries + 1))
    if [ "$tries" -gt 150 ] || ! kill -0 "$proxy" 2>/dev/null; then
        fail "no page came through"
    fi
    sleep 0.2
done
grep -qx "through ferry" page || fail "the page isn't the app's"
grep -qi '^strict-transport-security:' head || fail "there's no HSTS header"

sent=$(curl --silent --output /dev/null --write-out '%{http_code} %{redirect_url}' 'http://localhost:28080/a?b=1')
[ "$sent" = "308 https://localhost:28443/a?b=1" ] || fail "plain HTTP was answered \"$sent\""

# What certbot --webroot relies on.
answer=$(curl --fail --silent http://localhost:28080/.well-known/acme-challenge/token) || answer=
[ "$answer" = "token.thumbprint" ] || fail "the ACME challenge was answered \"$answer\""

kill "$proxy"
wait "$proxy" || fail "ferry didn't stop cleanly"
proxy=

apt-get remove --yes ferry
if [ -e /usr/bin/ferry ]; then
    echo "check-deb: ferry is still there after the package was removed" >&2
    exit 1
fi
echo "check-deb: installed, served HTTPS, redirected, answered a challenge, and removed"
