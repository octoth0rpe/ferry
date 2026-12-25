# ferry

**A very simple HTTPS reverse proxy.** One command gives your dev server
HTTPS that your browser *and your phone* trust, without setting up nginx or
Caddy.

- **No certificates to make.** ferry runs its own local CA; trust it once
  per device.
- **Phones in a minute.** Scan one QR code to trust the CA, another to open
  your app. PWAs, service workers and camera APIs then just work.
- **Runs your dev server too**, and holds requests until it's listening.
- **Ready for a real server**: your own certificate, port 80 redirecting to
  443 and answering certbot's challenges, and live reload when certbot
  renews.
- **One binary** for macOS and Linux, with nothing to configure.

```sh
ferry 5273:5173 -- npm run dev
```

```
ferry 0.6.0
  https://localhost:5273  →  http://localhost:5173
  https://192.168.1.20:5273
  cert: ferry local CA (~/Library/Application Support/ferry/ca.pem), SHA-256 03:0B:A0…EC:72:DA
  NOTE: Browsers will warn until you trust the CA; see http://192.168.1.20:52814/

  On a phone, scan this first:
  █████████████████████████████████    Trust ferry's CA, once per phone:
  ██ ▄▄▄▄▄ █▄▄▀▄█  █▄█▀▄▄█ ▄▄▄▄▄ ██    iPhone
  ██ █   █ ████▄  ▄█▀█  ▀█ █   █ ██     • Open the page in Safari and
  ██ █▄▄▄█ █▄ █▄▄▀▄▄▄▀▄ ██ █▄▄▄█ ██       download the certificate.
  ██▄▄▄▄▄▄▄███▀▄█▀█▀▄  █ █▄▄▄▄▄▄▄██     • Settings → General → VPN & Device
  ███▀ █   ▀█▀▄▀█▄▀   █▀▀▄ █▀ ▀▄▄██       Management → ferry local CA →
  ███  ▀▀█▀              ▄ ▀█▄ █▀██       Install (within 8 minutes).
  ██▀  ▀▀█▀  NOT A REAL   ▄▄▄ █ ▀██     • General → About → Certificate
  ████▄▀█▄▀   QR CODE    ▄▀█ ▀ ▀▄██       Trust Settings → ferry local CA.
  ██▄▄▄ ██▀              ▀ ▄▄█▄█▀██    Android
  ███▄█▀ ▄██ ▄   ██▀▀█ ███▀▄█▀▀█▀██     • Download the certificate.
  ██▄██▄██▄█▀█ ▀▄▀▄▀█▄ ▀▀▀ ▀▀▄▄▀▀██     • Settings → search "CA certificate"
  ██ ▄▄▄▄▄ █▄    ▄█ ▀▄▀ ▀▀▀▄██▄▄▀██       → Install anyway → ferry-ca.crt.
  ██ █   █ █▀▀█▄ ▄ █ ▀▀█▀▀▄█▄▀▀▀▄██
  ██ █▄▄▄█ ██▀█████▄▄ █▄▄█▄█▀▄▄  ██
  ██▄▄▄▄▄▄▄█▄█▄▄█▄▄▄██▄▄██▄█▄▄██▄██
  ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
  http://192.168.1.20:52814/
  ────────────────────────────────────────────────────────────────────────────
  █████████████████████████████
  ██ ▄▄▄▄▄ ███▀▄▄▄████ ▄▄▄▄▄ ██
  ██ █   █ ███▀▄ ▄▀ ██ █   █ ██
  ██ █▄▄▄█ █ ▄▀  █ ▄▀█ █▄▄▄█ ██
  ██▄▄▄▄▄▄▄██▀▄▄▄▀██▀█▄▄▄▄▄▄▄██
  ██▀▄▀                █ █▄█▄██
  ██▄ ▄▄▄  NOT A REAL  ▄▄ █▀ ██
  █████ █   QR CODE    ▀▀▀▄████
  ██ ▀▄ █              ▄▄██ ▀██
  ██▄▄▄█▄█▄▄▄▄▄▄▄▄██▄██ ▄▄ ▀ ██
  ██ ▄▄▄▄▄ █  █▀▀▄▀▄▀▄▄▀▄▄▀▄ ██
  ██ █   █ ██▀ ▄▀▄ ▀▄███▄ ▀  ██
  ██ █▄▄▄█ ██▀▀▄▄██▄  ▄▄▄█▀▀ ██
  ██▄▄▄▄▄▄▄█▄██▄██▄▄█▄█▄█▄█▄▄██
  ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
  https://192.168.1.20:5273
```

See [Your dev server on your phone](#your-dev-server-on-your-phone) for what
the QR codes do.

## Install

Each [release](https://github.com/octoth0rpe/ferry/releases/latest) has
packages for x86_64 and arm64.

On Debian 13 or Ubuntu 26.04, install the `.deb`. This is the one for
x86_64; for arm64, replace `amd64` with `arm64`:

```sh
cd /tmp
curl -LO https://github.com/octoth0rpe/ferry/releases/download/v0.6.0/ferry_0.6.0_amd64.deb
curl -LO https://github.com/octoth0rpe/ferry/releases/download/v0.6.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo apt install ./ferry_0.6.0_amd64.deb
```

On RHEL 10 or a rebuild of it, such as AlmaLinux 10 or Rocky Linux 10,
install the `.rpm`. For arm64, replace `x86_64` with `aarch64`:

```sh
cd /tmp
curl -LO https://github.com/octoth0rpe/ferry/releases/download/v0.6.0/ferry-0.6.0-1.x86_64.rpm
curl -LO https://github.com/octoth0rpe/ferry/releases/download/v0.6.0/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
sudo dnf install ./ferry-0.6.0-1.x86_64.rpm
```

`sha256sum` checks the download against the release's `SHA256SUMS`
first, so a download that went wrong fails there and not in the package
manager. Each package installs `/usr/bin/ferry` and the man page.

Everywhere else, build from source, with Rust 1.88 or newer and a C compiler (for aws-lc, the
cryptography library):

```sh
git clone https://github.com/octoth0rpe/ferry.git
cd ferry
cargo install --path .
```

This installs to `~/.cargo/bin/ferry`, which rustup puts on your `PATH`.

To install for every user on the machine, for example to run ferry as a
dedicated service user, run `make install` instead. It builds as you, then
copies the binary to `/usr/local/bin/ferry` and the man page to
`/usr/local/share/man/man1/`, using `sudo` only for the copy. Set `PREFIX` to
install elsewhere (`make install PREFIX=/opt/ferry`); `make uninstall`
removes both.

Or run `cargo build --release`; the binary is at `target/release/ferry`.

### FIPS build

On Linux (x86_64 or aarch64), `cargo build --release --features fips`
builds ferry against AWS-LC's FIPS 140-3 validated module. It needs CMake
and Go as well as a C compiler. A FIPS build offers only FIPS-approved
algorithms: no ChaCha20-Poly1305, and no plain X25519 key exchange
(X25519MLKEM768, ML-KEM-1024, P-256 and P-384 remain). It checks that the
module is in FIPS mode before it starts, as does `-t`, and `ferry --version`
says `(FIPS)`. Whether a deployment counts as FIPS-compliant also depends on
the platform being one the module's certificate covers. On macOS the FIPS
module only builds as a shared library, so a FIPS binary there isn't
self-contained; use it for testing only.

The FIPS module is under the OpenSSL licence as well as ISC and Apache-2.0;
if you distribute FIPS binaries, include its acknowledgement.

## Quick start: what do you want to do?

**"I want HTTPS for my dev server on port 5173."**

```sh
ferry 5273:5173
```

`https://localhost:5273` now reaches your app. The certificate comes from
ferry's local CA, so trust that once and browsers stop warning.

**"Can ferry start the dev server too?"**

```sh
ferry 5273:5173 -- npm run dev
```

Everything after `--` is run alongside ferry. Requests wait until the app is
listening, and Ctrl-C stops both. See
[Running your app with ferry](#running-your-app-with-ferry).

**"I want to try it on my phone."**

Same command. Scan the first QR code in the banner to trust ferry's CA (once
per phone), then the second to open the app. See
[Your dev server on your phone](#your-dev-server-on-your-phone).

**"My frontend calls an API server on port 8000."**

```sh
ferry 5273:5173 8443:8000
```

Once the page is HTTPS, browsers block its requests to a plain-HTTP API as
mixed content, so give the API its own HTTPS port and point the frontend at
`https://…:8443`.

**"Only this machine should be able to connect."**

```sh
ferry 127.0.0.1:5273:5173
```

Without an address, ferry listens on every interface, so phones and other
computers can reach it.

**"My app listens on a Unix socket."**

```sh
ferry 9001:./app.sock          # relative to where you run ferry
ferry 9001:/run/app/app.sock   # or absolute
```

**"The app is on another machine or in a container."**

```sh
ferry 5273:10.0.0.5:8080
ferry 5273:http://app:8080
```

**"This is a real server. I have a certificate, and plain HTTP on port 80
should redirect to HTTPS on 443."**

```sh
sudo ferry ./fullchain.pem ./privkey.pem 80/443:3000
```

Port 80 redirects everything except the challenges certbot uses to prove
the name is yours, and never reaches your app; ferry opens no ports you
didn't name. On Linux, use `CAP_NET_BIND_SERVICE` instead of `sudo`; see
the [systemd example](#systemd).

No certificate yet? Start ferry without one, with `listen = "80/443"` in
`ferry.toml`, and get it with ferry running:

```sh
ferry -c ferry.toml
certbot certonly --webroot -w /var/lib/ferry/acme -d example.com -d www.example.com
# add cert and key (fullchain.pem, privkey.pem) to ferry.toml: ferry reloads
```

Until then ferry serves its local CA's certificate, and warns that the
public won't trust it. `/var/lib/ferry/acme` is where the
[systemd unit](#systemd) puts it; ferry logs its own directory, and the
certbot command with it, when it starts. certbot's timer renews the
certificate from then on, and ferry picks up the new files. See
[Certificates](#your-own).

**"Run it in the background, with logs."**

```sh
ferry -d --pid-file ferry.pid --access-log access.log --error-log error.log 80/443:3000
```

**"I'd rather keep all this in a file."**

```sh
ferry --print-config ./fullchain.pem ./privkey.pem 80/443:3000 > ferry.toml
ferry -t -c ferry.toml    # check it
ferry -c ferry.toml       # run it
```

ferry reloads the file when it changes. See [Config file](#config-file).

**"I'm ready to ship. What would this be in nginx or Caddy?"**

Coming in v0.3: `ferry --print-config nginx` and `--print-config caddy` will
write an equivalent config for the same setup.

## Your dev server on your phone

To test a web app properly on a phone, you need HTTPS the phone actually
trusts. Clicking through a certificate warning isn't enough:

- **Service workers won't register** in Chrome on a certificate error, even
  after you click through. So no offline mode and no install prompt: you
  can't test a PWA.
- **iOS can't fully trust a self-signed certificate.** Safari's
  click-through lasts one session, and Home Screen apps get no click-through
  at all: their requests just fail.
- **Camera, microphone, geolocation, clipboard and push** only work in a
  secure context.

With ferry it's one command:

```sh
ferry 5273:5173 -- npm run dev
```

ferry starts your dev server and waits for it. Then it prints QR codes, as in
the banner at the top of this page: one for setting up the phone, with the
steps beside it, and one for each app.

1. **Once per phone, scan the first code.** It opens a page that serves
   ferry's certificate authority (CA) and walks you through trusting it on
   iOS or Android. It takes about a minute.
2. **Scan the second code** to open your app over HTTPS the phone trusts.
   Service workers register, Add to Home Screen works, and so do the
   secure-context APIs. Hot reload works too, since WebSockets pass through.

From then on that phone trusts every ferry on your computer, without
warnings. When your laptop moves to another network and gets a new address,
ferry issues a new certificate by itself, and the phone still trusts it,
because it trusts the CA rather than one certificate.

**Compared with the usual setup.** Doing this by hand means running mkcert
or Caddy's internal CA and getting the root certificate onto the phone
yourself, by AirDrop, email or a file server. You'd also write an nginx or
Caddy config, look up your LAN address, and make a new certificate whenever
that address changes. ferry does all of that from the one command, and the
QR codes mean you never type an IP address on a phone.

**Safe by default.** ferry's CA can only vouch for local names (`localhost`,
`*.local`) and private addresses. If its key ever leaked, it couldn't be used
to impersonate other websites to your phone (Android ignores this limit; see
[The local CA](#the-local-ca)). The setup page comes over plain HTTP, so check
its fingerprint starts and ends the same as the one on ferry's `cert:` line.

**Try it** with the small PWA in `tools/pwa-test`. It reports whether it's
in a secure context, whether its service worker is running, and whether it's
running from the Home Screen:

```sh
cd tools/pwa-test
ferry 6005:8000 -- python3 -m http.server 8000 --bind 127.0.0.1
```

## Running your app with ferry

Everything after `--` is a command ferry runs alongside itself, usually your
dev server:

```sh
ferry 5273:5173 -- npm run dev
```

- The command shares the terminal: you see its output, and it can read your
  keystrokes (Vite's shortcuts work).
- Requests that arrive before the app is listening wait for it, for up to 30
  seconds, instead of getting an error page. With several mappings, each
  waits only for its own upstream.
- ferry's banner, with its URLs and QR codes, appears as soon as one
  upstream is listening, below the app's own startup output, even if the dev
  server clears the screen. An upstream still silent after 30 seconds gets a
  warning.
- Ctrl-C stops both. ferry passes SIGTERM on, and exits when the command
  does, with its exit code.

It's for running in the foreground: `-d` with a command is an error.

## Mappings

Each mapping is `LISTEN:UPSTREAM`. The listen side is the HTTPS port, with
an optional address to bind. The upstream is where requests are sent, over
plain HTTP.

| Mapping                   | Listens on        | Forwards to                |
|---------------------------|-------------------|----------------------------|
| `6005:6006`               | all interfaces    | `http://localhost:6006`    |
| `127.0.0.1:6005:6006`     | `127.0.0.1` only  | `http://localhost:6006`    |
| `6005:10.0.0.5:6006`      | all interfaces    | `http://10.0.0.5:6006`     |
| `6005:app.internal:8080`  | all interfaces    | `http://app.internal:8080` |
| `6005:http://app:8080`    | all interfaces    | `http://app:8080`          |
| `6005:/run/app.sock`      | all interfaces    | Unix socket                |
| `6005:./app.sock`         | all interfaces    | Unix socket, relative path |
| `[::1]:6005:[::1]:6006`   | `::1` only        | `http://[::1]:6006`        |
| `80/443:6006`             | 443, plus 80 redirecting to it | `http://localhost:6006` |

IPv6 addresses go in brackets. A Unix socket path must start with `/`, `./`
or `../`.

**`HTTP/HTTPS` ports.** `80/443:6006` serves HTTPS on 443 and also listens
for plain HTTP on 80, where every request is redirected (308) to the same
URL over HTTPS on 443. Port 80 never serves your app. That's what a public
server usually wants. Any pair works, such as `8080/8443:6006` without root,
and so do bind addresses (`127.0.0.1:80/443:6006`) and the config file
(`listen = "80/443"`). ferry never opens a port you didn't name: `443:6006`
listens on 443 only.

If you give a certificate and key, they come before the mappings. ferry
works out which arguments are files and which are mappings, so the order
doesn't matter, but it needs both files or neither.

## Certificates

### Your own

Pass a PEM certificate and key, either on the command line or as `cert` and
`key` in the config file. Use the **full chain**: your certificate followed by
any intermediates. With Let's Encrypt that's `fullchain.pem`, not `cert.pem`.
Without the full chain, browsers often cope but `curl` and other clients
reject the connection. ferry warns if a CA-issued certificate has no
intermediates.

The key must be unencrypted (PKCS#8, PKCS#1/RSA or SEC1/EC). ferry checks the
key matches the certificate before it starts.

When the certificate or key files change, ferry loads them automatically, so
renewals by certbot or similar tools need no restart. If a certificate
expires within 14 days, or has expired, ferry warns in the error log at
startup, on reload and once a day, so a renewal that stopped working doesn't
go unnoticed. Each listener in a
config file can have its own `cert` and `key`.

**Getting and renewing a certificate with ferry running.** Let's Encrypt
checks you control a name by fetching
`http://NAME/.well-known/acme-challenge/TOKEN` on port 80. On the plain
HTTP side of a pair such as `80/443:3000`, ferry answers those requests
from `DIR/.well-known/acme-challenge/TOKEN`, which is where certbot's
`--webroot` mode writes them, and redirects everything else as usual:

```sh
certbot certonly --webroot -w /var/lib/ferry/acme -d example.com
```

`DIR` is `acme` in ferry's data directory, beside the local CA
(`/var/lib/ferry/acme` with the [systemd unit](#systemd)); ferry creates
it, and logs it with the certbot command when it starts. certbot remembers
`--webroot` and the directory, so its renewals work the same way, with no
need to stop ferry, and ferry loads the renewed files. To use another
directory, set `acme_webroot = "/some/dir"` under `[advanced]` (relative to
the config file; it must exist, as certbot needs it to); `acme_webroot =
false` turns this off, and port 80 redirects challenges too.

ferry serves only what certbot writes: a name of 1 to 128 letters, digits,
`-` and `_`, directly in `.well-known/acme-challenge`, and only a regular
file of at most 4 KB, never through a symbolic link below `DIR`. A name
with no such file gets `404`, so certbot's error says what went wrong;
refused files are named in the error log. Answers are `text/plain` with
`Cache-Control: no-store`, for any `Host`, and the access log shows them
with upstream `acme`. A listener with no plain HTTP port (`443:3000`)
never answers challenges.

### The local CA

With no certificate configured, ferry creates its own certificate authority
the first time and keeps it, with its key, at:

- macOS: `~/Library/Application Support/ferry/ca.pem`
- Linux: `~/.local/share/ferry/ca.pem` (or `$XDG_DATA_HOME/ferry/`)

The CA is valid for 10 years; ferry makes a new one a month before it
expires. If the stored CA exists but can't be used (say its key isn't
readable), ferry stops with the reason rather than replace it, since devices
that trust it would stop working. It has *name constraints*: it can only vouch
for `localhost`, names ending in `.local`, and loopback and private
addresses. A trusted CA can otherwise vouch for any site, so this limits the
damage if its key ever leaks (Android ignores name constraints, so there the
protection doesn't apply). The certificate covers your machine as
`hostname.local` but not as the bare hostname: use `.local` or an address
from other machines. If your machine has an address the CA can't cover, such
as a public IP, ferry leaves it out of the certificate and warns that
visitors from the internet will get certificate warnings: for a public site,
give ferry a certificate. If you need a CA without constraints on a private
network, set `ca_name_constraints = false` under `[advanced]` and delete
`ca.pem` and `ca-key.pem`; the setting only applies when the CA is created.
Don't do that on a machine the internet can reach: a CA without constraints
can vouch for any site, so its key is worth stealing.

The CA and its server certificates use ECDSA P-384 keys. A CA created by an
older ferry keeps its P-256 key; delete it to get a P-384 one (devices will
need to trust the new one).

On every start, ferry issues a new server
certificate from it (`server.pem` in the same directory) covering
`localhost`, `127.0.0.1`, `::1`, your hostname (and `hostname.local`), and the
machine's LAN IPv4 addresses. While it runs, it issues another when those
change, such as when your laptop joins another network. Nothing trusts the
server certificate directly, so replacing it costs nothing.

Browsers warn until you trust the CA. ferry serves a page about trusting it
over plain HTTP, on a port of its own that the system picks, so it never
appears at your apps' addresses; the banner links to it. It answers only
devices on this machine and private networks (loopback, private and
carrier-grade NAT addresses, such as Tailscale's); connections from anywhere
else are closed. Opened on this machine, the page has the commands for it,
filled in with the real paths:

```sh
# macOS
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db \
  ~/"Library/Application Support/ferry/ca.pem"

# Debian/Ubuntu
sudo cp ~/.local/share/ferry/ca.pem /usr/local/share/ca-certificates/ferry.crt
sudo update-ca-certificates

# Fedora, Arch, openSUSE
sudo trust anchor --store ~/.local/share/ferry/ca.pem
```

Firefox, and Chrome on Linux, keep their own certificate stores (NSS). The
page lists a `certutil` command for each one ferry finds. On macOS you can
instead set `security.enterprise_roots.enabled` to `true` in Firefox's
`about:config`, so it uses the keychain.

**Phones.** When stderr is a terminal, the banner shows a QR code for that
page at your LAN address, with the steps beside it, and a QR code for each
app; see [Your dev server on your phone](#your-dev-server-on-your-phone).
Android then shows "Network may be monitored", which is expected for any
certificate you add yourself. If every app that uses the CA listens on
loopback only, phones couldn't reach it anyway, so the page listens on
loopback too. To leave the QR codes out of the banner, set `qr_code = false`
under `[advanced]`.

Keep `ca-key.pem` private all the same: anyone with it could impersonate your
local sites to devices that trust your CA.

**Upgrading from the self-signed certificate.** Earlier versions of ferry
used a self-signed certificate (`self-signed.pem`). It's no longer used:
trust the CA once instead, and remove the old certificate from your trust
store if you added it.

## Config file

Everything that can be set on the command line can also go in a TOML file,
plus a few rarely needed settings. The exceptions are `-d`, `-q` and `-t`,
which are about how you run ferry rather than what it serves. Every key is
optional except at least one `[[proxy]]`. Every path in the file (certificates,
logs, the pid file and Unix sockets) can be relative, and relative paths are
resolved against the config file's directory.

```toml
cert = "/etc/letsencrypt/live/example.com/fullchain.pem"
key  = "/etc/letsencrypt/live/example.com/privkey.pem"

access_log = "/var/log/ferry/access.log"   # "-" = stdout (default), "off"
error_log  = "/var/log/ferry/error.log"    # "-" = stderr (default)
log_format = "combined"                    # "common", "combined", "json"
max_body   = "10M"                         # default: unlimited
redirect   = true                          # default: true
pid_file   = "/run/ferry/ferry.pid"        # default: none

[[proxy]]
listen   = "80/443"                        # 443, plus 80 redirecting to it
upstream = 3000

[[proxy]]
listen   = "127.0.0.1:8443"
upstream = "/run/admin.sock"
cert     = "admin-cert.pem"                # per-listener certificate
key      = "admin-key.pem"
max_body = "100M"                          # per-listener limit
```

See [`ferry.example.toml`](ferry.example.toml) for every option with comments.

Command-line flags override the file, and mappings on the command line are
added to the file's `[[proxy]]` entries. Unknown keys are errors, so typos
don't go unnoticed. Errors give the file and line number.

### Several sites on one port

To serve several sites on one port, give each `[[proxy]]` entry the host
names it serves:

```toml
cert = "/etc/ferry/fullchain.pem"   # one certificate with every name on it
key  = "/etc/ferry/privkey.pem"

[[proxy]]
listen   = "80/443"
hosts    = ["example.com", "www.example.com"]
upstream = 3000

[[proxy]]
listen   = "80/443"
hosts    = ["docs.example.com"]
upstream = 3001
```

ferry sends each request to the entry that names its `Host` (in HTTP/2,
its `:authority`). It chooses for each request, not for each connection,
because browsers send requests for every name on a certificate down one
HTTP/2 connection. Names match without regard to case, port or a trailing
dot. A request for a host that no entry names gets `421 Misdirected
Request`, unless [`unknown_hosts`](#redirecting-unknown-hosts) redirects it.
The error page doesn't list the names ferry serves.

- Entries that share a port must all name their hosts, have the same
  `listen`, and use the same certificate. ferry serves one certificate per
  port, so it needs every name on it; ferry warns at startup, on reload
  and with `-t` about a name the certificate doesn't have.
- Each name goes in one entry only. Wildcards such as `*.example.com`
  aren't supported; list each name.
- Each entry keeps its own `upstream` and `max_body`.
- One entry with `hosts` on a port of its own serves only those names, and
  answers 421 to the rest.
- The plain HTTP side of a pair redirects every host, and answers ACME
  challenges for every host. With `hosts` on every pair, the certbot
  command ferry logs at startup names them.

Host names are for the config file only; mappings on the command line serve
every host.

#### Redirecting unknown hosts

If your DNS sends every subdomain to ferry, a mistyped one such as
`wwww.example.com` gets the 421 page. To redirect those requests instead,
say where to:

```toml
[unknown_hosts]
"*.example.com" = "https://www.example.com/"
```

- It applies only to names that no `[[proxy]]` entry has in its `hosts`.
  Hosts that no wildcard covers, such as your server's IP address, still
  get 421.
- `*` stands for one label, as on a certificate: `*.example.com` covers
  `wwww.example.com`, but not `example.com` or `a.b.example.com`.
- Everyone is sent to the URL as you wrote it. The path they asked for isn't
  added.
- The redirect is temporary (302), so browsers don't remember it, and you
  can give the name a site of its own later.
- Over HTTPS, your certificate must cover the unknown names too, with
  `*.example.com` on it. Otherwise the browser shows a warning before ferry
  can redirect.
- ferry doesn't redirect a name that one of these URLs uses, since that
  would never end. If `www.example.com` in the example isn't in any entry's
  `hosts`, it gets 421.

### Checking and generating configs

```sh
ferry -t -c ferry.toml        # check everything, report all problems, exit 0 or 1
ferry --print-config 443:3000 --max-body 10M > ferry.toml   # flags → config file
```

`-t` loads the certificates and checks they match their keys and haven't
expired; it warns if they expire within 14 days. It also warns about busy
ports, missing Unix sockets, and an `acme_webroot` that's missing,
unreadable, or has no plain HTTP port to serve it. It has no side effects: it never generates a
certificate or creates log files.

## Reloading

With `-c`, ferry watches the config file and every certificate and key it
uses, checking them once a second. When one changes, ferry checks the new configuration the same way `-t`
does:

- **If it's valid**, ferry applies it in place. New listeners start, removed
  ones stop, and changed upstreams and certificates take effect for new
  connections. Requests in progress finish undisturbed.
- **If it isn't**, ferry logs the problems and keeps running the current
  configuration.

Without `-c`, the certificate files given on the command line are watched the
same way.

## Signals

| Signal              | Effect                                                                 |
|---------------------|------------------------------------------------------------------------|
| `SIGTERM`, `SIGINT` | Stop accepting connections; let in-flight requests finish (up to 10s)  |
| second `SIGINT`     | Exit immediately                                                       |
| `SIGHUP`            | Reload the configuration and reopen log files                          |
| `SIGUSR1`           | Reopen log files (for logrotate)                                       |

## Logging

The **access log** has one line per request. It's written when the response
has been fully sent, so byte counts and durations are accurate. It goes to
stdout by default; `-q` turns that off, and `--access-log FILE` writes to a
file instead.

- `combined` (default): Apache's combined layout, plus duration and request ID:
  `127.0.0.1 - - [2026-10-16T03:00:00.123Z] "GET / HTTP/2.0" 200 1234 "-" "curl/8.7" 3.1ms Xk3k9QpL2mN8vR4t`
- `common`: Apache's common log layout.
- `json`: one object per line with every field (time, client, method, path,
  protocol, host, status, bytes, duration, request ID, upstream, referer,
  user agent).

The **error log** (startup, warnings, upstream failures, reloads) goes to
stderr, or to `--error-log FILE`. Set `FERRY_LOG` to a level (`error`,
`warn`, `info`, `debug` or `trace`) to change how much it says; the default
is `info`.

Every timestamp ferry writes, in both logs and all formats, is ISO 8601 in
UTC with milliseconds: `2026-10-16T03:00:00.123Z`. (In `common` and
`combined` this replaces Apache's `[16/Oct/2026:03:00:00 +0000]`, so tools
that parse those formats need their date format set accordingly.)

**Log files can rotate themselves**, which is off by default so that
logrotate setups keep working. Turn it on in the config file:

```toml
[advanced]
rotate_logs = "1d"   # or "1h", "2h", "3h", "4h", "6h", "8h", "12h", "7d", ...
keep_logs   = 14     # default
```

ferry then rotates both logs whenever they go to files, in the foreground
or with `-d`. At each boundary, counted in UTC (`1d` is midnight UTC), it
renames the file for the period it holds (`access.log.2026-11-16`, or
`access.log.2026-11-16T09` for an interval in hours), starts a new one, and
gzips the old one to `access.log.2026-11-16.gz`. Then it deletes the
compressed files beyond the newest `keep_logs`. It only ever counts or
deletes names of that shape, so other files beside the log are safe. At
startup, a log left over from an earlier period is rotated first. Use this
or logrotate, not both.

A log that can't keep up, such as a pipe nobody is reading, never holds up
requests: ferry queues up to 10,000 lines for it, then drops lines and says
how many once it catches up.

## What ferry does to requests

- Speaks HTTP/2 and HTTP/1.1 to clients, negotiated automatically (ALPN).
- Speaks TLS 1.3 and 1.2, with forward-secret key exchange and AEAD ciphers
  only. Key exchange is post-quantum when the client supports it:
  X25519MLKEM768 for current browsers, or pure ML-KEM-1024 (CNSA 2.0) for
  clients that ask for it. Older clients, such as Android before 10, get
  classical ECDHE.
- Forwards the method, path, query and headers unchanged, and keeps `Host`
  as the client sent it. `CONNECT` is refused with `405`.
- Removes hop-by-hop headers (`Connection` and the headers it names, other
  than `Host` and `Content-Length`; `Keep-Alive`, `TE`, `Transfer-Encoding`,
  `Upgrade`, `Proxy-*`).
- Adds `X-Forwarded-For` (appended to any existing value; the last entry is
  the one ferry saw), `X-Real-IP` (the client's address, replacing any the
  client sent), `X-Forwarded-Proto: https`, `X-Forwarded-Host` and
  `X-Forwarded-Port`. A client's `Forwarded` header is dropped.
- Adds an `X-Request-Id` if the client didn't send one, passes it to the
  upstream, returns it in the response, and logs it.
- Streams request and response bodies without buffering them.
- Compresses responses with brotli or gzip for clients that accept them
  (brotli when a client accepts both equally), when the upstream didn't
  compress them already: text (but not `text/event-stream`), JSON,
  JavaScript, XML, SVG and wasm, and not bodies known to be under 1 KB,
  `HEAD`, `204`, `206` or `304` responses, or ones marked
  `Cache-Control: no-transform`. Compressed responses lose `Content-Length`
  and `Accept-Ranges`, and a strong `ETag` becomes weak. Every response that
  could be compressed gets `Vary: Accept-Encoding`. Output is flushed
  whenever the upstream pauses, so streamed responses arrive as they go.
- Never decompresses. A compressed request body reaches the upstream as it
  was sent, and `--max-body` counts the bytes as sent.
- `compression` under `[advanced]` lists the encodings to use, most
  preferred first (`["br", "gzip"]`); `[]` turns compression off. You may
  want it off if your pages put a secret, such as a CSRF token, next to text
  an attacker controls: compressed over TLS, the secret can be guessed from
  response sizes ([BREACH](https://www.breachattack.com/)). Masking such
  tokens per response is the real fix.
- Talks HTTP/1.1 to upstreams, with pooled keep-alive connections.
- Passes `Upgrade` requests (WebSockets) through, in both directions. Clients
  open WebSockets over HTTP/1.1; browsers do this automatically. An upgraded
  connection is closed when nothing has moved either way for `idle_timeout`
  (most WebSocket libraries ping well within that), or when ferry shuts down.
- `--max-body` rejects larger requests with `413`, for both `Content-Length`
  and chunked bodies.
- Answers `502` with an explanation when the upstream can't be reached, and
  `504` when connecting times out or the upstream doesn't start answering
  within `idle_timeout`. Browsers get a small HTML page; other clients get
  plain text. Only clients on this machine or a private network are told
  which upstream failed and why; others get the request ID, which the error
  log line has too.
- Raises its open-file limit at startup, and caps connections (clients and
  upstreams together) to fit it. At the cap, new clients wait to be
  accepted, and requests that need an upstream connection get `503`.
- Closes a connection that sends no request within `handshake_timeout`, one
  with no requests for `idle_timeout` (HTTP/1.1 and HTTP/2 alike), and one
  where a request has stopped moving: no bytes either way for longer than
  that. Slow transfers that keep moving are fine.

## Running in the background

```sh
ferry -d -c /etc/ferry/ferry.toml
```

with `pid_file`, `access_log` and `error_log` set in the config file, or all
on the command line:

```sh
ferry -d --pid-file ferry.pid --access-log access.log --error-log error.log 443:3000
```

Relative paths on the command line are resolved against the directory you
start ferry in.

`-d` checks the configuration and binds the ports before going into the
background. Startup errors still appear in your terminal and the exit status
reflects them. ferry warns if logs would go to the terminal, since they'd be
discarded. The pid file (`pid_file`, or `--pid-file`) also works without `-d`.
ferry refuses to start if the pid file names a running process, locks it
while running (so two ferries started at once can't both take it), won't
write through a symbolic link there, and removes the file on exit. `-d` is deliberately command-line only, so a config file
used under systemd or launchd can't make ferry fork by accident.

### systemd

Under systemd, don't use `-d`; systemd manages the process itself.

```ini
# /etc/systemd/system/ferry.service
[Unit]
Description=ferry HTTPS proxy
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/ferry -c /etc/ferry/ferry.toml
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
User=ferry
# Bind ports 80 and 443 without running as root.
AmbientCapabilities=CAP_NET_BIND_SERVICE
# Somewhere to keep ferry's local CA, if you use it, and the challenges
# certbot writes (/var/lib/ferry/acme).
StateDirectory=ferry
Environment=XDG_DATA_HOME=/var/lib

[Install]
WantedBy=multi-user.target
```

### launchd (macOS)

```xml
<!-- ~/Library/LaunchAgents/local.ferry.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.ferry</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/ferry</string>
    <string>-c</string><string>/Users/you/.config/ferry/ferry.toml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/Users/you/Library/Logs/ferry.log</string>
</dict>
</plist>
```

Load it with `launchctl load ~/Library/LaunchAgents/local.ferry.plist`.

## Running on the internet

ferry's defaults hold up on a public server as well as a laptop. Without
any configuration it:

- raises its open-file limit and caps connections to fit it, so a flood of
  connections queues instead of exhausting file descriptors;
- closes connections that send no request within 15 seconds, sit idle for
  90, or have a request that's stopped moving, and closes WebSockets that
  go quiet for 90 seconds;
- tells only clients on private networks which upstream failed and why;
- sets `X-Real-IP` itself, drops a client's `Forwarded`, and refuses
  `CONNECT`;
- warns when a certificate is close to expiring, at startup, on reload and
  daily;
- answers the local CA's trust page only for private networks;
- sends `Strict-Transport-Security: max-age=31536000` when it serves your
  own certificate on an HTTP/HTTPS pair (see below);
- never decompresses anything, so there's nothing to aim a zip bomb at.

What's left to you:

- **Give it a certificate.** The local CA is for your own devices and
  private networks; visitors from the internet would get warnings, and
  ferry says so at startup. With certbot, get it with
  `certbot certonly --webroot -w /var/lib/ferry/acme -d example.com` while
  ferry runs (see [Certificates](#your-own)), then point `cert` and `key` at
  `/etc/letsencrypt/live/example.com/fullchain.pem` and `privkey.pem`;
  ferry picks up renewals by itself. If ferry runs as its own user, it needs
  to be able to read the key, which certbot keeps readable by root only: a
  deploy hook (`--deploy-hook`) that copies the pair to `/etc/ferry` owned
  by that user does it.
- **Listen on a pair**, such as `80/443:3000` (`listen = "80/443"`), so
  plain HTTP on port 80 only redirects, apart from certbot's challenges.
  With your own certificate and a pair, ferry tells browsers to use HTTPS
  for the site from then on (`Strict-Transport-Security: max-age=31536000`,
  HSTS), on every HTTPS
  response including its error pages, unless your app sends its own, which
  is passed on unchanged. Browsers remember this for a year, for every port
  on the host, so ferry never sends it with the local CA (it would break
  other dev servers on `localhost` and `.local` names), nor over plain HTTP,
  where browsers ignore it. To change the value, set `hsts` under
  `[advanced]`, such as `hsts = "max-age=31536000; includeSubDomains"`
  (only once every subdomain serves HTTPS); `hsts = false` turns it off.
- **Serve several sites on 443** with `hosts` on each entry (see
  [Several sites on one port](#several-sites-on-one-port)), and one
  certificate for all their names: `certbot certonly --webroot -w
  /var/lib/ferry/acme -d example.com -d www.example.com -d docs.example.com`.
- **Run it under a supervisor**, such as [systemd](#systemd), without `-d`.
  On top of the unit above, these lock it down further:

  ```ini
  NoNewPrivileges=true
  ProtectSystem=strict
  ProtectHome=true
  PrivateTmp=true
  # Only if ferry writes log files:
  LogsDirectory=ferry
  ```

- **Open only the ports you serve** in the firewall, usually 80 and 443.
  ferry listens on nothing else (the trust page only exists with the local
  CA).
- **Set `max_body`** unless your app takes large uploads; there's no limit by
  default.
- **Keep your app private:** on a Unix socket, or bound to `127.0.0.1`. For
  the client's address, use `X-Real-IP` or the last entry of
  `X-Forwarded-For`; earlier entries come from the client.
- **Rotate log files** with `[advanced] rotate_logs = "1d"`, or with
  logrotate and `SIGUSR1` (`postrotate systemctl kill -s USR1 ferry`), or
  leave the logs on stdout and stderr for the journal.
- **Limit connections per client** if one client using them all matters to
  you: ferry caps connections overall, not per client. Use your firewall
  (`nft` meters, `iptables` `connlimit`) or a CDN in front.

## Defaults

| Setting                          | Default                                | Change it with                                |
|----------------------------------|----------------------------------------|-----------------------------------------------|
| Bind address                     | all interfaces, IPv4 + IPv6            | `ADDR:PORT:UPSTREAM`, `listen = "ADDR:PORT"`  |
| Upstream host                    | `localhost` (`::1` and `127.0.0.1`)    | `PORT:HOST:PORT`                              |
| Certificate                      | issued from ferry's local CA           | `CERT KEY`, `cert`/`key`                      |
| HTTP → HTTPS on the same port    | redirect                               | `--no-redirect`, `redirect = false`           |
| Plain HTTP port (e.g. 80 → 443)  | none                                   | `80/443:UPSTREAM`, `listen = "80/443"`        |
| Body size limit                  | none                                   | `--max-body`, `max_body`                      |
| Hosts served on a listener       | every host                             | `hosts = ["example.com"]` (config file only)  |
| Access log                       | stdout, `combined`                     | `--access-log`, `--log-format`, `-q`          |
| Error log                        | stderr                                 | `--error-log`                                 |
| Upstream connect timeout         | 5s                                     | `[advanced] connect_timeout`                  |
| TLS handshake + first request    | 15s                                    | `[advanced] handshake_timeout`                |
| Idle connections, stalled requests | 90s                                  | `[advanced] idle_timeout`                     |
| Shutdown grace period            | 10s                                    | `[advanced] shutdown_grace`                   |
| Connections open at once         | from the open-file limit               | `[advanced] max_connections`                  |
| QR codes for phones in the banner | on, when stderr is a terminal         | `[advanced] qr_code`                          |
| Local CA name constraints        | on (local names, private addresses)    | `[advanced] ca_name_constraints`              |
| Response compression             | brotli, then gzip                      | `[advanced] compression`                      |
| Log file rotation                | none; keep 14 once on                  | `[advanced] rotate_logs`, `keep_logs`         |
| HSTS (own certificate, `80/443`) | `max-age=31536000`                     | `[advanced] hsts`                             |
| ACME challenges (`80/443`)       | from `acme` in the data directory      | `[advanced] acme_webroot`                     |

## Shell completions and man page

```sh
ferry --completions zsh  > ~/.zfunc/_ferry          # or bash, fish, elvish
ferry --completions bash > /etc/bash_completion.d/ferry
sudo install -m 644 doc/ferry.1 /usr/local/share/man/man1/   # make install does this
```

## Development

ferry is developed in a private repository and published here at each
release, so `main` is always the latest release, and every release is a tag.
[CHANGELOG.md](CHANGELOG.md) lists what changed in each one.

```sh
cargo build
cargo test            # unit tests plus end-to-end tests that run the binary
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo deny check      # security advisories, banned crates, licenses (deny.toml)
```

A pre-commit hook runs all of these. Enable it once per clone:

```sh
cargo install --locked cargo-deny
git config core.hooksPath .githooks
```

### Testing on a phone

`tools/pwa-test/` is a tiny installable web app for checking the local CA on
real devices: run it with `python3 -m http.server` behind ferry. Its README
has the steps and what to check.

### Updating dependencies

```sh
cargo update                    # every crate, within the versions Cargo.toml allows
cargo update -p rustls          # just one crate
cargo test && cargo deny check
```

Commit the updated `Cargo.lock`. When `cargo deny check advisories` reports a
vulnerable crate, it names the fixed version. If `cargo update -p <crate>`
doesn't reach that version, raise the requirement in `Cargo.toml`, or for a
transitive dependency, update whichever crate pulls it in (`cargo tree -i
<crate>` shows which).

The guiding principle: **do as much as possible by default.** Running ferry
with no configuration should cover 99% of uses. Prefer a working default to a
new flag, and keep rarely changed settings in the config file, not on the
command line.

## License

MIT
