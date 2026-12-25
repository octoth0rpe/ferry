# Changelog

## 0.6.1 (2026-12-25)

### Added

- Packages for x86_64, and `.rpm` packages for RHEL 10 and its rebuilds,
  such as AlmaLinux 10 and Rocky Linux 10. Each release now has a `.deb`
  and an `.rpm`, for x86_64 and for arm64.

### Changed

- ferry chooses the strongest key exchange that a client supports:
  post-quantum first, then P-384, then the others. Before, the client's
  own order decided. A client that supports P-384 but expects X25519 may
  need one more round trip to connect.
- Updated the dependencies, including the TLS and HTTP libraries (rustls,
  aws-lc-rs, and hyper).

## 0.6.0 (2026-12-25)

### Added

- `[unknown_hosts]` in the config file redirects requests for subdomains
  that no `[[proxy]]` entry names, such as a mistyped `wwww.example.com`,
  to a URL you choose. Without it, they get 421 as before.

## 0.5.1 (2026-12-23)

### Added

- A Debian package for arm64 with each release on GitHub, for Debian 13
  and Ubuntu 26.04, with its SHA-256 in `SHA256SUMS`. The README's
  *Install* shows the commands.

### Fixed

- `ferry MAPPING -- COMMAND` could answer 502 to a request that arrived
  in the moment after ferry started listening and before it started the
  command, instead of holding it until the app listened. It now holds
  every request from the start.

## 0.5.0 (2026-12-23)

### Added

- Post-quantum TLS. Key exchange uses X25519MLKEM768 with current
  browsers, and pure ML-KEM-1024 (CNSA 2.0) with clients that ask for it.
  Clients that support neither, including TLS 1.2-only ones such as
  Android before 10, still get classical ECDHE.
- A FIPS build: `cargo build --release --features fips` uses AWS-LC's
  FIPS 140-3 validated module and offers only FIPS-approved algorithms
  (no ChaCha20-Poly1305 or plain X25519). It refuses to start, and `-t`
  reports an error, unless the module is in FIPS mode; `ferry --version`
  says `(FIPS)`. It needs CMake and Go, and links statically on Linux
  only. The normal build is unchanged by it.
- HSTS on a real server: ferry sends `Strict-Transport-Security:
  max-age=31536000` on HTTPS responses when it serves your own
  certificate on an HTTP/HTTPS pair such as `80/443:3000`, unless your
  app sends its own; never with the local CA. `[advanced] hsts` changes
  the value, and `hsts = false` turns it off.
- Several sites on one port. Give each `[[proxy]]` entry the names it
  serves, such as `hosts = ["example.com", "www.example.com"]`, and
  entries with the same `listen` share it: each request goes to the entry
  that names its `Host`, also when browsers send requests for several of
  the names down one HTTP/2 connection. A host no entry names gets 421.
  ferry warns about a name the certificate doesn't have, and the certbot
  command it logs names the hosts.
- Certificates from Let's Encrypt with ferry running. The plain HTTP side
  of a pair such as `80/443:3000` answers ACME challenges from the files
  `certbot certonly --webroot` writes, and redirects everything else as
  before, so certbot can issue and renew without stopping ferry. The
  directory is `acme` in ferry's data directory, which ferry creates and
  logs at startup with the certbot command; `[advanced] acme_webroot` sets
  another, or `false` turns challenges off. Only small regular files with
  token names are served, never through a symbolic link.

### Changed

- ferry's cryptography now comes from aws-lc-rs instead of ring, so
  building it needs a C compiler.
- The local CA's server certificates, and any new CA, use ECDSA P-384
  keys instead of P-256. An existing CA keeps its P-256 key, so devices
  that trust it keep working; delete `ca.pem` and `ca-key.pem` to get a
  P-384 one.

## 0.4.0 (2026-11-17)

### Added

- ferry can rotate its log files itself: `[advanced] rotate_logs = "1d"`
  (or hours that divide a day, or whole days) with `keep_logs = 14`. At
  each boundary, counted in UTC, the file is renamed for its period
  (`access.log.2026-11-16`, hourly `access.log.2026-11-16T09`), gzipped,
  and those beyond `keep_logs` are deleted. It applies to both logs
  whenever they go to files, in the foreground or with `-d`. Off by
  default; use it or logrotate, not both.

## 0.3.0 (2026-10-25)

### Added

- Responses are compressed: brotli for clients that accept it, otherwise
  gzip. Text and structured types are compressed, streamed and flushed
  whenever the upstream pauses. ferry skips bodies that are already
  encoded or known to be under 1 KB, server-sent events, HEAD, 204, 206
  and 304 responses, and `Cache-Control: no-transform`.
- `[advanced] compression` lists the encodings ferry may use, most
  preferred first (default `["br", "gzip"]`). `[]` turns compression off,
  for apps exposed to BREACH.
- `[advanced] max_connections` caps the connections open at once. By
  default it fits within the open-file limit, which ferry now raises as
  far as it may at startup. Each upstream keeps at most 32 idle
  connections.
- ferry warns in the error log when a configured certificate expires
  within 14 days or has expired: at startup, on reload and once a day.
- `make install` installs the binary and man page for every user (default
  `/usr/local`), building as you and using `sudo` only for the copy.
- The README has a section on running ferry on the internet.

### Changed

- Timeouts are measured per request, not per socket. `idle_timeout` now
  works for HTTP/2, and HTTP/1.1 keep-alive connections no longer close
  after `handshake_timeout`. A request that waits `idle_timeout` for its
  upstream with nothing moving gets a 504.
- Upgraded connections (WebSockets) are closed once nothing has moved for
  `idle_timeout`, and when ferry shuts down. Client sockets use TCP
  keepalive.
- The local CA is kept to private networks. The trust page only answers
  loopback and private addresses (including carrier-grade NAT, such as
  Tailscale), and only shows its trust commands on this machine. New
  roots are named after the host alone. On a machine with a public
  address, startup and `-t` say that internet visitors will get
  certificate warnings.
- A local CA that can't be loaded is no longer replaced. ferry stops and
  says why, so devices that trust the old root keep working.
- 502 and 504 pages name the upstream and the error only to clients on
  this machine or a private network. Everyone else gets a request ID that
  matches the error log.
- ferry sets `X-Real-IP` to the client's address and drops a client's
  `Forwarded` header.
- `CONNECT` is refused with 405 instead of being forwarded.
- Logs are written by their own threads through a bounded queue, so a
  stuck log can't hold up requests. Lines beyond the queue are dropped
  and counted.
- The pid file is locked while ferry runs, and a symbolic link there is
  refused.
- When the local CA can't be written because of `HOME` (for example
  `sudo -u` on macOS, or a service account with an unwritable home),
  ferry explains why and lists the steps to fix it.
- The QR codes are shown with `-d` too.

### Fixed

- Clients get their own HTTP version back, even when the upstream speaks
  HTTP/1.0.
- An upstream's 101 to a request that didn't ask to upgrade is a 502.
- Headers named in `Connection` can no longer remove `Host` or
  `Content-Length`.
- A duration too long to represent in the config file is an error, not an
  overflow.
- rustls-webpki is updated to 0.103.16 (RUSTSEC-2026-0382).

## 0.2.0 (2026-10-16)

First release.

- HTTPS reverse proxy from `LISTEN:UPSTREAM` mappings to TCP or Unix
  socket upstreams, with WebSocket upgrades. Only the ports named are
  opened; a pair like `80/443:3000` also redirects plain HTTP on 80 to
  HTTPS on 443.
- A local CA by default, with name constraints limiting it to local names
  and private addresses. A trust page on its own port serves the root and
  per-platform steps. The banner shows QR codes for phones.
- `ferry MAPPING -- COMMAND` runs your dev server and proxies to it once
  it's up.
- A TOML config file (`-c`), reloaded along with certificates when they
  change. `-t` checks a configuration and `--print-config` prints it.
- Access and error logs with ISO 8601 UTC timestamps.
- `-d` runs ferry in the background, with `--pid-file`.
- Shell completions (`--completions`) and a man page.
