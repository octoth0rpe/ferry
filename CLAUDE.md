# ferry

A very simple HTTPS reverse proxy CLI in Rust, for macOS and Linux. See
README.md for what it does from a user's point of view.

## Principle

**Do as much as possible by default.** Zero configuration should cover 99% of
uses. Prefer a working default to a new flag. Keep rarely changed settings in
the config file's `[advanced]` table, not on the command line. Push back on
features that would turn ferry into nginx.

## Commands

```sh
cargo build
cargo test                                   # unit + end-to-end tests
cargo fmt --check
cargo clippy --all-targets -- -D warnings    # must be clean
cargo deny check                             # advisories, bans, licenses (deny.toml)
cargo test --features fips                   # FIPS build (needs CMake and Go); when touching TLS
```

All of these must pass before every commit. `.githooks/pre-commit` runs them;
enable it once per clone with `git config core.hooksPath .githooks` (needs
`cargo install --locked cargo-deny`).

## Layout

- `main.rs`: startup order (config → error log → build plan → bind → pid
  file → banner → daemonize → tokio runtime), plus the signal and reload loop.
- `cli.rs`: clap definition. Positional args are sorted into cert/key files
  and mappings.
- `host.rs`: host names for `hosts`: their normal form, a request's
  `Host` in it, and whether a certificate's names cover one. Listeners that
  share a port become one socket with a route per host (`proxy::Routes`),
  chosen per request. `proxy::UnknownHosts` redirects hosts no entry names,
  from the config's `[unknown_hosts]`; the rest get 421.
- `mapping.rs`: `LISTEN:UPSTREAM` parsing (`parse_listen`, `parse_upstream`
  are shared with the config file).
- `config.rs`: `Config` (resolved), TOML loading with file:line errors,
  CLI-over-file merging, `--print-config` output.
- `server.rs`: listeners keyed by (bind, port); state behind `RwLock<Arc<_>>`
  so reloads swap it in place; TLS-vs-plain detection by peeking the first byte;
  idle and shutdown handling.
- `proxy.rs`: request forwarding, headers, upgrades, error pages, body limit.
- `compress.rs`: brotli and gzip for responses, negotiated from `Accept-Encoding`,
  streamed and flushed whenever the upstream pauses.
- `upstream.rs`: hyper-util pooled clients for TCP and Unix sockets.
- `tls.rs`: cert loading and checks, and the crypto provider: aws-lc-rs
  plus ML-KEM-1024, so clients choose post-quantum or classical key exchange.
- `ca.rs`: the local CA (the zero-config default). The root is persisted; a
  server cert is issued from it on every start and reload, and again when
  the machine's names or addresses change. New roots have name constraints
  (`localhost`, `.local`, private IPs; deliberately not the hostname, which
  can be a public FQDN) unless `[advanced] ca_name_constraints = false`.
  Names a root can't cover are dropped from the server cert; IPs with a
  warning.
- `child.rs`: `ferry MAPPING -- COMMAND` (CLI only, foreground only). Spawns
  the command, holds each request until its own upstream accepts
  connections (`wait_for`, fed by `watch_startup`; up to 30s), forwards
  SIGTERM (SIGINT only when not from the terminal), exits with its status.
  The banner is printed once any upstream is up.
- `acme.rs`: ACME HTTP-01 challenges on the HTTP side of an `80/443` pair,
  from `acme_webroot` (default `<data dir>/acme`, created at startup).
  Strict: a base64url token directly under the prefix, a regular file of
  at most 4 KB, opened with `O_NOFOLLOW` component by component below the
  webroot; anything else not token-shaped gets the redirect.
- `trust.rs`: the trust page, plain HTTP on its own OS-picked port (a
  `Kind::Trust` listener keyed `(bind, 0)`, so reloads keep it) when the
  local CA is used; never on app ports. It serves the root, per-platform
  trust steps, and desktop and NSS `certutil` commands.
- `der.rs`: the few certificate fields ferry reads (notAfter, issuer ==
  subject, subject CN, SAN names). Not a general X.509 parser.
- `log.rs`: access log (written when the response body finishes) and error
  log (tracing). Once running, each destination is written by a thread of
  its own through a bounded queue (none before `-d` forks). `log::timestamp` is the one timestamp format: ISO 8601 UTC
  with milliseconds.
- `date.rs`: UTC civil-date arithmetic (days ↔ y/m/d) and formatting. No
  time zones: ferry writes everything in UTC.
- `check.rs` (`-t`), `banner.rs` (including the QR code), `watch.rs`
  (reload triggers), `daemon.rs` (`-d`, pid file), `net.rs` (binding, the
  open-file limit).

## Conventions

- **Errors are for people.** They should say what's wrong and what to do.
  Config loading and `-t` collect *every* error, not just the first.
- **Crypto backend is aws-lc-rs only.** Never enable ring in any crate
  (rustls, tokio-rustls, rcgen, quinn); `deny.toml` bans it. ring has no
  post-quantum key exchange. The cost is a C compiler at build time, which
  makes static musl builds harder; that's accepted. The `fips` feature
  switches to AWS-LC's validated module (static on Linux only; a dylib on
  macOS) and filters ferry's own algorithm lists with `.fips()`.
- **Never decompress.** ferry compresses responses but never decodes a
  request or response body, so it has no zip-bomb surface. Keep it that way.
- MSRV is 1.88 (`rust-version` in Cargo.toml). Clippy enforces it.
- Paths: everything in a config file resolves relative to the file's
  directory; CLI paths resolve against the starting directory (`cwd` is
  passed to `Config::load_in`, because `-d` changes directory).
- When behaviour or flags change, update **README.md**, **doc/ferry.1** and
  **ferry.example.toml** in the same commit. Tests enforce some of this: every
  CLI flag must appear in the man page, the example config must load, and
  `--print-config` output must load back to an identical config. New config
  keys need adding to that round-trip.

## Tests

- End-to-end tests live in `tests/` and run the real binary via
  `tests/common/mod.rs`: a test upstream with routes `/headers`, `/echo`,
  `/slow` and `/upgrade`, `Ferry::start`, and HTTPS clients that accept any
  cert.
- The harness points `HOME` and `XDG_DATA_HOME` at a temp dir. Tests must
  never touch the real local CA or data directory.
- Prefer an end-to-end test for anything a user would notice.
- `tools/pwa-test/` is a static PWA for manual device testing of the local
  CA (secure context, service worker, Home Screen); its README has the
  checklist. Bump `CACHE` in its `sw.js` when changing its files.
- Only macOS has been tested so far. Linux is a target but hasn't been built
  or run yet; be careful with platform-specific behaviour (sockets,
  signals, file watching).

## Workflow

- Development happens in a private repository, the `origin` remote, which
  also holds the issues and milestones. The code is published to GitHub,
  the `github` remote, at releases only. GitHub issues are open for users;
  when one turns into work, track it privately too.
- Each milestone gets a feature branch, pushed only to `origin`. Make one
  commit per story (or per tightly coupled group), then push the branch.
- When the milestone is done, merge it into `main`. Then make a
  `Release X.Y.Z` commit: the version in Cargo.toml, Cargo.lock, the
  README's banner and the man page's `.TH` line, plus a section in
  **CHANGELOG.md** for what users will notice. Tag that commit (`vX.Y.Z`)
  and push both: `git push origin main vX.Y.Z`, then
  `git push github main vX.Y.Z`. A plain `git push github` only sends `main`
  (`remote.github.push`); never push `--tags` there. Publishing to `github`
  is the user's call, so ask first.
- GitHub Actions run on the `github` remote: `test.yml` runs the tests and
  clippy on Linux, on x86_64 and arm64, at each push to `main`, so push `main` there and see it
  pass before tagging a release. `gh workflow run package.yml --ref vX.Y.Z`
  builds a `.deb` and an `.rpm` for x86_64 and for arm64
  (`tools/build-deb.sh`, `tools/build-rpm.sh`), installs each on every
  system it's for (`tools/check-package.sh`), and keeps them with the run.
  Run for a tag, it then creates that tag's GitHub release, with the
  version's CHANGELOG.md section as its notes and the packages and
  `SHA256SUMS` attached; it refuses if the release already exists, since a
  published package is never replaced. That publishes, so it's the user's
  call too. On a branch it publishes nothing.
- Urgent fixes between releases go on `main` directly and get a patch tag,
  published the same way.
- Every commit ends up public, so commit messages never mention issue
  numbers (GitHub would link `#N` to its own issues) or anything else
  private. After pushing, close each private issue and comment the commit
  hash on it.
