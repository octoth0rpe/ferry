//! Config file loading and the resolved runtime configuration.
//!
//! The effective configuration is built from an optional TOML file plus
//! command-line arguments. CLI flags override file values; CLI mappings are
//! added to the file's `[[proxy]]` entries.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use toml::Spanned;

use crate::cli::Cli;
use crate::compress::{self, Encoding};
use crate::host;
use crate::mapping::{self, Mapping, Upstream};
use crate::rotate::Interval;

/// A certificate chain and its private key, both PEM files.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertKey {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    /// Certificate for listeners without their own; `None` means ferry's
    /// local CA.
    pub cert_key: Option<CertKey>,
    pub listeners: Vec<Listener>,
    pub access_log: AccessLog,
    pub error_log: ErrorLog,
    pub log_format: LogFormat,
    pub quiet: bool,
    /// Default request body limit in bytes; `None` means unlimited.
    pub max_body: Option<u64>,
    pub redirect: bool,
    /// Where to write the process id, if anywhere.
    pub pid_file: Option<PathBuf>,
    /// Where to redirect requests for hosts no listener names, by wildcard:
    /// `*.example.com` to a URL. Other hosts get 421.
    pub unknown_hosts: BTreeMap<String, String>,
    pub advanced: Advanced,
    /// Absolute path of the config file, if one was used.
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Listener {
    pub mapping: Mapping,
    /// Overrides [`Config::cert_key`] for this listener.
    pub cert_key: Option<CertKey>,
    /// Overrides [`Config::max_body`] for this listener.
    pub max_body: Option<u64>,
    /// The host names this listener serves, in [`host::parse`]'s normal
    /// form. Empty means every host; several listeners can share a port
    /// only when each names its own.
    pub hosts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccessLog {
    Stdout,
    Off,
    File(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorLog {
    Stderr,
    File(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    Common,
    #[default]
    Combined,
    Json,
}

/// Settings almost nobody needs to change. Config file only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advanced {
    /// Time allowed to connect to an upstream.
    pub connect_timeout: Duration,
    /// Time allowed for a client's TLS handshake and first request.
    pub handshake_timeout: Duration,
    /// How long a connection is kept with no requests, and how long a
    /// request may go with nothing moving.
    pub idle_timeout: Duration,
    /// How long in-flight requests get to finish on shutdown.
    pub shutdown_grace: Duration,
    /// The most connections open at once, to clients and upstreams
    /// together. `None` works it out from the open-file limit.
    pub max_connections: Option<usize>,
    /// Show QR codes in the banner for phones: the local CA, and each app.
    pub qr_code: bool,
    /// Give a new local CA name constraints, so it can only vouch for local
    /// names and private addresses.
    pub ca_name_constraints: bool,
    /// The encodings responses may be compressed with, most preferred
    /// first. Empty turns compression off.
    pub compression: Vec<Encoding>,
    /// How often log files are rotated; `None` leaves them alone (for
    /// logrotate, say).
    pub rotate_logs: Option<Interval>,
    /// How many compressed rotated files of each log are kept.
    pub keep_logs: usize,
    /// The `Strict-Transport-Security` value for routes served with your
    /// own certificate behind an `80/443` pair; `None` sends none.
    pub hsts: Option<String>,
    /// Where the HTTP side of an `80/443` pair serves ACME challenges from.
    pub acme_webroot: AcmeWebroot,
}

/// The directory certbot's `--webroot` mode writes challenge files under,
/// as `.well-known/acme-challenge/<token>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcmeWebroot {
    /// `acme` in ferry's data directory, beside the local CA.
    Default,
    Dir(PathBuf),
    Off,
}

/// The `Strict-Transport-Security` value ferry sends by default: a year,
/// this host only. Including subdomains or preloading commits more than
/// ferry can know about, so that's left to the user.
pub const DEFAULT_HSTS: &str = "max-age=31536000";

impl Default for Advanced {
    fn default() -> Self {
        Advanced {
            connect_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(90),
            shutdown_grace: Duration::from_secs(10),
            max_connections: None,
            qr_code: true,
            ca_name_constraints: true,
            compression: compress::ENCODINGS.to_vec(),
            rotate_logs: None,
            keep_logs: 14,
            hsts: Some(DEFAULT_HSTS.into()),
            acme_webroot: AcmeWebroot::Default,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            cert_key: None,
            listeners: Vec::new(),
            access_log: AccessLog::Stdout,
            error_log: ErrorLog::Stderr,
            log_format: LogFormat::default(),
            quiet: false,
            max_body: None,
            redirect: true,
            pid_file: None,
            unknown_hosts: BTreeMap::new(),
            advanced: Advanced::default(),
            config_path: None,
        }
    }
}

impl Listener {
    /// The certificate this listener serves; `None` means ferry's local CA.
    pub fn cert_key<'a>(&'a self, config: &'a Config) -> Option<&'a CertKey> {
        self.cert_key.as_ref().or(config.cert_key.as_ref())
    }

    pub fn max_body(&self, config: &Config) -> Option<u64> {
        self.max_body.or(config.max_body)
    }

    /// The listener as people read it in errors and logs:
    /// `80/443 -> 127.0.0.1:8900`, plus ` for` its hosts if it names any.
    pub fn describe(&self) -> String {
        let m = &self.mapping;
        let mut s = format!("{} -> {}", m.listen_display(), m.upstream);
        if !self.hosts.is_empty() {
            s += &format!(" for {}", self.hosts.join(", "));
        }
        s
    }
}

impl Config {
    /// Builds the effective configuration from the command line and, with
    /// `-c`, the config file. Returns every problem found, not just the first.
    #[cfg(test)]
    pub fn load(cli: &Cli) -> Result<Config, Vec<String>> {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        Config::load_in(cli, &cwd)
    }

    /// Like [`Config::load`], resolving relative command-line paths against
    /// `cwd` rather than the current directory (which a daemon changes).
    pub fn load_in(cli: &Cli, cwd: &Path) -> Result<Config, Vec<String>> {
        let positionals = cli.positionals().map_err(|e| vec![e])?;
        let mut config = match &cli.config {
            Some(path) => load_file(&cwd.join(path))?,
            None => Config::default(),
        };
        let mut errors = Vec::new();

        if let Some(ck) = positionals.cert_key {
            config.cert_key = Some(CertKey {
                cert: absolute(&cwd.join(&ck.cert)),
                key: absolute(&cwd.join(&ck.key)),
            });
        }
        for mut mapping in positionals.mappings {
            if let Upstream::Unix(path) = &mut mapping.upstream {
                *path = absolute(&cwd.join(&path));
            }
            config.listeners.push(Listener {
                mapping,
                cert_key: None,
                max_body: None,
                hosts: Vec::new(),
            });
        }
        if let Some(s) = &cli.access_log {
            config.access_log = AccessLog::parse(s, cwd);
        }
        if let Some(s) = &cli.error_log {
            match ErrorLog::parse(s, cwd) {
                Ok(log) => config.error_log = log,
                Err(e) => errors.push(e),
            }
        }
        if let Some(format) = cli.log_format {
            config.log_format = format;
        }
        if let Some(s) = &cli.max_body {
            match parse_size(s) {
                Ok(n) => config.max_body = Some(n),
                Err(e) => errors.push(format!("--max-body: {e}")),
            }
        }
        if let Some(p) = &cli.pid_file {
            config.pid_file = Some(absolute(&cwd.join(p)));
        }
        config.quiet = cli.quiet;
        if cli.no_redirect {
            config.redirect = false;
        }

        for (i, a) in config.listeners.iter().enumerate() {
            if let Some(e) = config.listeners[..i]
                .iter()
                .find_map(|b| sharing_problem(&config, b, a))
            {
                errors.push(e);
            }
        }
        if config.listeners.is_empty() && errors.is_empty() {
            errors.push(match &cli.config {
                Some(_) => {
                    "nothing to proxy; add a [[proxy]] section or a mapping like 6005:6006".into()
                }
                None => "nothing to proxy; give at least one mapping, e.g. 6005:6006".into(),
            });
        }

        if errors.is_empty() {
            Ok(config)
        } else {
            Err(errors)
        }
    }
}

/// Why two listeners can't both listen where they do, if they can't.
/// Listeners share a port only when each names its hosts, with the same
/// `listen`, the same certificate, and no host in common.
fn sharing_problem(config: &Config, a: &Listener, b: &Listener) -> Option<String> {
    let port = a.mapping.conflict(&b.mapping)?;
    let both = format!("`{}` and `{}`", a.describe(), b.describe());
    if a.hosts.is_empty() || b.hosts.is_empty() {
        let hint = match config.config_path {
            Some(_) => {
                "; to share a port, name the hosts each entry serves in the config file, \
                 e.g. hosts = [\"example.com\"]"
            }
            None => "",
        };
        return Some(format!("{both} both listen on port {port}{hint}"));
    }
    let (am, bm) = (&a.mapping, &b.mapping);
    if (am.bind, am.port, am.redirect_from) != (bm.bind, bm.port, bm.redirect_from) {
        return Some(format!(
            "{both} share port {port}, so they need the same `listen`; write `{}` for both",
            am.listen_display()
        ));
    }
    if a.cert_key(config) != b.cert_key(config) {
        return Some(format!(
            "{both} share port {port}, so they need the same certificate; ferry serves one \
             certificate per port, so use one that has every name on it"
        ));
    }
    let host = a.hosts.iter().find(|h| b.hosts.contains(h))?;
    Some(format!(
        "{both} both serve `{host}` on port {port}; list it in only one of them"
    ))
}

impl AccessLog {
    fn parse(s: &str, base: &Path) -> AccessLog {
        match s {
            "-" | "stdout" => AccessLog::Stdout,
            "off" => AccessLog::Off,
            path => AccessLog::File(absolute(&base.join(path))),
        }
    }
}

impl ErrorLog {
    fn parse(s: &str, base: &Path) -> Result<ErrorLog, String> {
        match s {
            "-" | "stderr" => Ok(ErrorLog::Stderr),
            "off" => Err("the error log can't be turned off".into()),
            path => Ok(ErrorLog::File(absolute(&base.join(path)))),
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LogFormat::Common => "common",
            LogFormat::Combined => "combined",
            LogFormat::Json => "json",
        })
    }
}

impl Config {
    /// The configuration as a TOML config file that loads back to the same
    /// thing (`ferry --print-config ... > ferry.toml`). Advanced settings
    /// are only included where they differ from the defaults.
    pub fn to_toml(&self) -> String {
        let path = |p: &Path| p.display().to_string();
        let (cert, key) = cert_key_out(self.cert_key.as_ref());
        let defaults = Advanced::default();
        let changed = |v: Duration, d: Duration| (v != d).then(|| format_duration(v));
        let advanced = OutAdvanced {
            connect_timeout: changed(self.advanced.connect_timeout, defaults.connect_timeout),
            handshake_timeout: changed(self.advanced.handshake_timeout, defaults.handshake_timeout),
            idle_timeout: changed(self.advanced.idle_timeout, defaults.idle_timeout),
            shutdown_grace: changed(self.advanced.shutdown_grace, defaults.shutdown_grace),
            max_connections: self.advanced.max_connections,
            qr_code: (self.advanced.qr_code != defaults.qr_code).then_some(self.advanced.qr_code),
            ca_name_constraints: (self.advanced.ca_name_constraints
                != defaults.ca_name_constraints)
                .then_some(self.advanced.ca_name_constraints),
            compression: (self.advanced.compression != defaults.compression).then(|| {
                let names = self.advanced.compression.iter().map(|e| e.token().into());
                names.collect()
            }),
            rotate_logs: self.advanced.rotate_logs.map(|i| i.to_string()),
            keep_logs: (self.advanced.keep_logs != defaults.keep_logs)
                .then_some(self.advanced.keep_logs),
            hsts: (self.advanced.hsts != defaults.hsts).then(|| match &self.advanced.hsts {
                Some(value) => toml::Value::String(value.clone()),
                None => toml::Value::Boolean(false),
            }),
            acme_webroot: match &self.advanced.acme_webroot {
                AcmeWebroot::Default => None,
                AcmeWebroot::Dir(dir) => Some(toml::Value::String(path(dir))),
                AcmeWebroot::Off => Some(toml::Value::Boolean(false)),
            },
        };
        let out = OutConfig {
            cert,
            key,
            access_log: match &self.access_log {
                AccessLog::Stdout => "-".into(),
                AccessLog::Off => "off".into(),
                AccessLog::File(p) => path(p),
            },
            error_log: match &self.error_log {
                ErrorLog::Stderr => "-".into(),
                ErrorLog::File(p) => path(p),
            },
            log_format: self.log_format.to_string(),
            max_body: self.max_body.map(format_size),
            redirect: self.redirect,
            pid_file: self.pid_file.as_deref().map(path),
            unknown_hosts: self.unknown_hosts.clone(),
            proxy: self
                .listeners
                .iter()
                .map(|l| {
                    let (cert, key) = cert_key_out(l.cert_key.as_ref());
                    let m = &l.mapping;
                    OutProxy {
                        hosts: l.hosts.clone(),
                        listen: match (m.bind, m.redirect_from) {
                            (None, None) => toml::Value::Integer(m.port.into()),
                            _ => toml::Value::String(m.listen_display()),
                        },
                        upstream: match &m.upstream {
                            Upstream::Tcp { host, port }
                                if host == mapping::DEFAULT_UPSTREAM_HOST =>
                            {
                                toml::Value::Integer((*port).into())
                            }
                            Upstream::Tcp { host, port } if host.contains(':') => {
                                toml::Value::String(format!("[{host}]:{port}"))
                            }
                            Upstream::Tcp { host, port } => {
                                toml::Value::String(format!("{host}:{port}"))
                            }
                            Upstream::Unix(p) => toml::Value::String(path(p)),
                        },
                        cert,
                        key,
                        max_body: l.max_body.map(format_size),
                    }
                })
                .collect(),
            advanced: (advanced != OutAdvanced::default()).then_some(advanced),
        };
        toml::to_string(&out).expect("config serializes to TOML")
    }
}

fn cert_key_out(ck: Option<&CertKey>) -> (Option<String>, Option<String>) {
    match ck {
        Some(ck) => (
            Some(ck.cert.display().to_string()),
            Some(ck.key.display().to_string()),
        ),
        None => (None, None),
    }
}

#[derive(Serialize)]
struct OutConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    access_log: String,
    error_log: String,
    log_format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_body: Option<String>,
    redirect: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pid_file: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    unknown_hosts: BTreeMap<String, String>,
    proxy: Vec<OutProxy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    advanced: Option<OutAdvanced>,
}

#[derive(Serialize)]
struct OutProxy {
    listen: toml::Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hosts: Vec<String>,
    upstream: toml::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_body: Option<String>,
}

#[derive(Serialize, Default, PartialEq)]
struct OutAdvanced {
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handshake_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_timeout: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shutdown_grace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_connections: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    qr_code: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_name_constraints: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compression: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rotate_logs: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keep_logs: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hsts: Option<toml::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_webroot: Option<toml::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    cert: Option<String>,
    key: Option<String>,
    access_log: Option<String>,
    error_log: Option<String>,
    log_format: Option<LogFormat>,
    max_body: Option<Spanned<toml::Value>>,
    redirect: Option<bool>,
    pid_file: Option<String>,
    unknown_hosts: Option<Spanned<BTreeMap<Spanned<String>, toml::Value>>>,
    #[serde(default)]
    proxy: Vec<Spanned<FileProxy>>,
    #[serde(default)]
    advanced: FileAdvanced,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileProxy {
    listen: Spanned<toml::Value>,
    upstream: Spanned<toml::Value>,
    cert: Option<String>,
    key: Option<String>,
    max_body: Option<Spanned<toml::Value>>,
    hosts: Option<Spanned<toml::Value>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileAdvanced {
    connect_timeout: Option<Spanned<toml::Value>>,
    handshake_timeout: Option<Spanned<toml::Value>>,
    idle_timeout: Option<Spanned<toml::Value>>,
    shutdown_grace: Option<Spanned<toml::Value>>,
    max_connections: Option<Spanned<toml::Value>>,
    qr_code: Option<bool>,
    ca_name_constraints: Option<bool>,
    compression: Option<Spanned<toml::Value>>,
    rotate_logs: Option<Spanned<toml::Value>>,
    keep_logs: Option<Spanned<toml::Value>>,
    hsts: Option<Spanned<toml::Value>>,
    acme_webroot: Option<Spanned<toml::Value>>,
}

/// Reads and validates a config file. Relative paths inside it are resolved
/// against the file's directory.
fn load_file(path: &Path) -> Result<Config, Vec<String>> {
    let path = absolute(path);
    let name = path.display().to_string();
    let text = std::fs::read_to_string(&path).map_err(|e| vec![format!("{name}: {e}")])?;
    let file: FileConfig =
        toml::from_str(&text).map_err(|e| vec![format!("{name}: {}", e.to_string().trim_end())])?;
    let base = path.parent().unwrap_or(Path::new("/")).to_path_buf();

    let mut errors = Vec::new();
    let at = |span: std::ops::Range<usize>| format!("{name}:{}", line_of(&text, span.start));
    let mut config = Config {
        config_path: Some(path.clone()),
        ..Config::default()
    };

    config.cert_key = match cert_key(file.cert, file.key, &base) {
        Ok(ck) => ck,
        Err(e) => {
            errors.push(format!("{name}: {e}"));
            None
        }
    };
    if let Some(s) = file.access_log {
        config.access_log = AccessLog::parse(&s, &base);
    }
    if let Some(s) = file.error_log {
        match ErrorLog::parse(&s, &base) {
            Ok(log) => config.error_log = log,
            Err(e) => errors.push(format!("{name}: error_log: {e}")),
        }
    }
    if let Some(format) = file.log_format {
        config.log_format = format;
    }
    if let Some(v) = file.max_body {
        match value_str(v.get_ref()).and_then(|s| parse_size(&s)) {
            Ok(n) => config.max_body = Some(n),
            Err(e) => errors.push(format!("{}: max_body: {e}", at(v.span()))),
        }
    }
    if let Some(redirect) = file.redirect {
        config.redirect = redirect;
    }
    if let Some(p) = file.pid_file {
        config.pid_file = Some(absolute(&base.join(p)));
    }

    for entry in file.proxy {
        let span = entry.span();
        let proxy = entry.into_inner();
        let listen = value_str(proxy.listen.get_ref()).and_then(|s| mapping::parse_listen(&s));
        let upstream =
            value_str(proxy.upstream.get_ref()).and_then(|s| mapping::parse_upstream(&s));
        let mapping::Listen {
            bind,
            port,
            redirect_from,
        } = match listen {
            Ok(l) => l,
            Err(e) => {
                errors.push(format!("{}: listen: {e}", at(proxy.listen.span())));
                continue;
            }
        };
        let mut upstream = match upstream {
            Ok(u) => u,
            Err(e) => {
                errors.push(format!("{}: upstream: {e}", at(proxy.upstream.span())));
                continue;
            }
        };
        if let Upstream::Unix(p) = &mut upstream {
            *p = absolute(&base.join(&p));
        }
        let cert_key = cert_key(proxy.cert, proxy.key, &base)
            .map_err(|e| errors.push(format!("{}: {e}", at(span.clone()))))
            .ok()
            .flatten();
        let max_body = match proxy.max_body {
            Some(v) => match value_str(v.get_ref()).and_then(|s| parse_size(&s)) {
                Ok(n) => Some(n),
                Err(e) => {
                    errors.push(format!("{}: max_body: {e}", at(v.span())));
                    None
                }
            },
            None => None,
        };
        let hosts = match proxy.hosts {
            Some(v) => match parse_hosts(v.get_ref()) {
                Ok(hosts) => hosts,
                Err(e) => {
                    errors.push(format!("{}: hosts: {e}", at(v.span())));
                    continue;
                }
            },
            None => Vec::new(),
        };
        config.listeners.push(Listener {
            mapping: Mapping {
                bind,
                port,
                redirect_from,
                upstream,
            },
            cert_key,
            max_body,
            hosts,
        });
    }

    if let Some(table) = file.unknown_hosts {
        let span = table.span();
        for (pattern, url) in table.into_inner() {
            match parse_unknown_host(pattern.get_ref(), &url) {
                Ok((name, _)) if config.unknown_hosts.contains_key(&name) => errors.push(format!(
                    "{}: unknown_hosts: `{name}` is listed twice",
                    at(pattern.span())
                )),
                Ok((name, url)) => {
                    config.unknown_hosts.insert(name, url);
                }
                Err(e) => errors.push(format!("{}: unknown_hosts: {e}", at(pattern.span()))),
            }
        }
        if errors.is_empty() && config.listeners.iter().all(|l| l.hosts.is_empty()) {
            errors.push(format!(
                "{}: unknown_hosts: has nothing to redirect, because no [[proxy]] entry names \
                 its hosts, so every host is served; add `hosts` to an entry",
                at(span)
            ));
        }
    }

    let adv = file.advanced;
    let defaults = Advanced::default();
    let max_connections = adv.max_connections.and_then(|v| match v.get_ref() {
        toml::Value::Integer(n) if *n > 0 => usize::try_from(*n).ok(),
        _ => {
            errors.push(format!(
                "{}: max_connections: expected a whole number above 0, like 10000",
                at(v.span())
            ));
            None
        }
    });
    let compression = match adv.compression {
        None => defaults.compression,
        Some(v) => parse_compression(v.get_ref()).unwrap_or_else(|e| {
            errors.push(format!("{}: compression: {e}", at(v.span())));
            defaults.compression
        }),
    };
    let rotate_logs = adv.rotate_logs.as_ref().and_then(|v| {
        let parsed = match v.get_ref() {
            toml::Value::String(s) => Interval::parse(s),
            _ => Err("expected a string, like \"1d\" or \"6h\"".into()),
        };
        parsed
            .map_err(|e| errors.push(format!("{}: rotate_logs: {e}", at(v.span()))))
            .ok()
    });
    let keep_logs = match &adv.keep_logs {
        None => defaults.keep_logs,
        Some(v) => match v.get_ref() {
            toml::Value::Integer(n) if *n > 0 => {
                if adv.rotate_logs.is_none() {
                    errors.push(format!(
                        "{}: keep_logs: has nothing to keep without rotate_logs; add rotate_logs = \"1d\" to rotate daily",
                        at(v.span())
                    ));
                }
                usize::try_from(*n).unwrap_or(usize::MAX)
            }
            _ => {
                errors.push(format!(
                    "{}: keep_logs: expected a whole number above 0, like 14",
                    at(v.span())
                ));
                defaults.keep_logs
            }
        },
    };
    let hsts = match &adv.hsts {
        None => defaults.hsts,
        Some(v) => match parse_hsts(v.get_ref()) {
            Ok(hsts) => hsts,
            Err(e) => {
                errors.push(format!("{}: hsts: {e}", at(v.span())));
                defaults.hsts
            }
        },
    };
    let acme_webroot = match &adv.acme_webroot {
        None => defaults.acme_webroot,
        Some(v) => parse_acme_webroot(v.get_ref(), &base).unwrap_or_else(|e| {
            errors.push(format!("{}: acme_webroot: {e}", at(v.span())));
            defaults.acme_webroot
        }),
    };
    let mut duration = |v: Option<Spanned<toml::Value>>, key: &str, default: Duration| match v {
        None => default,
        Some(v) => match value_str(v.get_ref()).and_then(|s| parse_duration(&s)) {
            Ok(d) => d,
            Err(e) => {
                errors.push(format!("{}: {key}: {e}", at(v.span())));
                default
            }
        },
    };
    config.advanced = Advanced {
        connect_timeout: duration(
            adv.connect_timeout,
            "connect_timeout",
            defaults.connect_timeout,
        ),
        handshake_timeout: duration(
            adv.handshake_timeout,
            "handshake_timeout",
            defaults.handshake_timeout,
        ),
        idle_timeout: duration(adv.idle_timeout, "idle_timeout", defaults.idle_timeout),
        shutdown_grace: duration(
            adv.shutdown_grace,
            "shutdown_grace",
            defaults.shutdown_grace,
        ),
        max_connections,
        qr_code: adv.qr_code.unwrap_or(defaults.qr_code),
        ca_name_constraints: adv
            .ca_name_constraints
            .unwrap_or(defaults.ca_name_constraints),
        compression,
        rotate_logs,
        keep_logs,
        hsts,
        acme_webroot,
    };

    if errors.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

fn cert_key(
    cert: Option<String>,
    key: Option<String>,
    base: &Path,
) -> Result<Option<CertKey>, String> {
    match (cert, key) {
        (Some(cert), Some(key)) => Ok(Some(CertKey {
            cert: absolute(&base.join(cert)),
            key: absolute(&base.join(key)),
        })),
        (None, None) => Ok(None),
        (Some(_), None) => Err("`cert` is set but `key` is missing".into()),
        (None, Some(_)) => Err("`key` is set but `cert` is missing".into()),
    }
}

/// A list of encoding names, such as `["br", "gzip"]`, most preferred first.
fn parse_compression(v: &toml::Value) -> Result<Vec<Encoding>, String> {
    let expected = || {
        let names: Vec<String> = compress::ENCODINGS
            .iter()
            .map(|e| format!("\"{}\"", e.token()))
            .collect();
        format!(
            "expected a list of {}, like [{}], or [] to turn compression off",
            names.join(" and "),
            names.join(", ")
        )
    };
    let toml::Value::Array(items) = v else {
        return Err(expected());
    };
    let mut encodings = Vec::new();
    for item in items {
        let name = item.as_str().ok_or_else(expected)?;
        let encoding = Encoding::from_token(name)
            .ok_or_else(|| format!("unknown encoding \"{name}\"; {}", expected()))?;
        if !encodings.contains(&encoding) {
            encodings.push(encoding);
        }
    }
    Ok(encodings)
}

/// `false`, or a `Strict-Transport-Security` value with one `max-age`.
fn parse_hsts(v: &toml::Value) -> Result<Option<String>, String> {
    const EXAMPLE: &str = "\"max-age=31536000; includeSubDomains\"";
    let s = match v {
        toml::Value::Boolean(false) => return Ok(None),
        toml::Value::Boolean(true) => {
            return Err(format!(
                "ferry already sends HSTS where it's safe to, so `true` changes nothing; \
                 remove the line, or set the header value, like {EXAMPLE}"
            ));
        }
        toml::Value::String(s) => s.trim(),
        other => {
            return Err(format!(
                "expected false or a header value, like {EXAMPLE}; got {}",
                other.type_str()
            ));
        }
    };
    if http::HeaderValue::from_str(s).is_err() {
        return Err(format!(
            "\"{s}\" can't be sent as a header; use e.g. {EXAMPLE}"
        ));
    }
    let max_ages: Vec<&str> = s
        .split(';')
        .filter_map(|d| {
            let (name, value) = d.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("max-age")
                .then_some(value.trim())
        })
        .collect();
    match max_ages[..] {
        [age] if !age.is_empty() && age.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(Some(s.to_string()))
        }
        [age] => Err(format!(
            "max-age must be a whole number of seconds, not \"{age}\"; use e.g. {EXAMPLE}"
        )),
        [] => Err(format!(
            "\"{s}\" has no max-age, which browsers need; add one, as in {EXAMPLE}"
        )),
        _ => Err(format!(
            "\"{s}\" has more than one max-age, so browsers would ignore it; keep one, as in {EXAMPLE}"
        )),
    }
}

/// `false`, or a directory, relative to the config file's.
fn parse_acme_webroot(v: &toml::Value, base: &Path) -> Result<AcmeWebroot, String> {
    const EXAMPLE: &str = "\"/var/lib/ferry/acme\"";
    match v {
        toml::Value::Boolean(false) => Ok(AcmeWebroot::Off),
        toml::Value::Boolean(true) => Err(format!(
            "ferry already serves ACME challenges on every HTTP/HTTPS pair, so `true` \
             changes nothing; remove the line, or set the directory, like {EXAMPLE}"
        )),
        toml::Value::String(s) if s.trim().is_empty() => Err(format!(
            "expected a directory, like {EXAMPLE}, or false to turn it off"
        )),
        toml::Value::String(s) => Ok(AcmeWebroot::Dir(absolute(&base.join(s)))),
        other => Err(format!(
            "expected false or a directory, like {EXAMPLE}; got {}",
            other.type_str()
        )),
    }
}

/// Accepts a TOML integer or string and returns it as a string.
/// A `hosts` list: at least one name, each in normal form, none twice.
fn parse_hosts(v: &toml::Value) -> Result<Vec<String>, String> {
    const EXAMPLE: &str = "e.g. hosts = [\"example.com\", \"www.example.com\"]";
    let toml::Value::Array(items) = v else {
        return Err(format!("expected a list of host names, {EXAMPLE}"));
    };
    if items.is_empty() {
        return Err(format!(
            "the list is empty; name at least one host, {EXAMPLE}, or leave `hosts` out \
             to serve every host"
        ));
    }
    let mut hosts: Vec<String> = Vec::new();
    for item in items {
        let toml::Value::String(name) = item else {
            return Err(format!(
                "expected host names in quotes, got {}; {EXAMPLE}",
                item.type_str()
            ));
        };
        let name = host::parse(name)?;
        if hosts.contains(&name) {
            return Err(format!("`{name}` is listed twice"));
        }
        hosts.push(name);
    }
    Ok(hosts)
}

/// An `unknown_hosts` entry: a wildcard in normal form, and the URL to
/// redirect to.
fn parse_unknown_host(pattern: &str, url: &toml::Value) -> Result<(String, String), String> {
    const EXAMPLE: &str = "e.g. \"*.example.com\" = \"https://www.example.com/\"";
    let parent = pattern.strip_prefix("*.").ok_or_else(|| {
        format!("`{pattern}`: expected a wildcard for a domain's subdomains, {EXAMPLE}")
    })?;
    let parent = host::parse(parent)?;
    if parent.parse::<std::net::IpAddr>().is_ok() {
        return Err(format!(
            "`{pattern}`: an IP address has no subdomains; name a domain, {EXAMPLE}"
        ));
    }
    let toml::Value::String(url) = url else {
        return Err(format!(
            "`{pattern}`: expected a URL in quotes, got {}; {EXAMPLE}",
            url.type_str()
        ));
    };
    // It's sent as a header, so ASCII only, which `Uri` alone doesn't insist on.
    let valid = url.is_ascii()
        && url.parse::<http::Uri>().is_ok_and(|u| {
            matches!(u.scheme_str(), Some("https" | "http"))
                && u.authority()
                    .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))
        });
    if !valid {
        return Err(format!(
            "`{pattern}`: `{url}` isn't a full URL to redirect to; {EXAMPLE}"
        ));
    }
    Ok((format!("*.{parent}"), url.clone()))
}

fn value_str(v: &toml::Value) -> Result<String, String> {
    match v {
        toml::Value::Integer(n) => Ok(n.to_string()),
        toml::Value::String(s) => Ok(s.clone()),
        other => Err(format!(
            "expected a number or a string, got {}",
            other.type_str()
        )),
    }
}

fn line_of(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())].matches('\n').count() + 1
}

/// Makes a path absolute without touching the filesystem.
pub fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Parses a byte size: `1048576`, `512K`, `10M`, `1G` (binary multiples;
/// a trailing `B` and lowercase are accepted).
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let t = t.strip_suffix(['b', 'B']).unwrap_or(t);
    let (digits, mult) = match t.chars().last() {
        Some('k' | 'K') => (&t[..t.len() - 1], 1u64 << 10),
        Some('m' | 'M') => (&t[..t.len() - 1], 1 << 20),
        Some('g' | 'G') => (&t[..t.len() - 1], 1 << 30),
        _ => (t, 1),
    };
    digits
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("`{s}` is not a size; use e.g. 512K, 10M or 1G"))
}

/// Parses a duration: `250ms`, `5s`, `2m`, `1h`, or a bare number of seconds.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let t = s.trim();
    let err = || format!("`{s}` is not a duration; use e.g. 500ms, 5s, 2m or 1h");
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let n: u64 = t[..split].parse().map_err(|_| err())?;
    let secs = |mult: u64| n.checked_mul(mult).map(Duration::from_secs);
    let d = match t[split..].trim() {
        "ms" => Some(Duration::from_millis(n)),
        "" | "s" => Some(Duration::from_secs(n)),
        "m" => secs(60),
        "h" => secs(3600),
        _ => return Err(err()),
    };
    d.ok_or_else(|| format!("`{s}` is too long"))
}

/// Formats a duration the way [`parse_duration`] reads it.
pub fn format_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if !ms.is_multiple_of(1000) {
        format!("{ms}ms")
    } else if ms.is_multiple_of(3_600_000) && ms > 0 {
        format!("{}h", ms / 3_600_000)
    } else if ms.is_multiple_of(60_000) && ms > 0 {
        format!("{}m", ms / 60_000)
    } else {
        format!("{}s", ms / 1000)
    }
}

/// Formats a byte size the way [`parse_size`] reads it.
pub fn format_size(n: u64) -> String {
    for (suffix, mult) in [("G", 1u64 << 30), ("M", 1 << 20), ("K", 1 << 10)] {
        if n.is_multiple_of(mult) {
            return format!("{}{suffix}", n / mult);
        }
    }
    n.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::io::Write;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> TempDir {
            let dir = std::env::temp_dir().join(format!(
                "ferry-test-{}-{}",
                std::process::id(),
                crate::proxy::random_id(12)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn file(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::File::create(&path)
                .unwrap()
                .write_all(contents.as_bytes())
                .unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn load(args: &[&str]) -> Result<Config, Vec<String>> {
        let argv = std::iter::once("ferry").chain(args.iter().copied());
        Config::load(&Cli::try_parse_from(argv).unwrap())
    }

    fn load_toml(toml: &str, extra: &[&str]) -> (TempDir, Result<Config, Vec<String>>) {
        let dir = TempDir::new();
        let path = dir.file("ferry.toml", toml);
        let mut args = vec!["-c", path.to_str().unwrap()];
        args.extend_from_slice(extra);
        let result = load(&args);
        (dir, result)
    }

    #[test]
    fn cli_only() {
        let c = load(&["6005:6006"]).unwrap();
        assert_eq!(c.listeners.len(), 1);
        assert_eq!(c.cert_key, None);
        assert!(c.redirect);
        assert_eq!(c.access_log, AccessLog::Stdout);
        assert_eq!(c.log_format, LogFormat::Combined);
    }

    #[test]
    fn cli_paths_are_absolute() {
        let c = load(&["cert.pem", "key.pem", "6005:./app.sock"]).unwrap();
        let ck = c.cert_key.unwrap();
        assert!(ck.cert.is_absolute() && ck.key.is_absolute());
        match &c.listeners[0].mapping.upstream {
            Upstream::Unix(p) => assert!(p.is_absolute() && p.ends_with("app.sock")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cli_paths_resolve_against_given_dir() {
        let cli = Cli::try_parse_from(["ferry", "c.pem", "k.pem", "6005:./a.sock"]).unwrap();
        let c = Config::load_in(&cli, Path::new("/srv/app")).unwrap();
        assert_eq!(c.cert_key.unwrap().cert, PathBuf::from("/srv/app/c.pem"));
        assert_eq!(
            c.listeners[0].mapping.upstream,
            Upstream::Unix("/srv/app/a.sock".into())
        );
    }

    #[test]
    fn full_file() {
        let (dir, c) = load_toml(
            r#"
cert = "certs/cert.pem"
key = "certs/key.pem"
max_body = "10M"
access_log = "logs/access.log"
error_log = "-"
log_format = "json"
redirect = false
pid_file = "run/ferry.pid"

[[proxy]]
listen = 6005
upstream = 6006

[[proxy]]
listen = "127.0.0.1:7001"
upstream = "10.0.0.5:6006"
max_body = 1024

[[proxy]]
listen = 8443
upstream = "./app.sock"
cert = "other.pem"
key = "other.key"

[advanced]
connect_timeout = "2s"
idle_timeout = 30
"#,
            &[],
        );
        let c = c.unwrap();
        let base = &dir.0;
        assert_eq!(
            c.cert_key.as_ref().unwrap().cert,
            base.join("certs/cert.pem")
        );
        assert_eq!(c.max_body, Some(10 << 20));
        assert_eq!(c.access_log, AccessLog::File(base.join("logs/access.log")));
        assert_eq!(c.error_log, ErrorLog::Stderr);
        assert_eq!(c.log_format, LogFormat::Json);
        assert!(!c.redirect);
        assert_eq!(c.pid_file, Some(base.join("run/ferry.pid")));
        assert_eq!(c.listeners.len(), 3);
        assert_eq!(c.listeners[0].mapping.port, 6005);
        assert_eq!(
            c.listeners[1].mapping.upstream,
            Upstream::Tcp {
                host: "10.0.0.5".into(),
                port: 6006
            }
        );
        assert_eq!(c.listeners[1].max_body(&c), Some(1024));
        assert_eq!(c.listeners[0].max_body(&c), Some(10 << 20));
        assert_eq!(
            c.listeners[2].mapping.upstream,
            Upstream::Unix(base.join("app.sock"))
        );
        assert_eq!(
            c.listeners[2].cert_key(&c).unwrap().cert,
            base.join("other.pem")
        );
        assert_eq!(c.advanced.connect_timeout, Duration::from_secs(2));
        assert_eq!(c.advanced.idle_timeout, Duration::from_secs(30));
        assert_eq!(c.advanced.handshake_timeout, Duration::from_secs(15));
        assert!(c.advanced.qr_code && c.advanced.ca_name_constraints);
    }

    #[test]
    fn errors_have_line_numbers_and_are_all_reported() {
        let (_dir, r) = load_toml(
            "[[proxy]]\nlisten = 6005\nupstream = 99999\n\n[[proxy]]\nlisten = \"localhost:1\"\nupstream = 2\n",
            &[],
        );
        let errors = r.unwrap_err();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(
            errors[0].ends_with(":3: upstream: port `99999` is out of range (1-65535)"),
            "{}",
            errors[0]
        );
        assert!(
            errors[1].contains(":6: listen: listen address `localhost` must be an IP address"),
            "{}",
            errors[1]
        );
    }

    #[test]
    fn compression_setting() {
        let section = |value: &str| {
            format!("[[proxy]]\nlisten = 1\nupstream = 2\n[advanced]\ncompression = {value}\n")
        };
        let gzip = vec![Encoding::Gzip];
        let (_dir, c) = load_toml(&section(r#"["gzip", "gzip"]"#), &[]);
        assert_eq!(c.unwrap().advanced.compression, gzip);
        let (_dir, c) = load_toml(&section("[]"), &[]);
        assert_eq!(c.unwrap().advanced.compression, []);
        let c = load(&["1:2"]).unwrap();
        assert_eq!(c.advanced.compression, [Encoding::Brotli, Encoding::Gzip]);

        let (_dir, r) = load_toml(&section(r#"["gzip", "zstd"]"#), &[]);
        let e = r.unwrap_err().join("\n");
        assert!(
            e.ends_with(
                r#":5: compression: unknown encoding "zstd"; expected a list of "br" and "gzip", like ["br", "gzip"], or [] to turn compression off"#
            ),
            "{e}"
        );
        let (_dir, r) = load_toml(&section("false"), &[]);
        let e = r.unwrap_err().join("\n");
        assert!(e.contains(":5: compression: expected a list of"), "{e}");
    }

    #[test]
    fn hsts_setting() {
        let section = |value: &str| {
            format!("[[proxy]]\nlisten = 1\nupstream = 2\n[advanced]\nhsts = {value}\n")
        };
        let c = load(&["1:2"]).unwrap();
        assert_eq!(c.advanced.hsts.as_deref(), Some("max-age=31536000"));
        let (_dir, c) = load_toml(&section("false"), &[]);
        assert_eq!(c.unwrap().advanced.hsts, None);
        for ok in [
            "max-age=0",
            "max-age=63072000; includeSubDomains; preload",
            "includeSubDomains;MAX-AGE = 600",
        ] {
            let (dir, c) = load_toml(&section(&format!("{ok:?}")), &[]);
            let c = c.unwrap();
            assert_eq!(c.advanced.hsts.as_deref(), Some(ok));
            // --print-config keeps it.
            let path = dir.file("printed.toml", &c.to_toml());
            let reloaded = load(&["-c", path.to_str().unwrap()]).unwrap();
            assert_eq!(reloaded.advanced.hsts.as_deref(), Some(ok));
        }

        let error = |value: &str| {
            let (_dir, r) = load_toml(&section(value), &[]);
            r.unwrap_err().join("\n")
        };
        let example = r#""max-age=31536000; includeSubDomains""#;
        let e = error("true");
        assert!(e.contains(":5: hsts: ferry already sends HSTS"), "{e}");
        assert!(e.ends_with(&format!(
            "remove the line, or set the header value, like {example}"
        )));
        let e = error("31536000");
        assert!(
            e.ends_with(&format!(
                ": hsts: expected false or a header value, like {example}; got integer"
            )),
            "{e}"
        );
        let e = error(r#""includeSubDomains""#);
        assert!(e.ends_with(&format!(r#": hsts: "includeSubDomains" has no max-age, which browsers need; add one, as in {example}"#)), "{e}");
        for bad in ["max-age=-1", "max-age=1y", "max-age="] {
            let e = error(&format!("{bad:?}"));
            assert!(
                e.contains(": hsts: max-age must be a whole number of seconds"),
                "{bad}: {e}"
            );
        }
        let e = error(r#""max-age=1; max-age=2""#);
        assert!(e.contains("has more than one max-age"), "{e}");
        let e = error(r#""max-age=1\u0007; a""#);
        assert!(e.contains("can't be sent as a header"), "{e}");
    }

    #[test]
    fn acme_webroot_setting() {
        let section = |value: &str| {
            format!(
                "[[proxy]]\nlisten = \"1/2\"\nupstream = 3\n[advanced]\nacme_webroot = {value}\n"
            )
        };
        let c = load(&["1/2:3"]).unwrap();
        assert_eq!(c.advanced.acme_webroot, AcmeWebroot::Default);

        let (dir, c) = load_toml(&section("\"/srv/acme\""), &[]);
        let c = c.unwrap();
        assert_eq!(
            c.advanced.acme_webroot,
            AcmeWebroot::Dir("/srv/acme".into())
        );
        let path = dir.file("printed.toml", &c.to_toml());
        let reloaded = load(&["-c", path.to_str().unwrap()]).unwrap();
        assert_eq!(
            reloaded.advanced.acme_webroot,
            AcmeWebroot::Dir("/srv/acme".into())
        );

        // Relative to the config file, not where ferry was started.
        let (dir, c) = load_toml(&section("\"challenges\""), &[]);
        assert_eq!(
            c.unwrap().advanced.acme_webroot,
            AcmeWebroot::Dir(dir.0.join("challenges"))
        );

        let (dir, c) = load_toml(&section("false"), &[]);
        let c = c.unwrap();
        assert_eq!(c.advanced.acme_webroot, AcmeWebroot::Off);
        let printed = c.to_toml();
        assert!(printed.contains("acme_webroot = false"), "{printed}");
        let path = dir.file("printed.toml", &printed);
        let reloaded = load(&["-c", path.to_str().unwrap()]).unwrap();
        assert_eq!(reloaded.advanced.acme_webroot, AcmeWebroot::Off);

        let error = |value: &str| {
            let (_dir, r) = load_toml(&section(value), &[]);
            r.unwrap_err().join("\n")
        };
        let e = error("true");
        assert!(
            e.ends_with(
                ":5: acme_webroot: ferry already serves ACME challenges on every HTTP/HTTPS \
                 pair, so `true` changes nothing; remove the line, or set the directory, \
                 like \"/var/lib/ferry/acme\""
            ),
            "{e}"
        );
        let e = error("80");
        assert!(
            e.ends_with(
                ":5: acme_webroot: expected false or a directory, like \"/var/lib/ferry/acme\"; \
                 got integer"
            ),
            "{e}"
        );
        let e = error("\" \"");
        assert!(
            e.ends_with(
                ":5: acme_webroot: expected a directory, like \"/var/lib/ferry/acme\", or false \
                 to turn it off"
            ),
            "{e}"
        );
    }

    #[test]
    fn log_rotation_settings() {
        let section =
            |lines: &str| format!("[[proxy]]\nlisten = 1\nupstream = 2\n[advanced]\n{lines}\n");
        let c = load(&["1:2"]).unwrap();
        assert_eq!((c.advanced.rotate_logs, c.advanced.keep_logs), (None, 14));
        let (_dir, c) = load_toml(&section("rotate_logs = \"1d\""), &[]);
        let c = c.unwrap();
        assert_eq!(c.advanced.rotate_logs, Some(Interval::Days(1)));
        assert_eq!(c.advanced.keep_logs, 14);
        let (_dir, c) = load_toml(&section("rotate_logs = \"6h\"\nkeep_logs = 3"), &[]);
        let c = c.unwrap();
        assert_eq!(c.advanced.rotate_logs, Some(Interval::Hours(6)));
        assert_eq!(c.advanced.keep_logs, 3);

        let (_dir, r) = load_toml(&section("rotate_logs = \"5h\"\nkeep_logs = 0"), &[]);
        let e = r.unwrap_err();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(
            e[0].contains(":5: rotate_logs: \"5h\" isn't an interval"),
            "{e:?}"
        );
        assert!(
            e[1].contains(":6: keep_logs: expected a whole number above 0"),
            "{e:?}"
        );
        let (_dir, r) = load_toml(&section("rotate_logs = 1"), &[]);
        assert!(r.unwrap_err()[0].contains("rotate_logs: expected a string"));
        let (_dir, r) = load_toml(&section("keep_logs = 7"), &[]);
        let e = r.unwrap_err().join("\n");
        assert!(
            e.contains(":5: keep_logs: has nothing to keep without rotate_logs"),
            "{e}"
        );
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let (_dir, r) = load_toml("[[proxy]]\nlisten = 1\nupstream = 2\nupstraem = 3\n", &[]);
        let e = r.unwrap_err().join("\n");
        assert!(e.contains("unknown field `upstraem`"), "{e}");
        assert!(e.contains("line 4"), "{e}");
    }

    #[test]
    fn cli_pid_file_overrides_file_and_is_relative_to_cwd() {
        let (_dir, c) = load_toml(
            "pid_file = \"a.pid\"\n[[proxy]]\nlisten = 1\nupstream = 2\n",
            &["--pid-file", "b.pid"],
        );
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(c.unwrap().pid_file, Some(cwd.join("b.pid")));
    }

    #[test]
    fn cli_overrides_file() {
        let (_dir, c) = load_toml(
            "max_body = \"1M\"\nlog_format = \"json\"\n[[proxy]]\nlisten = 6005\nupstream = 6006\n",
            &[
                "--max-body",
                "2M",
                "--log-format",
                "common",
                "--no-redirect",
                "7001:7002",
            ],
        );
        let c = c.unwrap();
        assert_eq!(c.max_body, Some(2 << 20));
        assert_eq!(c.log_format, LogFormat::Common);
        assert!(!c.redirect);
        assert_eq!(c.listeners.len(), 2);
    }

    #[test]
    fn conflicts_between_file_and_cli() {
        let (_dir, r) = load_toml(
            "[[proxy]]\nlisten = 6005\nupstream = 6006\n",
            &["6005:7000"],
        );
        assert_eq!(
            r.unwrap_err(),
            vec![
                "`6005 -> http://localhost:6006` and `6005 -> http://localhost:7000` both listen on port \
                 6005; to share a port, name the hosts each entry serves in the config file, \
                 e.g. hosts = [\"example.com\"]"
            ]
        );
        let r = load(&["6005:6006", "6005:7000"]);
        assert_eq!(
            r.unwrap_err(),
            vec![
                "`6005 -> http://localhost:6006` and `6005 -> http://localhost:7000` both listen on port 6005"
            ]
        );
    }

    /// A config of `[[proxy]]` entries on `listen`, one per `(hosts, upstream)`.
    fn sites(listen: &str, sites: &[(&str, u16)]) -> String {
        sites
            .iter()
            .map(|(hosts, up)| {
                format!("[[proxy]]\nlisten = {listen:?}\nhosts = {hosts}\nupstream = {up}\n")
            })
            .collect()
    }

    #[test]
    fn sites_share_a_port_by_host_name() {
        let toml = sites(
            "80/443",
            &[
                ("[\"Example.com.\", \"www.example.com\"]", 8900),
                ("[\"docs.example.com\"]", 8901),
            ],
        );
        let (_dir, c) = load_toml(&toml, &[]);
        let c = c.unwrap();
        assert_eq!(c.listeners[0].hosts, ["example.com", "www.example.com"]);
        assert_eq!(c.listeners[1].hosts, ["docs.example.com"]);
        // One entry with hosts is fine on its own too: other hosts get 421.
        let (_dir, c) = load_toml(&sites("443", &[("[\"example.com\"]", 1)]), &[]);
        assert_eq!(c.unwrap().listeners[0].hosts, ["example.com"]);
    }

    #[test]
    fn hosts_must_be_a_list_of_names() {
        for (value, says) in [
            (
                "\"example.com\"",
                ":3: hosts: expected a list of host names, e.g. hosts = [",
            ),
            ("[]", ":3: hosts: the list is empty; name at least one host"),
            (
                "[1]",
                ":3: hosts: expected host names in quotes, got integer",
            ),
            (
                "[\"a.com\", \"A.com\"]",
                ":3: hosts: `a.com` is listed twice",
            ),
            (
                "[\"a.com:443\"]",
                ":3: hosts: `a.com:443`: leave the port out",
            ),
        ] {
            let (_dir, r) = load_toml(&sites("443", &[(value, 1)]), &[]);
            let e = r.unwrap_err();
            assert_eq!(e.len(), 1, "{e:?}");
            assert!(e[0].contains(says), "{value}: {e:?}");
        }
    }

    #[test]
    fn sites_sharing_a_port_need_names_one_listen_and_one_certificate() {
        let named = |hosts: &str, listen: &str, extra: &str| {
            format!("[[proxy]]\nlisten = {listen:?}\nhosts = {hosts}\nupstream = 1\n{extra}")
        };
        let cases = [
            (
                named("[\"a.com\"]", "443", "") + "[[proxy]]\nlisten = 443\nupstream = 2\n",
                "`443 -> http://localhost:1 for a.com` and `443 -> http://localhost:2` both listen on port \
                 443; to share a port, name the hosts each entry serves",
            ),
            (
                named("[\"a.com\"]", "443", "") + &named("[\"b.com\"]", "80/443", ""),
                "`443 -> http://localhost:1 for a.com` and `80/443 -> http://localhost:1 for b.com` share \
                 port 443, so they need the same `listen`; write `443` for both",
            ),
            (
                named("[\"a.com\"]", "443", "") + &named("[\"b.com\"]", "127.0.0.1:443", ""),
                "share port 443, so they need the same `listen`",
            ),
            (
                named("[\"a.com\"]", "443", "")
                    + &named("[\"b.com\"]", "443", "cert = \"c.pem\"\nkey = \"k.pem\"\n"),
                "share port 443, so they need the same certificate; ferry serves one \
                 certificate per port",
            ),
            (
                named("[\"a.com\", \"b.com\"]", "443", "") + &named("[\"B.com\"]", "443", ""),
                "both serve `b.com` on port 443; list it in only one of them",
            ),
        ];
        for (toml, says) in cases {
            let (_dir, r) = load_toml(&toml, &[]);
            let e = r.unwrap_err();
            assert_eq!(e.len(), 1, "{toml}\n{e:?}");
            assert!(e[0].contains(says), "{toml}\n{e:?}");
        }
    }

    #[test]
    fn unknown_hosts_map_a_wildcard_to_a_url() {
        let site = "[[proxy]]\nlisten = 443\nhosts = [\"www.a.com\"]\nupstream = 1\n";
        let (_dir, c) = load_toml(
            &format!("{site}[unknown_hosts]\n\"*.A.com.\" = \"https://www.a.com\"\n"),
            &[],
        );
        let c = c.unwrap();
        assert_eq!(c.unknown_hosts["*.a.com"], "https://www.a.com");
        assert_eq!(c.unknown_hosts.len(), 1);

        for (entry, says) in [
            (
                "\"a.com\" = \"https://b.com\"",
                "`a.com`: expected a wildcard",
            ),
            ("\"*\" = \"https://b.com\"", "`*`: expected a wildcard"),
            (
                "\"*.*.com\" = \"https://b.com\"",
                "`*.com`: wildcards aren't supported",
            ),
            (
                "\"*.10.0.0.5\" = \"https://b.com\"",
                "an IP address has no subdomains",
            ),
            ("\"*.a.com\" = 443", "expected a URL in quotes, got integer"),
            (
                "\"*.a.com\" = \"www.a.com\"",
                "`www.a.com` isn't a full URL",
            ),
            (
                "\"*.a.com\" = \"ftp://a.com/\"",
                "`ftp://a.com/` isn't a full URL",
            ),
            (
                "\"*.a.com\" = \"https://me@a.com/\"",
                "`https://me@a.com/` isn't a full URL",
            ),
            ("\"*.a.com\" = \"https://b.com/café\"", "isn't a full URL"),
            (
                "\"*.a.com\" = \"https://b.com\"\n\"*.A.com\" = \"https://c.com\"",
                "`*.a.com` is listed twice",
            ),
        ] {
            let (_dir, r) = load_toml(&format!("{site}[unknown_hosts]\n{entry}\n"), &[]);
            let e = r.unwrap_err();
            assert_eq!(e.len(), 1, "{entry}: {e:?}");
            assert!(e[0].contains(": unknown_hosts: "), "{entry}: {e:?}");
            assert!(e[0].contains(says), "{entry}: {e:?}");
        }

        // An entry without `hosts` serves every host, so none is unknown.
        let (_dir, r) = load_toml(
            "[[proxy]]\nlisten = 443\nupstream = 1\n\
             [unknown_hosts]\n\"*.a.com\" = \"https://a.com\"\n",
            &[],
        );
        let e = r.unwrap_err();
        assert!(
            e[0].contains(":4: unknown_hosts: has nothing to redirect"),
            "{e:?}"
        );
    }

    #[test]
    fn cert_without_key() {
        let (_dir, r) = load_toml(
            "cert = \"c.pem\"\n[[proxy]]\nlisten = 1\nupstream = 2\n",
            &[],
        );
        assert!(r.unwrap_err()[0].ends_with("`cert` is set but `key` is missing"));
    }

    #[test]
    fn empty_file_needs_a_mapping() {
        let (_dir, r) = load_toml("", &[]);
        assert!(r.unwrap_err()[0].contains("add a [[proxy]] section"));
        let (_dir, r) = load_toml("", &["6005:6006"]);
        assert!(r.is_ok());
    }

    #[test]
    fn missing_file() {
        let e = load(&["-c", "/nonexistent/ferry.toml"]).unwrap_err();
        assert!(e[0].starts_with("/nonexistent/ferry.toml: "), "{e:?}");
    }

    #[test]
    fn print_config_round_trips() {
        let (dir, original) = load_toml(
            r#"
cert = "c.pem"
key = "k.pem"
max_body = "10M"
access_log = "access.log"
log_format = "json"
redirect = false
pid_file = "ferry.pid"

[[proxy]]
listen = "[::1]:6005"
upstream = "[fe80::1]:6006"
max_body = 1000

[[proxy]]
listen = 7001
upstream = "./app.sock"
cert = "o.pem"
key = "o.key"

[[proxy]]
listen = "8081/8444"
hosts = ["a.example.com", "B.example.com"]
upstream = 7002

[[proxy]]
listen = "8081/8444"
hosts = ["c.example.com"]
upstream = 7003

[unknown_hosts]
"*.Example.com" = "https://a.example.com/"

[advanced]
idle_timeout = "2m"
max_connections = 500
qr_code = false
ca_name_constraints = false
compression = ["gzip"]
rotate_logs = "6h"
keep_logs = 30
hsts = false
acme_webroot = "acme"
"#,
            &["127.0.0.1:8000:9000", "8001:app:80", "8080/8443:9001"],
        );
        let original = original.unwrap();
        let printed = original.to_toml();
        let path = dir.file("printed.toml", &printed);
        let reloaded = load(&["-c", path.to_str().unwrap()]).unwrap();
        assert_eq!(
            Config {
                config_path: None,
                ..reloaded
            },
            Config {
                config_path: None,
                ..original
            },
            "{printed}"
        );
        assert!(
            printed.contains("hosts = [\"a.example.com\", \"b.example.com\"]"),
            "{printed}"
        );
        assert!(
            printed.contains("\"*.example.com\" = \"https://a.example.com/\""),
            "{printed}"
        );
        assert!(printed.contains("idle_timeout = \"2m\""), "{printed}");
        assert!(printed.contains("qr_code = false"), "{printed}");
        assert!(printed.contains("max_connections = 500"), "{printed}");
        assert!(printed.contains("ca_name_constraints = false"), "{printed}");
        assert!(printed.contains("compression = [\"gzip\"]"), "{printed}");
        assert!(printed.contains("rotate_logs = \"6h\""), "{printed}");
        assert!(printed.contains("keep_logs = 30"), "{printed}");
        assert!(printed.contains("hsts = false"), "{printed}");
        let acme = format!(
            "acme_webroot = {:?}",
            dir.0.join("acme").display().to_string()
        );
        assert!(printed.contains(&acme), "{printed}");
        assert!(!printed.contains("connect_timeout"), "{printed}");
    }

    #[test]
    fn example_file_is_valid() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/ferry.example.toml");
        let c = load(&["-c", path]).unwrap();
        assert_eq!(c.listeners.len(), 1);
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("100").unwrap(), 100);
        assert_eq!(parse_size("512K").unwrap(), 512 << 10);
        assert_eq!(parse_size("10mb").unwrap(), 10 << 20);
        assert_eq!(parse_size("1G").unwrap(), 1 << 30);
        assert!(parse_size("ten").is_err());
        assert!(parse_size("0").is_err());
        assert_eq!(format_size(10 << 20), "10M");
        assert_eq!(format_size(1000), "1000");
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
        assert_eq!(parse_duration("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert!(parse_duration("5 days").is_err());
        assert_eq!(
            parse_duration("18446744073709551615h").unwrap_err(),
            "`18446744073709551615h` is too long"
        );
        assert_eq!(format_duration(Duration::from_secs(90)), "90s");
        assert_eq!(format_duration(Duration::from_secs(120)), "2m");
        assert_eq!(format_duration(Duration::from_millis(1500)), "1500ms");
    }
}
