//! `ferry -t`: check a configuration without serving it.

use std::collections::HashSet;
use std::os::unix::fs::FileTypeExt;

use nix::unistd::{AccessFlags, access};

use crate::config::{AcmeWebroot, Config};
use crate::mapping::Upstream;
use crate::{acme, ca, date, host, net, tls};

#[derive(Debug, Default)]
pub struct Report {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
}

/// Checks everything that can be checked without side effects: certificates
/// load and match their keys and aren't expired, upstream sockets exist, and
/// listen ports are free.
pub fn check(config: &Config) -> Report {
    let mut report = Report::default();
    report.errors.extend(tls::fips_problem());
    let now = date::now();

    let mut seen = HashSet::new();
    for l in &config.listeners {
        let ck = l.cert_key(config);
        if !seen.insert(ck) {
            continue;
        }
        match ck {
            Some(ck) => match tls::load(ck) {
                Ok(cert) => {
                    report.warnings.extend(cert.warnings);
                    let hosts = config
                        .listeners
                        .iter()
                        .filter(|l| l.cert_key(config) == Some(ck))
                        .flat_map(|l| &l.hosts);
                    for host in hosts.filter(|h| !host::is_covered(&cert.names, h)) {
                        report
                            .warnings
                            .push(crate::server::uncovered_warning(host, &ck.cert));
                    }
                    match tls::expiry(&ck.cert, cert.not_after, now) {
                        Err(e) => report.errors.push(e),
                        Ok(w) => report.warnings.extend(w),
                    }
                }
                Err(e) => report.errors.push(e),
            },
            None => match ca::paths() {
                Ok(paths) if ca::root_problem(&paths).is_some() => {
                    report.errors.extend(ca::root_problem(&paths));
                }
                Ok(paths) if paths.root.cert.exists() => report.notes.push(format!(
                    "no certificate configured; will issue one from ferry's local CA at {}",
                    paths.root.cert.display()
                )),
                Ok(paths) => report.notes.push(format!(
                    "no certificate configured; will create ferry's local CA at {}",
                    paths.root.cert.display()
                )),
                Err(e) => report.errors.push(e),
            },
        }
    }
    let public = ca::public_ips();
    if seen.contains(&None) && !public.is_empty() {
        report.warnings.push(ca::public_warning(&public));
    }

    let mut bound = HashSet::new();
    for l in &config.listeners {
        if let Upstream::Unix(path) = &l.mapping.upstream {
            match std::fs::metadata(path) {
                Ok(meta) if meta.file_type().is_socket() => {}
                Ok(_) => report
                    .warnings
                    .push(format!("upstream {} isn't a socket", path.display())),
                Err(_) => report.warnings.push(format!(
                    "nothing at {} yet; requests will fail until the app creates it",
                    path.display()
                )),
            }
        }
        let m = &l.mapping;
        for port in std::iter::once(m.port).chain(m.redirect_from) {
            // Sites that share a port by host name need it checked once.
            if !bound.insert((m.bind, port)) {
                continue;
            }
            if let Err(e) = net::bind(m.bind, port) {
                report.warnings.push(net::bind_error(
                    &crate::mapping::listen_display(m.bind, port),
                    port,
                    &e,
                ));
            }
        }
    }

    acme(config, &mut report);
    report
}

/// Warns when ACME challenges can't be served from the directory, or when
/// a directory is set with nothing to serve it on. Certbot creates
/// `.well-known/acme-challenge` in it, but not the directory itself.
fn acme(config: &Config, report: &mut Report) {
    let dir = match acme::webroot(config) {
        Ok(Some(dir)) => dir,
        Ok(None) => {
            let pair = config
                .listeners
                .iter()
                .any(|l| l.mapping.redirect_from.is_some());
            if let AcmeWebroot::Dir(dir) = &config.advanced.acme_webroot
                && !pair
            {
                report.warnings.push(format!(
                    "acme_webroot is set to {}, but no listener has a plain HTTP port to \
                     serve ACME challenges on; listen on a pair such as \"80/443\", or \
                     remove acme_webroot",
                    dir.display()
                ));
            }
            return;
        }
        Err(e) => {
            report.warnings.push(e);
            return;
        }
    };
    // ferry creates its default directory when it starts; one of your own
    // has to be there for certbot.
    let own = matches!(config.advanced.acme_webroot, AcmeWebroot::Dir(_));
    if own && !dir.exists() {
        report.warnings.push(acme::missing(&dir));
        return;
    }
    let challenges = dir.join(".well-known/acme-challenge");
    for path in [&dir, &dir.join(".well-known"), &challenges] {
        match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Ok(meta) if !meta.is_dir() => {
                report.warnings.push(format!(
                    "{} isn't a directory, so ACME challenges can't be served from {}",
                    path.display(),
                    dir.display()
                ));
                return;
            }
            Ok(_) if access(path, AccessFlags::R_OK | AccessFlags::X_OK).is_ok() => {}
            _ => {
                report.warnings.push(format!(
                    "ferry can't read {}, so ACME challenges from {} would get 404; \
                     let the user ferry runs as read it (chmod o+rx, or chown)",
                    path.display(),
                    dir.display()
                ));
                return;
            }
        }
    }
    report.notes.push(acme::note(config, &dir));
}

impl Report {
    /// Prints the report: problems to stderr, the verdict to stdout.
    pub fn print(&self, config: &Config) -> bool {
        for e in &self.errors {
            eprintln!("error: {e}");
        }
        for w in &self.warnings {
            eprintln!("warning: {w}");
        }
        for n in &self.notes {
            eprintln!("note: {n}");
        }
        let what = match &config.config_path {
            Some(path) => path.display().to_string(),
            None => "configuration".into(),
        };
        let n = config.listeners.len();
        let listeners = if n == 1 { "listener" } else { "listeners" };
        if self.errors.is_empty() {
            println!("{what}: ok ({n} {listeners})");
            true
        } else {
            println!("{what}: {} error(s)", self.errors.len());
            false
        }
    }
}
