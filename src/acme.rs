//! ACME HTTP-01 challenges, answered on the plain HTTP side of an `80/443`
//! pair from the files certbot's `--webroot` mode writes, so a certificate
//! can be issued and renewed with ferry running.
//!
//! Serving is deliberately narrow: only a token-shaped name directly under
//! `/.well-known/acme-challenge/`, only a small regular file, and never
//! through a symbolic link below the configured directory.

use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use nix::fcntl::{AtFlags, OFlag, open, openat};
use nix::sys::stat::{Mode, SFlag, fstatat};

use crate::config::{AcmeWebroot, Config};
use crate::proxy::error_page;
use crate::upstream::Body;

/// Where challenges live, in URLs and under the webroot.
pub const PREFIX: &str = "/.well-known/acme-challenge/";

/// The longest token served. Let's Encrypt's are 43 characters.
const MAX_TOKEN: usize = 128;

/// The largest challenge file served. A real one (the token, a dot and a
/// key thumbprint) is under 100 bytes.
const MAX_FILE: u64 = 4096;

/// The token in a challenge path, or `None` if `path` isn't exactly
/// [`PREFIX`] plus one token: 1 to 128 characters of `A-Z a-z 0-9 - _`
/// (base64url). Dots, slashes and percent escapes can't appear, so a token
/// can't name anything outside the challenge directory.
pub fn token(path: &str) -> Option<&str> {
    let token = path.strip_prefix(PREFIX)?;
    let base64url = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    ((1..=MAX_TOKEN).contains(&token.len()) && token.bytes().all(base64url)).then_some(token)
}

/// The directory challenges are served from: `None` when `acme_webroot =
/// false` or no listener has a plain HTTP side to serve them on.
pub fn webroot(config: &Config) -> Result<Option<PathBuf>, String> {
    if !config
        .listeners
        .iter()
        .any(|l| l.mapping.redirect_from.is_some())
    {
        return Ok(None);
    }
    match &config.advanced.acme_webroot {
        AcmeWebroot::Off => Ok(None),
        AcmeWebroot::Dir(dir) => Ok(Some(dir.clone())),
        AcmeWebroot::Default => {
            let dir = crate::ca::data_dir().ok_or(
                "can't find a data directory for ACME challenges (is HOME set?); \
                 set acme_webroot under [advanced]",
            )?;
            Ok(Some(dir.join("acme")))
        }
    }
}

/// Makes sure `dir` exists, since certbot's `--webroot` refuses a directory
/// that doesn't. ferry creates its own default one; a warning, if any, says
/// what to do about one set with `acme_webroot`.
pub fn prepare(config: &Config, dir: &Path) -> Option<String> {
    if config.advanced.acme_webroot != AcmeWebroot::Default {
        return (!dir.is_dir()).then(|| missing(dir));
    }
    use std::os::unix::fs::DirBuilderExt;
    let created = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(dir);
    created.err().map(|e| {
        format!(
            "can't create {} for ACME challenges: {e}; create it, or set acme_webroot \
             under [advanced]",
            dir.display()
        )
    })
}

/// The warning for an `acme_webroot` that doesn't exist.
pub fn missing(dir: &Path) -> String {
    let shown = crate::trust::sh_quote(&dir.display().to_string());
    format!(
        "acme_webroot {} doesn't exist, and certbot's --webroot needs it to; \
         create it: mkdir -p {shown}",
        dir.display()
    )
}

/// What ferry logs at startup and on reload: where challenges are served
/// from, and the certbot command that puts them there.
pub fn note(config: &Config, dir: &Path) -> String {
    let mut ports: Vec<u16> = config
        .listeners
        .iter()
        .filter_map(|l| l.mapping.redirect_from)
        .collect();
    ports.sort();
    ports.dedup();
    let ports: Vec<String> = ports.iter().map(u16::to_string).collect();
    let ports = match ports.len() {
        1 => format!("port {}", ports[0]),
        _ => format!("ports {}", ports.join(", ")),
    };
    // The names to ask for, if the sites on the pairs all name theirs.
    let pairs = || {
        config
            .listeners
            .iter()
            .filter(|l| l.mapping.redirect_from.is_some())
    };
    let names = match pairs().all(|l| !l.hosts.is_empty()) {
        true => {
            let mut names: Vec<&str> = pairs().flat_map(|l| &l.hosts).map(|h| h.as_str()).collect();
            names.dedup();
            names
                .iter()
                .map(|h| format!("-d {h}"))
                .collect::<Vec<_>>()
                .join(" ")
        }
        false => "-d example.com (with your own names)".into(),
    };
    format!(
        "serving ACME challenges on {ports} from {}; to get a certificate, run \
         certbot certonly --webroot -w {} {names}",
        dir.display(),
        crate::trust::sh_quote(&dir.display().to_string())
    )
}

/// Answers ACME challenges from one directory.
#[derive(Debug)]
pub struct Webroot {
    dir: PathBuf,
}

impl Webroot {
    pub fn new(dir: PathBuf) -> Webroot {
        Webroot { dir }
    }

    /// The answer to `req` if it's a challenge (`GET` or `HEAD` of a token
    /// path); `None` otherwise, for the caller to redirect.
    pub async fn respond<B>(&self, req: &Request<B>) -> Option<Response<Body>> {
        if req.method() != Method::GET && req.method() != Method::HEAD {
            return None;
        }
        let token = token(req.uri().path())?.to_string();
        let dir = self.dir.clone();
        let read = tokio::task::spawn_blocking(move || read(&dir, &token)).await;
        Some(match read {
            Ok(Ok(body)) => {
                let mut resp =
                    Response::new(Full::new(body).map_err(|never| match never {}).boxed());
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                no_store(resp)
            }
            Ok(Err(Unserved::Missing)) | Err(_) => not_found(),
            Ok(Err(Unserved::Refused(why))) => {
                tracing::warn!("not serving ACME challenge {}: {why}", req.uri().path());
                not_found()
            }
        })
    }
}

/// A plain 404, rather than the redirect, so certbot's error shows the
/// real cause.
fn not_found() -> Response<Body> {
    no_store(error_page(
        StatusCode::NOT_FOUND,
        "No such ACME challenge.",
        false,
    ))
}

fn no_store(mut resp: Response<Body>) -> Response<Body> {
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Why a challenge file isn't served.
#[derive(Debug, PartialEq, Eq)]
enum Unserved {
    /// Nothing there (yet): no warning.
    Missing,
    /// Something is there that ferry won't serve, and the user should know.
    Refused(String),
}

/// Reads `<dir>/.well-known/acme-challenge/<token>`. `dir` itself may be a
/// symbolic link, since the user chose it; nothing below it may be.
fn read(dir: &Path, token: &str) -> Result<Bytes, Unserved> {
    let refused = |what: &str| Unserved::Refused(what.to_string());
    let directory = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let root: OwnedFd = open(dir, directory, Mode::empty()).map_err(|e| match e {
        nix::Error::ENOENT => Unserved::Missing,
        e => Unserved::Refused(format!("can't open {}: {e}", dir.display())),
    })?;
    let below = directory | OFlag::O_NOFOLLOW;
    let well_known = open_below(&root, ".well-known", below, ".well-known")?;
    let challenges = open_below(
        &well_known,
        "acme-challenge",
        below,
        ".well-known/acme-challenge",
    )?;
    // O_NONBLOCK so a named pipe can't hang the open.
    let file = open_below(
        &challenges,
        token,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        "the file",
    )?;
    let mut file = File::from(file);
    let meta = file
        .metadata()
        .map_err(|e| Unserved::Refused(format!("can't read it: {e}")))?;
    if !meta.is_file() {
        return Err(refused("it isn't a regular file"));
    }
    let too_big = || refused(&format!("it's over {MAX_FILE} bytes"));
    if meta.len() > MAX_FILE {
        return Err(too_big());
    }
    let mut body = Vec::new();
    (&mut file)
        .take(MAX_FILE + 1)
        .read_to_end(&mut body)
        .map_err(|e| Unserved::Refused(format!("can't read it: {e}")))?;
    if body.len() as u64 > MAX_FILE {
        return Err(too_big());
    }
    Ok(Bytes::from(body))
}

/// Opens `name` in the directory `parent` with `flags`, which include
/// `O_NOFOLLOW`; `what` names it in a refusal.
fn open_below(parent: &OwnedFd, name: &str, flags: OFlag, what: &str) -> Result<OwnedFd, Unserved> {
    openat(parent, name, flags, Mode::empty()).map_err(|e| {
        // A link is ELOOP on Linux, but ENOTDIR on macOS with O_DIRECTORY.
        let link = fstatat(parent, name, AtFlags::AT_SYMLINK_NOFOLLOW)
            .is_ok_and(|st| st.st_mode & SFlag::S_IFMT.bits() == SFlag::S_IFLNK.bits());
        match e {
            _ if link => Unserved::Refused(format!("{what} is a symbolic link")),
            nix::Error::ENOENT => Unserved::Missing,
            e => Unserved::Refused(format!("can't open {what}: {e}")),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens() {
        let path = |t: &str| format!("{PREFIX}{t}");
        // A Let's Encrypt token: 43 characters of base64url.
        let real = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";
        assert_eq!(token(&path(real)), Some(real));
        for ok in ["a", "A-_z09", &"x".repeat(128)] {
            assert_eq!(token(&path(ok)), Some(ok), "{ok}");
        }
        for bad in [
            "",
            &"x".repeat(129),
            "..",
            "a.b",
            "%2e%2e",
            "a%2Fb",
            "a/b",
            "a/",
            "/a",
            "a b",
            "a+b",
            "a=",
            "tök",
        ] {
            assert_eq!(token(&path(bad)), None, "{bad:?}");
        }
        for not_a_challenge in [
            "/",
            "/.well-known/acme-challenge",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge//abc",
            "/.well-known/other/abc",
            "//.well-known/acme-challenge/abc",
            "/x/.well-known/acme-challenge/abc",
            "/.WELL-KNOWN/acme-challenge/abc",
        ] {
            assert_eq!(token(not_a_challenge), None, "{not_a_challenge:?}");
        }
    }

    fn webroot() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ferry-acme-{}", crate::proxy::random_id(12)));
        let challenges = dir.join(".well-known/acme-challenge");
        std::fs::create_dir_all(&challenges).unwrap();
        (dir, challenges)
    }

    #[test]
    fn reads_only_small_regular_files_not_through_links() {
        use std::os::unix::fs::symlink;
        let (dir, challenges) = webroot();
        std::fs::write(challenges.join("ok"), "ok.thumbprint").unwrap();
        assert_eq!(read(&dir, "ok"), Ok(Bytes::from("ok.thumbprint")));
        assert_eq!(read(&dir, "missing"), Err(Unserved::Missing));

        std::fs::write(challenges.join("max"), "x".repeat(4096)).unwrap();
        assert_eq!(read(&dir, "max").unwrap().len(), 4096);
        std::fs::write(challenges.join("big"), "x".repeat(4097)).unwrap();
        assert_eq!(
            read(&dir, "big"),
            Err(Unserved::Refused("it's over 4096 bytes".into()))
        );

        symlink(challenges.join("ok"), challenges.join("link")).unwrap();
        assert_eq!(
            read(&dir, "link"),
            Err(Unserved::Refused("the file is a symbolic link".into()))
        );
        std::fs::create_dir(challenges.join("sub")).unwrap();
        assert_eq!(
            read(&dir, "sub"),
            Err(Unserved::Refused("it isn't a regular file".into()))
        );
        nix::unistd::mkfifo(&challenges.join("fifo"), Mode::S_IRWXU).unwrap();
        assert_eq!(
            read(&dir, "fifo"),
            Err(Unserved::Refused("it isn't a regular file".into()))
        );

        // A link higher up is refused too, but the webroot itself may be one.
        let (other, _) = webroot();
        std::fs::remove_dir_all(other.join(".well-known")).unwrap();
        symlink(dir.join(".well-known"), other.join(".well-known")).unwrap();
        assert_eq!(
            read(&other, "ok"),
            Err(Unserved::Refused(".well-known is a symbolic link".into()))
        );
        let linked = other.join("linked-root");
        symlink(&dir, &linked).unwrap();
        assert_eq!(read(&linked, "ok"), Ok(Bytes::from("ok.thumbprint")));

        // No directory yet: certbot creates it.
        assert_eq!(read(&dir.join("none"), "ok"), Err(Unserved::Missing));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(other);
    }
}
