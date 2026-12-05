//! ACME challenges on the plain HTTP side of an `HTTP/HTTPS` pair. The
//! token parsing has unit tests in `src/acme.rs`, and the config key in
//! `src/config.rs`.

mod common;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::*;

/// A real token's shape: 43 characters of base64url.
const TOKEN: &str = "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0";
/// What certbot writes in the file: the token and the account key's
/// thumbprint.
const KEY_AUTH: &str =
    "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0.9jg46WB3rR_AHD-EBXdN7cBkH1WOu0tA3M9fm21mqTI";

/// A self-signed certificate for localhost, standing in for your own.
fn own_cert(dir: &TempDir) -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (c, k) = (dir.path("c.pem"), dir.path("k.pem"));
    std::fs::write(&c, cert.cert.pem()).unwrap();
    std::fs::write(&k, cert.signing_key.serialize_pem()).unwrap();
    (c.display().to_string(), k.display().to_string())
}

/// A config file with your own certificate, one `HTTP/HTTPS` pair, a JSON
/// access log on stdout, and `advanced` as its `[advanced]` table.
fn config(dir: &TempDir, http: u16, https: u16, advanced: &str) -> String {
    let (cert, key) = own_cert(dir);
    format!(
        "cert = {cert:?}\nkey = {key:?}\nlog_format = \"json\"\n\n[[proxy]]\n\
         listen = \"{http}/{https}\"\nupstream = {}\n\n[advanced]\n{advanced}\n",
        free_port()
    )
}

/// Starts ferry with [`config`] written to `ferry.toml` in `dir`; returns
/// it and the HTTP port.
fn start(dir: &TempDir, advanced: &str) -> (Ferry, u16) {
    let (http, https) = (free_port(), free_port());
    let path = dir.path("ferry.toml");
    std::fs::write(&path, config(dir, http, https, advanced)).unwrap();
    let ferry = Ferry::start(&["-c", path.to_str().unwrap()], https);
    ferry.wait_for_port(http);
    (ferry, http)
}

/// Writes a challenge file the way certbot does.
fn put(webroot: &Path, token: &str, contents: &str) -> PathBuf {
    let dir = webroot.join(".well-known/acme-challenge");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(token);
    std::fs::write(&path, contents).unwrap();
    path
}

struct Raw {
    status: u16,
    head: String,
    body: String,
}

impl Raw {
    /// A response header's value, by lowercase name.
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }
}

/// Sends `METHOD path` exactly as written, as Let's Encrypt and scanners
/// can, with no client normalising the path first.
fn raw(port: u16, method: &str, path: &str, host: &str) -> Raw {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    let (head, body) = out.split_once("\r\n\r\n").unwrap();
    let status = head[9..12].parse().unwrap();
    Raw {
        status,
        head: head.to_string(),
        body: body.to_string(),
    }
}

fn get(port: u16, path: &str) -> Raw {
    raw(port, "GET", path, "example.com")
}

fn challenge(token: &str) -> String {
    format!("/.well-known/acme-challenge/{token}")
}

/// Asserts `r` is ferry's redirect to `https://example.com:PORT{path}`, not
/// a file.
fn assert_redirect(r: &Raw, path: &str) {
    assert_eq!(r.status, 308, "{path}: {}\n{}", r.head, r.body);
    let location = r.header("location").unwrap();
    assert!(
        location.starts_with("https://example.com:") && location.ends_with(path),
        "{path}: {location}"
    );
}

#[test]
fn a_challenge_is_served_from_the_webroot() {
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let (ferry, http) = start(&dir, &format!("acme_webroot = {:?}", webroot));
    put(&webroot, TOKEN, KEY_AUTH);

    let r = get(http, &challenge(TOKEN));
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(r.body, KEY_AUTH);
    assert_eq!(r.header("content-type"), Some("text/plain"));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(r.header("content-length"), Some("87"));

    let r = raw(http, "HEAD", &challenge(TOKEN), "example.com");
    assert_eq!(r.status, 200, "{}", r.head);
    assert_eq!(r.body, "");
    assert_eq!(r.header("content-type"), Some("text/plain"));
    assert_eq!(r.header("cache-control"), Some("no-store"));

    // Any name: Let's Encrypt only asks for the ones it was asked to issue.
    for host in ["www.example.org", "192.0.2.7", "[2001:db8::1]"] {
        let r = raw(http, "GET", &challenge(TOKEN), host);
        assert_eq!((r.status, r.body.as_str()), (200, KEY_AUTH), "{host}");
    }

    // Logged with `acme` as the upstream.
    let line = |stdout: String| {
        stdout
            .lines()
            .find(|l| l.contains("\"HEAD\""))
            .map(String::from)
    };
    let mut logged = None;
    for _ in 0..100 {
        logged = line(ferry.stdout());
        if logged.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let entry: serde_json::Value = serde_json::from_str(&logged.unwrap()).unwrap();
    assert_eq!(entry["upstream"], "acme");
    assert_eq!(entry["status"], 200);
    assert_eq!(entry["path"], challenge(TOKEN));
}

#[test]
fn other_requests_still_redirect() {
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let (_ferry, http) = start(&dir, &format!("acme_webroot = {:?}", webroot));
    put(&webroot, TOKEN, KEY_AUTH);

    for path in [
        "/",
        "/.well-known/acme-challenge",
        "/.well-known/acme-challenge/",
        "/.well-known/other/x",
        "/acme-challenge/x",
    ] {
        assert_redirect(&get(http, path), path);
    }
    // Only GET and HEAD are challenges.
    let r = raw(http, "POST", &challenge(TOKEN), "example.com");
    assert_eq!(r.status, 308);
    assert!(!r.body.contains(KEY_AUTH));
}

#[test]
fn nothing_outside_the_challenge_directory_is_reachable() {
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let (_ferry, http) = start(&dir, &format!("acme_webroot = {:?}", webroot));
    put(&webroot, TOKEN, KEY_AUTH);
    // Files a traversal would reach.
    std::fs::write(webroot.join(".well-known/secret"), "SECRET").unwrap();
    std::fs::write(webroot.join("secret"), "SECRET").unwrap();
    std::fs::create_dir_all(webroot.join(".well-known/acme-challenge/sub")).unwrap();
    std::fs::write(webroot.join(".well-known/acme-challenge/sub/x"), "SECRET").unwrap();

    for token in [
        "..",
        "../secret",
        "../../secret",
        "%2e%2e",
        "%2e%2e%2fsecret",
        "%2E%2E%2F%2E%2E%2Fsecret",
        "sub%2Fx",
        "sub/x",
        &format!("{TOKEN}/extra"),
        &format!("{TOKEN}.txt"),
    ] {
        let path = challenge(token);
        let r = get(http, &path);
        assert_redirect(&r, &path);
        assert!(!r.body.contains("SECRET"), "{path}");
    }
}

#[test]
fn tokens_up_to_128_characters_are_served() {
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let (_ferry, http) = start(&dir, &format!("acme_webroot = {:?}", webroot));
    let longest = "a".repeat(128);
    let too_long = "a".repeat(129);
    put(&webroot, &longest, "longest");
    put(&webroot, &too_long, "too long");

    let r = get(http, &challenge(&longest));
    assert_eq!((r.status, r.body.as_str()), (200, "longest"));
    let path = challenge(&too_long);
    let r = get(http, &path);
    assert_redirect(&r, &path);
    assert!(!r.body.contains("too long"));
}

#[test]
fn a_token_with_nothing_to_serve_is_not_found() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let (ferry, http) = start(&dir, &format!("acme_webroot = {:?}", webroot));

    // No directory at all yet.
    let r = get(http, &challenge(TOKEN));
    assert_eq!(r.status, 404, "{}", r.head);
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert!(r.header("location").is_none());

    let real = put(&webroot, "real", KEY_AUTH);
    let challenges = real.parent().unwrap();
    std::fs::write(dir.path("outside"), "SECRET").unwrap();
    symlink(dir.path("outside"), challenges.join("link")).unwrap();
    symlink(&real, challenges.join("inside")).unwrap();
    std::fs::write(challenges.join("max"), "m".repeat(4096)).unwrap();
    std::fs::write(challenges.join("big"), "b".repeat(4097)).unwrap();
    std::fs::create_dir(challenges.join("dir")).unwrap();

    let r = get(http, &challenge("max"));
    assert_eq!((r.status, r.body.len()), (200, 4096));
    for token in ["missing", "link", "inside", "big", "dir"] {
        let r = get(http, &challenge(token));
        assert_eq!(r.status, 404, "{token}: {}", r.head);
        assert!(!r.body.contains("SECRET") && !r.body.contains("bbbb"));
    }

    // Refusals are logged, so you can tell why certbot got a 404.
    let err = ferry.wait_for_stderr("it isn't a regular file");
    for why in [
        "/link: the file is a symbolic link",
        "/inside: the file is a symbolic link",
        "/big: it's over 4096 bytes",
        "/dir: it isn't a regular file",
    ] {
        assert!(err.contains(why), "{why}: {err}");
    }
    assert!(!err.contains("/missing:"), "{err}");
}

#[test]
fn a_linked_challenge_directory_is_refused() {
    use std::os::unix::fs::symlink;
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let (_ferry, http) = start(&dir, &format!("acme_webroot = {:?}", webroot));
    let elsewhere = dir.path("elsewhere");
    put(&elsewhere, TOKEN, KEY_AUTH);
    std::fs::create_dir_all(webroot.join(".well-known")).unwrap();
    symlink(
        elsewhere.join(".well-known/acme-challenge"),
        webroot.join(".well-known/acme-challenge"),
    )
    .unwrap();
    assert_eq!(get(http, &challenge(TOKEN)).status, 404);
}

#[test]
fn acme_webroot_false_redirects_challenges() {
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    put(&webroot, TOKEN, KEY_AUTH);
    let (_ferry, http) = start(&dir, "acme_webroot = false");
    let path = challenge(TOKEN);
    let r = get(http, &path);
    assert_redirect(&r, &path);
    assert!(!r.body.contains(KEY_AUTH));
}

#[test]
fn a_relative_webroot_is_relative_to_the_config_file() {
    let dir = TempDir::new();
    put(&dir.path("challenges"), TOKEN, KEY_AUTH);
    let (http, https) = (free_port(), free_port());
    let path = dir.path("ferry.toml");
    std::fs::write(
        &path,
        config(&dir, http, https, "acme_webroot = \"challenges\""),
    )
    .unwrap();
    // Started from elsewhere, so only the config file's directory works.
    let ferry = ferry_command()
        .args(["-c", path.to_str().unwrap()])
        .current_dir("/")
        .env("HOME", &dir.0)
        .env("XDG_DATA_HOME", dir.path("share"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let _ferry = Kill(ferry);
    for _ in 0..400 {
        if std::net::TcpStream::connect(("127.0.0.1", http)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let r = get(http, &challenge(TOKEN));
    assert_eq!((r.status, r.body.as_str()), (200, KEY_AUTH));
}

#[test]
fn the_default_webroot_is_in_the_data_directory() {
    // With the local CA, as for the first certificate.
    let home = TempDir::new();
    let webroot = data_dir(&home).join("acme");
    put(&webroot, TOKEN, KEY_AUTH);
    let (http, https) = (free_port(), free_port());
    let ferry = Ferry::start_in(home, &[&format!("{http}/{https}:{}", free_port())], https);
    ferry.wait_for_port(http);

    let r = get(http, &challenge(TOKEN));
    assert_eq!((r.status, r.body.as_str()), (200, KEY_AUTH));

    // The startup log names the directory and the certbot command.
    let shown = webroot.display().to_string();
    let quoted = match shown.contains(' ') {
        true => format!("'{shown}'"),
        false => shown.clone(),
    };
    let err = ferry.wait_for_stderr("serving ACME challenges");
    let expected = format!(
        "serving ACME challenges on port {http} from {shown}; to get a certificate, run \
         certbot certonly --webroot -w {quoted} -d example.com (with your own names)"
    );
    assert!(err.contains(&expected), "{err}");
}

#[test]
fn no_challenges_without_an_http_port() {
    let dir = TempDir::new();
    let (cert, key) = own_cert(&dir);
    let port = free_port();
    let ferry = Ferry::start(&[&cert, &key, &format!("{port}:{}", free_port())], port);
    // Plain HTTP on the HTTPS port is redirected, challenge or not.
    put(&data_dir(&ferry.home).join("acme"), TOKEN, KEY_AUTH);
    let path = challenge(TOKEN);
    let r = get(port, &path);
    assert_eq!(r.status, 308, "{}", r.head);
    assert!(!ferry.stderr().contains("ACME"), "{}", ferry.stderr());
}

#[tokio::test]
async fn reloading_moves_the_webroot() {
    let dir = TempDir::new();
    let (a, b) = (dir.path("a"), dir.path("b"));
    put(&a, TOKEN, "from a");
    put(&b, TOKEN, "from b");
    let (http, https) = (free_port(), free_port());
    let path = dir.path("ferry.toml");
    let with = |advanced: &str| config(&dir, http, https, advanced);
    std::fs::write(&path, with("acme_webroot = \"a\"")).unwrap();
    let ferry = Ferry::start(&["-c", path.to_str().unwrap()], https);
    ferry.wait_for_port(http);
    assert_eq!(get(http, &challenge(TOKEN)).body, "from a");

    let tmp = dir.path("ferry.toml.tmp");
    for (advanced, want) in [
        ("acme_webroot = \"b\"", "from b"),
        ("acme_webroot = false", ""),
    ] {
        std::fs::write(&tmp, with(advanced)).unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let mut got = String::new();
        for _ in 0..100 {
            let r = get(http, &challenge(TOKEN));
            got = match r.status {
                200 => r.body,
                _ => String::new(),
            };
            if got == want {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(got, want, "{advanced}: {}", ferry.stderr());
    }
}

/// Runs `ferry -t` on a config file with one listener and `advanced`.
fn check(dir: &TempDir, listen: &str, advanced: &str) -> (i32, String) {
    let path = dir.path("ferry.toml");
    std::fs::write(
        &path,
        format!("[[proxy]]\nlisten = {listen:?}\nupstream = 6006\n\n[advanced]\n{advanced}\n"),
    )
    .unwrap();
    let (code, _, err) = run_ferry(&["-t", "-c", path.to_str().unwrap()]);
    (code, err)
}

#[test]
fn check_warns_about_an_unreadable_webroot() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    std::fs::create_dir(&webroot).unwrap();
    std::fs::set_permissions(&webroot, std::fs::Permissions::from_mode(0o000)).unwrap();
    let pair = format!("{}/{}", free_port(), free_port());
    let (code, err) = check(&dir, &pair, "acme_webroot = \"acme\"");
    std::fs::set_permissions(&webroot, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(code, 0, "{err}");
    let expected = format!(
        "warning: ferry can't read {}, so ACME challenges from {} would get 404; \
         let the user ferry runs as read it (chmod o+rx, or chown)\n",
        webroot.display(),
        webroot.display()
    );
    assert!(err.contains(&expected), "{err}");

    // A file where the challenge directory should be.
    put(&webroot, "x", "x");
    std::fs::remove_dir_all(webroot.join(".well-known/acme-challenge")).unwrap();
    std::fs::write(webroot.join(".well-known/acme-challenge"), "").unwrap();
    let (code, err) = check(&dir, &pair, "acme_webroot = \"acme\"");
    assert_eq!(code, 0, "{err}");
    let expected = format!(
        "warning: {}/.well-known/acme-challenge isn't a directory, so ACME challenges \
         can't be served from {}\n",
        webroot.display(),
        webroot.display()
    );
    assert!(err.contains(&expected), "{err}");
}

#[test]
fn check_notes_the_webroot_and_the_certbot_command() {
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    std::fs::create_dir(&webroot).unwrap();
    let http = free_port();
    let pair = format!("{http}/{}", free_port());
    let (code, err) = check(&dir, &pair, "acme_webroot = \"acme\"");
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("warning:"), "{err}");
    let webroot = webroot.display().to_string();
    let expected = format!(
        "note: serving ACME challenges on port {http} from {webroot}; to get a \
         certificate, run certbot certonly --webroot -w {webroot} -d example.com (with \
         your own names)\n"
    );
    assert!(err.contains(&expected), "{err}");
}

#[test]
fn a_missing_webroot_of_your_own_is_a_warning() {
    // certbot --webroot refuses a directory that doesn't exist.
    let dir = TempDir::new();
    let webroot = dir.path("acme");
    let pair = format!("{}/{}", free_port(), free_port());
    let (code, err) = check(&dir, &pair, "acme_webroot = \"acme\"");
    assert_eq!(code, 0, "{err}");
    let expected = format!(
        "warning: acme_webroot {0} doesn't exist, and certbot's --webroot needs it to; \
         create it: mkdir -p {0}\n",
        webroot.display()
    );
    assert!(err.contains(&expected), "{err}");

    // At startup too, and ferry doesn't create it: it may be a typo.
    let (ferry, _) = start(&dir, "acme_webroot = \"acme\"");
    let err = ferry.wait_for_stderr("doesn't exist");
    assert!(
        err.contains(expected.trim_start_matches("warning: ").trim_end()),
        "{err}"
    );
    assert!(!webroot.exists());
}

#[test]
fn ferry_creates_its_default_webroot() {
    let dir = TempDir::new();
    let (ferry, _) = start(&dir, "");
    let webroot = data_dir(&ferry.home).join("acme");
    ferry.wait_for_stderr("serving ACME challenges");
    assert!(webroot.is_dir(), "{}", ferry.stderr());

    // -t doesn't warn that it isn't there yet.
    let pair = format!("{}/{}", free_port(), free_port());
    let (code, err) = check(&dir, &pair, "");
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("warning:"), "{err}");
    assert!(err.contains("note: serving ACME challenges"), "{err}");
}

#[test]
fn check_warns_about_a_webroot_with_no_http_port() {
    let dir = TempDir::new();
    let port = free_port().to_string();
    let (code, err) = check(&dir, &port, "acme_webroot = \"/srv/acme\"");
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains(
            "warning: acme_webroot is set to /srv/acme, but no listener has a plain HTTP \
             port to serve ACME challenges on; listen on a pair such as \"80/443\", or \
             remove acme_webroot\n"
        ),
        "{err}"
    );
    // Neither false nor the default needs one.
    for advanced in ["acme_webroot = false", ""] {
        let (code, err) = check(&dir, &port, advanced);
        assert_eq!(code, 0, "{err}");
        assert!(!err.contains("acme"), "{advanced}: {err}");
    }
}

#[test]
fn an_invalid_acme_webroot_is_refused() {
    let dir = TempDir::new();
    let path = dir.path("ferry.toml");
    std::fs::write(
        &path,
        "[[proxy]]\nlisten = \"1/2\"\nupstream = 3\n\n[advanced]\nacme_webroot = true\n",
    )
    .unwrap();
    let (code, _, err) = run_ferry(&["-c", path.to_str().unwrap()]);
    assert_eq!(code, 1, "{err}");
    let expected = format!(
        "{}:6: acme_webroot: ferry already serves ACME challenges on every HTTP/HTTPS \
         pair, so `true` changes nothing; remove the line, or set the directory, like \
         \"/var/lib/ferry/acme\"",
        path.display()
    );
    assert!(err.contains(&expected), "{err}");
}
