mod common;

use std::time::Duration;

use common::*;

/// Waits for `f` to return true, for up to two seconds.
fn eventually(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..80 {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    false
}

#[tokio::test]
async fn access_log_goes_to_stdout_by_default() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let ferry = Ferry::start(&[&format!("{port}:{up}")], port);

    let resp = client(false)
        .get(format!("https://127.0.0.1:{port}/hello?x=1"))
        .header("user-agent", "ferry-test")
        .send()
        .await
        .unwrap();
    let id = resp.headers()["x-request-id"].to_str().unwrap().to_string();
    resp.text().await.unwrap();

    assert!(
        eventually(|| ferry.stdout().contains(&id)),
        "{}",
        ferry.stdout()
    );
    let line = ferry.stdout();
    assert!(line.starts_with("127.0.0.1 - - ["), "{line}");
    assert!(
        line.contains("\"GET /hello?x=1 HTTP/1.1\" 200 19 \"-\" \"ferry-test\""),
        "{line}"
    );
}

#[tokio::test]
async fn quiet_silences_stdout() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let ferry = Ferry::start(&["-q", &format!("{port}:{up}")], port);
    client(false)
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .unwrap();
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(ferry.stdout(), "");
}

#[tokio::test]
async fn logs_to_files_in_json() {
    let dir = TempDir::new();
    let access = dir.path("logs/access.log");
    let errors = dir.path("logs/error.log");
    let port = free_port();
    let dead = free_port();
    let ferry = Ferry::start(
        &[
            "--access-log",
            access.to_str().unwrap(),
            "--error-log",
            errors.to_str().unwrap(),
            "--log-format",
            "json",
            &format!("{port}:{dead}"),
        ],
        port,
    );

    let resp = client(true)
        .get(format!("https://localhost:{port}/x"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    resp.text().await.unwrap();

    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();
    assert!(
        eventually(|| read(&access).contains("\"status\":502")),
        "{}",
        read(&access)
    );
    let entry: serde_json::Value =
        serde_json::from_str(read(&access).lines().next().unwrap()).unwrap();
    assert_eq!(entry["protocol"], "HTTP/2.0");
    assert_eq!(entry["path"], "/x");

    assert!(
        eventually(|| read(&errors).contains("nothing is listening")),
        "{}",
        read(&errors)
    );
    assert_eq!(ferry.stdout(), "");
}

#[tokio::test]
async fn a_log_nobody_reads_doesnt_hold_up_requests() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let home = TempDir::new();
    // stdout is a pipe that's never read: it fills after 64K or so.
    let mut child = ferry_command()
        .arg(format!("{port}:{up}"))
        .env("HOME", &home.0)
        .env("XDG_DATA_HOME", home.path("share"))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(std::time::Instant::now() < deadline, "ferry didn't start");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Long paths make long lines: a hundred requests fill the pipe.
    let client = client(true);
    let url = format!("https://localhost:{port}/{}", "x".repeat(1000));
    let all = async {
        for _ in 0..1000 {
            let resp = client.get(&url).send().await.unwrap();
            assert_eq!(resp.status(), 200);
        }
    };
    tokio::time::timeout(Duration::from_secs(20), all)
        .await
        .expect("requests stalled behind the access log");
    let _ = child.kill();
    let _ = child.wait();
}

#[tokio::test]
async fn rotates_logs_compresses_them_and_keeps_the_newest() {
    use std::io::Read;
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let dir = TempDir::new();
    let access = dir.path("access.log");
    let errors = dir.path("error.log");
    let config = dir.path("ferry.toml");
    std::fs::write(
        &config,
        format!(
            "access_log = \"access.log\"\nerror_log = \"error.log\"\n\n\
             [[proxy]]\nlisten = {port}\nupstream = \"{up}\"\n\n\
             [advanced]\nrotate_logs = \"1d\"\nkeep_logs = 2\n"
        ),
    )
    .unwrap();
    // Something rotation must leave alone.
    std::fs::write(dir.path("access.log.old"), "mine").unwrap();
    // 2026-11-16T09:30:00Z.
    let day = 1_794_787_200;
    let home = TempDir::new();
    std::fs::write(home.path("clock"), (day + 34_200).to_string()).unwrap();
    let ferry = Ferry::start_in(home, &["-c", config.to_str().unwrap()], port);

    let get = |path: &'static str| {
        let url = format!("https://127.0.0.1:{port}{path}");
        async move {
            client(false)
                .get(url)
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap()
        }
    };
    let read = |p: &std::path::Path| std::fs::read_to_string(p).unwrap_or_default();
    let gunzip = |p: std::path::PathBuf| {
        let mut text = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&p).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        text
    };
    get("/first").await;
    assert!(eventually(|| read(&access).contains("/first")));

    // Midnight UTC: yesterday's files are renamed for their day and
    // compressed, and the logs go on in new files.
    ferry.set_clock(day + 86_400);
    let gz = dir.path("access.log.2026-11-16.gz");
    assert!(eventually(|| gz.exists()), "{}", read(&errors));
    assert!(gunzip(gz).contains("/first"));
    assert!(eventually(|| dir.path("error.log.2026-11-16.gz").exists()));
    assert!(!dir.path("access.log.2026-11-16").exists());
    assert!(read(&errors).contains("rotated"), "{}", read(&errors));
    get("/second").await;
    assert!(eventually(|| read(&access).contains("/second")));
    assert!(!read(&access).contains("/first"));

    // Two more days: only the newest two compressed files are kept.
    for n in 2..=3 {
        ferry.set_clock(day + n * 86_400);
        let date = format!("2026-11-{}", 15 + n);
        assert!(
            eventually(|| dir.path(&format!("access.log.{date}.gz")).exists()),
            "{}",
            read(&errors)
        );
    }
    assert!(eventually(|| !dir
        .path("access.log.2026-11-16.gz")
        .exists()));
    assert!(dir.path("access.log.2026-11-17.gz").exists());
    assert_eq!(read(&dir.path("access.log.old")), "mine");
}

#[tokio::test]
async fn a_log_left_from_an_earlier_period_is_rotated_at_startup() {
    let up = tcp_upstream("127.0.0.1:0").await;
    let port = free_port();
    let dir = TempDir::new();
    let access = dir.path("access.log");
    std::fs::write(&access, "from an earlier run\n").unwrap();
    // A rotated file a stopped ferry didn't get to compress.
    std::fs::write(dir.path("access.log.2020-01-01"), "older\n").unwrap();
    let config = dir.path("ferry.toml");
    std::fs::write(
        &config,
        format!(
            "access_log = \"access.log\"\n\n\
             [[proxy]]\nlisten = {port}\nupstream = \"{up}\"\n\n\
             [advanced]\nrotate_logs = \"6h\"\n"
        ),
    )
    .unwrap();
    let home = TempDir::new();
    // A day after the file was written.
    let tomorrow = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 86_400;
    std::fs::write(home.path("clock"), tomorrow.to_string()).unwrap();
    let ferry = Ferry::start_in(home, &["-c", config.to_str().unwrap()], port);

    let rotated = || {
        std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with("access.log.") && n.ends_with(".gz"))
            .collect::<Vec<_>>()
    };
    assert!(
        eventually(|| rotated().len() == 2),
        "{:?}\n{}",
        rotated(),
        ferry.stderr()
    );
    assert!(rotated().contains(&"access.log.2020-01-01.gz".to_string()));
    let stderr = ferry.stderr();
    assert!(stderr.contains("left by an earlier run"), "{stderr}");
    assert!(
        !std::fs::read_to_string(&access)
            .unwrap_or_default()
            .contains("earlier run")
    );
}
