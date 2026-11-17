//! Rotating log files on a schedule: `[advanced] rotate_logs`.
//!
//! With `rotate_logs` set, ferry starts each log file again at every
//! boundary of the interval, counted in UTC: the old file is renamed for
//! the period it holds (`access.log.2026-11-16`, or `access.log.2026-11-16T09`
//! for an interval in hours), the log goes on in a new file at its path (as
//! SIGUSR1 opens it), and the renamed file is compressed to `….gz` on a
//! thread of its own. Then the compressed logs beyond `keep_logs` are
//! deleted, oldest first. Only names this writes are counted or deleted:
//! anything else beside the log is left alone. Both logs rotate, whenever
//! they go to a file, in the foreground or with `-d`.
//!
//! A ferry that stopped before a renamed file was compressed leaves it as
//! it was; the next one to start compresses it. A log left by an earlier
//! run that holds entries from before the current period is renamed as
//! ferry starts, so each file holds its own period.

use std::fmt;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config::{AccessLog, Config, ErrorLog};
use crate::date;

/// How often logs are rotated: hours that divide a day, so every day has
/// the same boundaries, or whole days.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interval {
    /// One of [`Interval::HOURS`].
    Hours(u32),
    /// At least one.
    Days(u32),
}

impl Interval {
    /// The hour counts logs may be rotated at: those that divide a day.
    pub const HOURS: [u32; 7] = [1, 2, 3, 4, 6, 8, 12];

    /// `"6h"` or `"1d"`; `Err` says what's wrong with anything else.
    pub fn parse(text: &str) -> Result<Interval, String> {
        let t = text.trim();
        let digits = t.bytes().take_while(u8::is_ascii_digit).count();
        let (number, unit) = t.split_at(digits);
        let number: Option<u32> = number.parse().ok().filter(|n| *n > 0);
        match (number, unit) {
            (Some(hours), "h") if Interval::HOURS.contains(&hours) => Ok(Interval::Hours(hours)),
            (Some(days), "d") => Ok(Interval::Days(days)),
            (Some(hours), "h") if hours % 24 == 0 => Err(format!(
                "\"{text}\" is whole days; write it in days: \"{}d\"",
                hours / 24
            )),
            _ => Err(format!(
                "\"{text}\" isn't an interval logs can be rotated at; use hours that divide a day \
                 (\"1h\", \"2h\", \"3h\", \"4h\", \"6h\", \"8h\" or \"12h\") or whole days (\"1d\", \"7d\")"
            )),
        }
    }

    /// The interval's length in seconds.
    pub fn seconds(self) -> i64 {
        match self {
            Interval::Hours(h) => i64::from(h) * 3600,
            Interval::Days(d) => i64::from(d) * 86_400,
        }
    }

    /// Whether rotated files are named with the hour.
    pub fn hourly(self) -> bool {
        matches!(self, Interval::Hours(_))
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Interval::Hours(h) => write!(f, "{h}h"),
            Interval::Days(d) => write!(f, "{d}d"),
        }
    }
}

/// Names a file holding the time in seconds since 1970, which rotation
/// reads instead of the system's clock. For tests only, which can't wait
/// an hour for a boundary.
const TEST_CLOCK: &str = "FERRY_TEST_CLOCK";

/// The time rotation runs on, in seconds since 1970: the system's, unless
/// a test sets the clock.
pub fn now() -> i64 {
    std::env::var_os(TEST_CLOCK)
        .and_then(|path| std::fs::read_to_string(path).ok())
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or_else(date::now)
}

/// The longest to wait before reading the time again: a sleep is measured
/// on another clock than the wall's, which may be set, or jump while the
/// machine sleeps.
fn patience() -> Duration {
    match std::env::var_os(TEST_CLOCK) {
        Some(_) => Duration::from_millis(20),
        None => Duration::from_secs(60),
    }
}

/// The start of the period holding `time`: a whole number of intervals
/// since 1970, UTC. Hours divide a day, so their boundaries fall at the
/// same times every day, counted from midnight.
pub fn period_start(time: i64, every: Interval) -> i64 {
    let length = every.seconds();
    time.div_euclid(length) * length
}

/// What a rotated file is named for, the start of the period it holds, in
/// UTC: `2026-11-16`, or with the hour, `2026-11-16T09`.
pub fn stamp(start: i64, hourly: bool) -> String {
    let day = date::date(start);
    match hourly {
        true => format!("{day}T{:02}", start.rem_euclid(86_400) / 3600),
        false => day,
    }
}

/// When the logs are next due to rotate, and what the files they're
/// writing now will be named for.
pub struct Schedule {
    every: Option<Interval>,
    current: Option<Current>,
}

/// The files the logs are writing now: the start of the period they began
/// in, and whether their name has the hour; and the boundary they're
/// rotated at.
#[derive(Debug, PartialEq, Eq)]
struct Current {
    opened: i64,
    hourly: bool,
    next: i64,
}

impl Current {
    fn new(now: i64, every: Interval) -> Current {
        let opened = period_start(now, every);
        Current {
            opened,
            hourly: every.hourly(),
            next: opened + every.seconds(),
        }
    }

    /// The same files when a reload changes the interval: still named for
    /// when they began, with the hour if either interval names one, so they
    /// sort among the files before and after; rotated at the new interval's
    /// next boundary.
    fn changed(&self, now: i64, every: Interval) -> Current {
        Current {
            opened: self.opened,
            hourly: self.hourly || every.hourly(),
            next: period_start(now, every) + every.seconds(),
        }
    }
}

impl Schedule {
    pub fn new(every: Option<Interval>, now: i64) -> Schedule {
        Schedule {
            every,
            current: every.map(|every| Current::new(now, every)),
        }
    }

    /// A reload's `rotate_logs`, from the next boundary. True if it turned
    /// rotation on.
    pub fn set(&mut self, every: Option<Interval>, now: i64) -> bool {
        if every == self.every {
            return false;
        }
        let turned_on = self.every.is_none() && every.is_some();
        self.current = match (every, &self.current) {
            (Some(every), Some(current)) => Some(current.changed(now, every)),
            (Some(every), None) => Some(Current::new(now, every)),
            (None, _) => None,
        };
        self.every = every;
        turned_on
    }

    /// How long to wait before calling [`Schedule::due`].
    pub fn wait(&self, now: i64) -> Duration {
        match &self.current {
            Some(current) => {
                let left = u64::try_from(current.next - now).unwrap_or(0);
                Duration::from_secs(left).min(patience())
            }
            None => Duration::from_secs(3600),
        }
    }

    /// If a boundary has passed, moves on to the next period and returns
    /// what the files written until now should be named for.
    pub fn due(&mut self, now: i64) -> Option<String> {
        let (every, current) = (self.every?, self.current.as_ref()?);
        if now < current.next {
            return None;
        }
        let stamp = stamp(current.opened, current.hourly);
        self.current = Some(Current::new(now, every));
        Some(stamp)
    }
}

/// The log files `config` writes, each once.
pub fn files(config: &Config) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let AccessLog::File(path) = &config.access_log {
        files.push(path.clone());
    }
    if let ErrorLog::File(path) = &config.error_log
        && !files.contains(path)
    {
        files.push(path.clone());
    }
    files
}

/// `log` with `.suffix` added to its name: `access.log.2026-11-16`.
fn beside(log: &Path, suffix: &str) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// The name to rename `log` to for the period stamped `stamp`:
/// `access.log.2026-11-16`, or, if that or its compressed file is there
/// already (a reload changed the interval), the first of `….1`, `.2` and
/// on that isn't.
pub fn rotated_name(log: &Path, stamp: &str) -> PathBuf {
    let taken = |path: &Path| path.exists() || compressed_name(path).exists();
    let plain = beside(log, stamp);
    if !taken(&plain) {
        return plain;
    }
    (1..)
        .map(|n| beside(log, &format!("{stamp}.{n}")))
        .find(|path| !taken(path))
        .expect("a free name")
}

/// Where `rotated` is compressed to: `access.log.2026-11-16.gz`.
pub fn compressed_name(rotated: &Path) -> PathBuf {
    beside(rotated, "gz")
}

/// A file rotation wrote beside the log, read from its name. They sort
/// oldest first: by when their period began (a date alone is its
/// midnight), then by the number added to a name that was taken.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rotated {
    /// The stamp with the hour always written, `2026-11-16T00`.
    began: String,
    number: u32,
    compressed: bool,
}

/// Whether `name` is one rotation of `log_name` writes: `log_name`, a dot,
/// a stamp (`2026-11-16` or `2026-11-16T09`), optionally a dot and a
/// number, and optionally `.gz`. Nothing else is counted or deleted.
fn rotated(log_name: &str, name: &str) -> Option<Rotated> {
    let rest = name.strip_prefix(log_name)?.strip_prefix('.')?;
    let (rest, compressed) = match rest.strip_suffix(".gz") {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let (stamp, number) = match rest.split_once('.') {
        Some((stamp, number)) => {
            let digits = !number.is_empty()
                && !number.starts_with('0')
                && number.bytes().all(|b| b.is_ascii_digit());
            (stamp, digits.then(|| number.parse().ok()).flatten()?)
        }
        None => (rest, 0),
    };
    let shape = match stamp.len() {
        10 => "dddd-dd-dd",
        13 => "dddd-dd-ddTdd",
        _ => return None,
    };
    let fits = stamp.bytes().zip(shape.bytes()).all(|(b, s)| match s {
        b'd' => b.is_ascii_digit(),
        s => b == s,
    });
    fits.then(|| Rotated {
        began: match stamp.len() {
            10 => format!("{stamp}T00"),
            _ => stamp.to_string(),
        },
        number,
        compressed,
    })
}

/// The files beside `log` that its rotation wrote, oldest first.
fn listed(log: &Path) -> std::io::Result<Vec<(Rotated, PathBuf)>> {
    let folder = match log.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder,
        _ => Path::new("."),
    };
    let Some(log_name) = log.file_name().and_then(|name| name.to_str()) else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(read) = name.to_str().and_then(|name| rotated(log_name, name))
            && entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            found.push((read, entry.path()));
        }
    }
    found.sort();
    Ok(found)
}

/// Compresses `rotated` to `rotated.gz` and removes it. Written to a
/// temporary name first and renamed, so a `.gz` is never half-written: a
/// ferry stopped half-way leaves `rotated` for the next to compress.
pub fn compress(rotated: &Path) -> std::io::Result<PathBuf> {
    let target = compressed_name(rotated);
    let partial = beside(&target, "partial");
    let mut input = std::fs::File::open(rotated)?;
    // Readable as the log was: made readable by no one else, then given
    // the log's permissions.
    let output = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&partial)?;
    output.set_permissions(input.metadata()?.permissions())?;
    let mut encoder = flate2::write::GzEncoder::new(output, flate2::Compression::default());
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = input.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        encoder.write_all(&buffer[..read])?;
    }
    encoder.finish()?.sync_all()?;
    std::fs::rename(&partial, &target)?;
    std::fs::remove_file(rotated)?;
    Ok(target)
}

/// Deletes the compressed logs beside `log` beyond the newest `keep`,
/// returning the ones it deleted.
pub fn trim(log: &Path, keep: usize) -> std::io::Result<Vec<PathBuf>> {
    let compressed: Vec<PathBuf> = listed(log)?
        .into_iter()
        .filter(|(read, _)| read.compressed)
        .map(|(_, path)| path)
        .collect();
    let excess = compressed.len().saturating_sub(keep);
    let mut deleted = Vec::new();
    for path in compressed.into_iter().take(excess) {
        match std::fs::remove_file(&path) {
            Ok(()) => deleted.push(path),
            // Another trim got there first.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(deleted)
}

/// The rotated files beside `log` that were never compressed: left by a
/// ferry that stopped before it had, or renamed as this one started.
fn leftovers(log: &Path) -> std::io::Result<Vec<PathBuf>> {
    Ok(listed(log)?
        .into_iter()
        .filter(|(read, _)| !read.compressed)
        .map(|(_, path)| path)
        .collect())
}

/// The start of the period a log last written at `modified` holds, if
/// that's an earlier period than `now`'s.
fn stale_period(modified: i64, now: i64, every: Interval) -> Option<i64> {
    let start = period_start(modified, every);
    (start < period_start(now, every)).then_some(start)
}

/// As ferry starts, before it opens `log`: renames a log an earlier run
/// left with entries from an earlier period than now's, for the rotation
/// to compress. Returns the new name.
pub fn rotate_stale(log: &Path, every: Interval, now: i64) -> std::io::Result<Option<PathBuf>> {
    let metadata = match std::fs::metadata(log) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if metadata.len() == 0 || !metadata.is_file() {
        return Ok(None);
    }
    let Some(start) = stale_period(date::secs(metadata.modified()?), now, every) else {
        return Ok(None);
    };
    let target = rotated_name(log, &stamp(start, every.hourly()));
    std::fs::rename(log, &target)?;
    Ok(Some(target))
}

/// At a boundary: renames `log` for the period stamped `stamp`. The caller
/// then reopens the log at its path. `None` if there was nothing to
/// rename or it failed, which is logged.
pub fn rename(log: &Path, stamp: &str) -> Option<PathBuf> {
    let target = rotated_name(log, stamp);
    match std::fs::rename(log, &target) {
        Ok(()) => Some(target),
        // Nothing was written to it (or someone removed it).
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            tracing::error!(
                "can't rotate {}: renaming it to {} failed: {e}. The log goes on in the same file until the next boundary",
                log.display(),
                target.display()
            );
            None
        }
    }
}

/// Compresses each renamed file, then deletes the compressed logs beyond
/// `keep`, on a thread of its own. Pairs are (log, renamed file).
pub fn compress_in_background(renamed: Vec<(PathBuf, PathBuf)>, keep: usize) {
    background(move || {
        for (log, target) in renamed {
            if compressed(&target) {
                trimmed(&log, keep);
            }
        }
    });
}

/// As rotation starts: compresses the rotated files left uncompressed,
/// then deletes those beyond `keep`, on a thread of its own.
pub fn tidy_in_background(logs: Vec<PathBuf>, keep: usize) {
    background(move || {
        for log in logs {
            match leftovers(&log) {
                Ok(found) => {
                    for path in found {
                        if compressed(&path) {
                            tracing::info!(
                                "compressed {}, a rotated log that wasn't yet",
                                path.display()
                            );
                        }
                    }
                }
                Err(e) => {
                    tracing::error!("can't look for rotated logs beside {}: {e}", log.display())
                }
            }
            trimmed(&log, keep);
        }
    });
}

fn background(work: impl FnOnce() + Send + 'static) {
    let spawned = std::thread::Builder::new()
        .name("ferry-rotate".into())
        .spawn(work);
    if let Err(e) = spawned {
        tracing::error!(
            "can't compress rotated logs: no thread to do it on: {e}. The next ferry to start compresses them"
        );
    }
}

/// [`compress`], saying in the log if it failed.
fn compressed(path: &Path) -> bool {
    match compress(path) {
        Ok(_) => true,
        Err(e) => {
            tracing::error!(
                "can't compress the rotated log {}: {e}. It's left as it is, and the next ferry to start tries again",
                path.display()
            );
            false
        }
    }
}

/// [`trim`], saying in the log what it deleted, or why it couldn't.
fn trimmed(log: &Path, keep: usize) {
    match trim(log, keep) {
        Ok(deleted) => {
            for path in deleted {
                tracing::info!(
                    "deleted {}: keep_logs = {keep} keeps only the newest",
                    path.display()
                );
            }
        }
        Err(e) => tracing::error!(
            "can't delete the old rotated logs beside {}: {e}",
            log.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-16T09:30:00Z
    const T: i64 = 1_794_821_400;

    fn dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ferry-rotate-{}", crate::proxy::random_id(8)));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn intervals() {
        assert_eq!(Interval::parse("6h"), Ok(Interval::Hours(6)));
        assert_eq!(Interval::parse("1d"), Ok(Interval::Days(1)));
        assert_eq!(Interval::parse("7d"), Ok(Interval::Days(7)));
        assert_eq!(Interval::parse("12h").unwrap().to_string(), "12h");
        for bad in ["5h", "0d", "0h", "1w", "d", "", "1.5d", "-1d", "24"] {
            assert!(Interval::parse(bad).is_err(), "{bad}");
        }
        assert!(Interval::parse("5h").unwrap_err().contains("\"12h\""));
        assert_eq!(
            Interval::parse("48h").unwrap_err(),
            "\"48h\" is whole days; write it in days: \"2d\""
        );
    }

    #[test]
    fn periods_and_stamps() {
        assert_eq!(stamp(T, false), "2026-11-16");
        assert_eq!(stamp(T, true), "2026-11-16T09");
        let six = period_start(T, Interval::Hours(6));
        assert_eq!(stamp(six, true), "2026-11-16T06");
        let day = period_start(T, Interval::Days(1));
        assert_eq!(stamp(day, true), "2026-11-16T00");
        // 7 days count from 1970-01-01, a Thursday.
        let week = period_start(T, Interval::Days(7));
        assert_eq!(stamp(week, false), "2026-11-12");
    }

    #[test]
    fn schedule() {
        let mut s = Schedule::new(Some(Interval::Hours(6)), T);
        assert_eq!(s.due(T), None);
        assert!(s.wait(T) <= Duration::from_secs(60));
        let noon = period_start(T, Interval::Hours(6)) + 6 * 3600;
        assert_eq!(s.due(noon - 1), None);
        assert_eq!(s.due(noon).as_deref(), Some("2026-11-16T06"));
        assert_eq!(s.due(noon + 5), None);
        // A whole day later (a sleeping laptop): one rotation, named for
        // when the file began.
        assert_eq!(s.due(noon + 86_400).as_deref(), Some("2026-11-16T12"));

        // A reload to days keeps the hour in the current file's name.
        let mut s = Schedule::new(Some(Interval::Hours(6)), T);
        assert!(!s.set(Some(Interval::Days(1)), T));
        let midnight = period_start(T, Interval::Days(1)) + 86_400;
        assert_eq!(s.due(midnight - 1), None);
        assert_eq!(s.due(midnight).as_deref(), Some("2026-11-16T06"));

        let mut s = Schedule::new(None, T);
        assert_eq!(s.due(T + 86_400 * 3), None);
        assert!(s.set(Some(Interval::Days(1)), T));
        assert_eq!(s.due(midnight).as_deref(), Some("2026-11-16"));
        assert!(!s.set(None, T));
        assert_eq!(s.due(midnight + 86_400), None);
    }

    #[test]
    fn rotated_names() {
        let r = |name| rotated("access.log", name);
        assert!(r("access.log.2026-11-16").is_some());
        assert!(r("access.log.2026-11-16T09.gz").unwrap().compressed);
        assert_eq!(r("access.log.2026-11-16.3.gz").unwrap().number, 3);
        for other in [
            "access.log",
            "access.log.gz",
            "access.log.old",
            "access.log.2026-11-1",
            "access.log.2026-11-16.03",
            "access.log.2026-11-16.gz.partial",
            "access.log.2026-11-16.x",
            "error.log.2026-11-16",
            "access.logx.2026-11-16",
        ] {
            assert_eq!(r(other), None, "{other}");
        }
        // Oldest first, a day before its hours.
        let mut names = [
            r("access.log.2026-11-16T06.gz").unwrap(),
            r("access.log.2026-11-16.1.gz").unwrap(),
            r("access.log.2026-11-16.gz").unwrap(),
            r("access.log.2026-11-15T18.gz").unwrap(),
        ];
        names.sort();
        let began: Vec<_> = names.iter().map(|n| (&n.began[..], n.number)).collect();
        assert_eq!(
            began,
            [
                ("2026-11-15T18", 0),
                ("2026-11-16T00", 0),
                ("2026-11-16T00", 1),
                ("2026-11-16T06", 0)
            ]
        );
    }

    #[test]
    fn a_taken_name_gets_a_number() {
        let dir = dir();
        let log = dir.join("a.log");
        assert_eq!(
            rotated_name(&log, "2026-11-16"),
            dir.join("a.log.2026-11-16")
        );
        std::fs::write(dir.join("a.log.2026-11-16.gz"), "").unwrap();
        assert_eq!(
            rotated_name(&log, "2026-11-16"),
            dir.join("a.log.2026-11-16.1")
        );
        std::fs::write(dir.join("a.log.2026-11-16.1"), "").unwrap();
        assert_eq!(
            rotated_name(&log, "2026-11-16"),
            dir.join("a.log.2026-11-16.2")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn compresses_and_keeps_the_newest() {
        let dir = dir();
        let log = dir.join("a.log");
        let rotated = dir.join("a.log.2026-11-16");
        std::fs::write(&rotated, "line\n".repeat(1000)).unwrap();
        let gz = compress(&rotated).unwrap();
        assert!(!rotated.exists());
        let mut text = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(&gz).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "line\n".repeat(1000));

        for name in [
            "a.log.2026-11-14.gz",
            "a.log.2026-11-15.gz",
            "a.log.old",
            "a.log",
        ] {
            std::fs::write(dir.join(name), "").unwrap();
        }
        // Not compressed yet, so not counted.
        std::fs::write(dir.join("a.log.2026-11-13"), "").unwrap();
        let deleted = trim(&log, 2).unwrap();
        assert_eq!(deleted, [dir.join("a.log.2026-11-14.gz")]);
        for kept in [
            "a.log.2026-11-15.gz",
            "a.log.2026-11-16.gz",
            "a.log.old",
            "a.log",
        ] {
            assert!(dir.join(kept).exists(), "{kept}");
        }
        assert_eq!(leftovers(&log).unwrap(), [dir.join("a.log.2026-11-13")]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stale_logs() {
        let day = Interval::Days(1);
        assert_eq!(stale_period(T, T + 60, day), None);
        assert_eq!(stale_period(T, T + 86_400, day), Some(period_start(T, day)));

        let dir = dir();
        let log = dir.join("a.log");
        assert_eq!(rotate_stale(&log, day, date::now()).unwrap(), None);
        std::fs::write(&log, "").unwrap();
        assert_eq!(rotate_stale(&log, day, date::now() + 86_400).unwrap(), None);
        std::fs::write(&log, "x\n").unwrap();
        assert_eq!(rotate_stale(&log, day, date::now()).unwrap(), None);
        let renamed = rotate_stale(&log, day, date::now() + 86_400)
            .unwrap()
            .unwrap();
        assert_eq!(
            renamed,
            dir.join(format!("a.log.{}", date::date(date::now())))
        );
        assert!(!log.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
