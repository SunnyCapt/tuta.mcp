//! A record of what the assistant did, for the user to look through later.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

use serde::Serialize;

use super::MAX_LISTED_IDS;

/// The longest message id worth recording: they come from the client unchecked.
const MAX_ID_CHARS: usize = 100;
/// A file this large is set aside, and a new one started.
const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// How many files set aside are kept, as `<file>.1` (the newest) and so on.
const OLD_FILES: usize = 14;

/// Appends one line of JSON for every tool call.
///
/// A line has the time, the tool, the ids of the messages it was about and the
/// outcome, but never mail content or addresses. The oldest lines are dropped once
/// all files are full.
pub struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
    /// Held while writing.
    turn: Mutex<()>,
}

#[derive(Serialize)]
struct Entry<'a> {
    time: String,
    tool: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    messages: Vec<String>,
    /// `ok`, or the error's text, which has no mail content by design.
    result: &'a str,
}

impl AuditLog {
    /// Append to the file at `path`. A new file is readable by its owner only.
    ///
    /// # Errors
    /// When the file cannot be opened for writing.
    pub fn open(path: &Path) -> io::Result<Self> {
        open_file(path)?;
        Ok(Self {
            path: path.to_owned(),
            max_bytes: MAX_FILE_BYTES,
            turn: Mutex::new(()),
        })
    }

    pub(super) fn record(&self, tool: &str, ids: &[String], result: &str) {
        let entry = Entry {
            time: jiff::Timestamp::now().to_string(),
            tool,
            messages: ids
                .iter()
                .take(MAX_LISTED_IDS)
                .map(|id| id.chars().take(MAX_ID_CHARS).collect())
                .collect(),
            result,
        };
        let written = serde_json::to_string(&entry)
            .map_err(io::Error::from)
            .and_then(|line| self.append(&line));
        if let Err(error) = written {
            tracing::error!(%error, tool, "could not write to the audit log");
        }
    }

    fn append(&self, line: &str) -> io::Result<()> {
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        // Opened each time, since another server may share the file and set it
        // aside.
        let mut file = open_file(&self.path)?;
        let now = file.metadata()?;
        if now.is_file() && now.len() >= self.max_bytes {
            match self.rotate() {
                Ok(()) => file = open_file(&self.path)?,
                // Better a file that is too large than a missing line.
                Err(error) => tracing::warn!(%error, "could not start a new audit log"),
            }
        }
        // In one call, so that lines of two servers do not mix.
        file.write_all(format!("{line}\n").as_bytes())
    }

    fn rotate(&self) -> io::Result<()> {
        for number in (1..OLD_FILES).rev() {
            match fs::rename(self.old_file(number), self.old_file(number + 1)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        fs::rename(&self.path, self.old_file(1))
    }

    fn old_file(&self, number: usize) -> PathBuf {
        let mut name = OsString::from(&self.path);
        name.push(format!(".{number}"));
        name.into()
    }
}

fn open_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_files_are_set_aside_and_the_oldest_dropped() {
        let folder = std::env::temp_dir().join(format!("tutamcp-rotation-{}", std::process::id()));
        fs::create_dir(&folder).expect("new folder");
        let path = folder.join("audit.jsonl");
        let mut log = AuditLog::open(&path).expect("opens");
        // Each line fills a file.
        log.max_bytes = 1;
        for number in 0..OLD_FILES + 3 {
            log.record("list_messages", &[], &format!("call {number}"));
        }

        let read = |path: &Path| fs::read_to_string(path).expect("readable");
        let newest = OLD_FILES + 2;
        assert!(read(&path).contains(&format!("call {newest}")));
        for number in 1..=OLD_FILES {
            let text = read(&log.old_file(number));
            assert!(
                text.contains(&format!("call {}", newest - number)),
                "{text}"
            );
            assert_eq!(text.lines().count(), 1);
        }
        let files = fs::read_dir(&folder).expect("folder").count();
        assert_eq!(files, OLD_FILES + 1);
        fs::remove_dir_all(&folder).expect("removed");
    }
}
