//! A small log file next to the app's data (`seres.log`), for support.
//! Never contains message texts or keys.

use std::{
    io::Write,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

fn path() -> &'static Mutex<Option<PathBuf>> {
    static PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    PATH.get_or_init(|| Mutex::new(None))
}

pub fn init(file: PathBuf) {
    // Start fresh when the file gets big.
    if std::fs::metadata(&file)
        .map(|m| m.len() > 512 * 1024)
        .unwrap_or(false)
    {
        let _ = std::fs::remove_file(&file);
    }
    if let Ok(mut p) = path().lock() {
        *p = Some(file);
    }
}

fn write(level: &str, text: &str) {
    let line = format!("{} {level} {text}\n", chrono::Utc::now().to_rfc3339());
    if cfg!(debug_assertions) {
        eprint!("{line}");
    }
    if let Ok(p) = path().lock() {
        if let Some(file) = p.as_ref() {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(file)
            {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }
}

pub fn info(text: &str) {
    write("INFO", text);
}

pub fn warn(text: &str) {
    write("WARN", text);
}
