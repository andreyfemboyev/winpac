use std::{fmt, sync::OnceLock, time::Instant};

#[derive(Clone, Copy, Default)]
pub struct Mode {
    pub silent: bool,
    pub quiet: bool,
    pub verbosity: u8,
}

static MODE: OnceLock<Mode> = OnceLock::new();

pub fn configure(mode: Mode) {
    let _ = MODE.set(mode);
}

fn mode() -> Mode {
    MODE.get().copied().unwrap_or_default()
}

pub fn data(message: fmt::Arguments<'_>) {
    if !mode().silent {
        print!("{message}");
    }
}

pub fn error(message: fmt::Arguments<'_>) {
    if !mode().silent {
        eprintln!("{message}");
    }
}

pub fn status(message: fmt::Arguments<'_>) {
    if !mode().silent && !mode().quiet {
        eprintln!("{message}");
    }
}

pub fn audit(level: u8, message: fmt::Arguments<'_>) {
    if mode().verbosity >= level {
        status(message);
    }
}

pub struct Progress {
    start: Instant,
    files: usize,
    bytes: u64,
    transferred: u64,
}

impl Progress {
    pub fn new(files: usize, bytes: u64) -> Self {
        Self {
            start: Instant::now(),
            files,
            bytes,
            transferred: 0,
        }
    }

    pub fn next(&self, index: usize, name: &str) {
        if self.files <= 100
            || index.is_multiple_of((self.files / 100).max(1))
            || index + 1 == self.files
            || mode().verbosity > 0
        {
            let rate = self.transferred as f64 / self.start.elapsed().as_secs_f64().max(0.001);
            let remaining = self.bytes.saturating_sub(self.transferred);
            let eta = if remaining == 0 {
                "0 s".to_owned()
            } else if rate == 0.0 {
                "calculating".to_owned()
            } else {
                format!("{:.1} s", remaining as f64 / rate)
            };
            status(format_args!(
                "[{}/{}] {} | {:.2} MiB/s | ETA {}",
                index + 1,
                self.files,
                name,
                rate / 1_048_576.0,
                eta
            ));
        }
    }

    pub fn transferred(&mut self, bytes: u64) {
        self.transferred = self.transferred.saturating_add(bytes);
    }

    pub fn statistics(&self) -> String {
        format!(
            "{} files, {} bytes in {:.2} s",
            self.files,
            self.transferred,
            self.start.elapsed().as_secs_f64()
        )
    }
}
