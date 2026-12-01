//! Structured logging with central secret redaction.
//!
//! All log output goes through [`RedactingMakeWriter`], which scrubs every
//! secret registered in the shared [`Redactor`] before bytes reach stderr.

use std::io::{self, Write};
use std::sync::{Arc, RwLock};

use configguard_domain::{Redactor, SecretValue};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// Shared, thread-safe redactor handle.
#[derive(Debug, Clone, Default)]
pub struct SharedRedactor(Arc<RwLock<Redactor>>);

impl SharedRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&self, secret: &SecretValue) {
        if let Ok(mut r) = self.0.write() {
            r.register(secret);
        }
    }

    pub fn redact(&self, text: &str) -> String {
        match self.0.read() {
            Ok(r) => r.redact(text),
            // A poisoned lock must fail closed: never emit unredacted text.
            Err(_) => "[log line suppressed: redactor unavailable]\n".to_string(),
        }
    }

    /// Redaction for structured reports (which are built without values):
    /// publicly-known dictionary words are not substituted.
    pub fn redact_report(&self, text: &str) -> String {
        match self.0.read() {
            Ok(r) => r.redact_except(text, |s| {
                configguard_analysis::strength::is_common_password(s)
                    || configguard_analysis::strength::is_default_credential(s)
            }),
            // A poisoned lock must fail closed: never emit unredacted text.
            Err(_) => "[log line suppressed: redactor unavailable]\n".to_string(),
        }
    }
}

/// `MakeWriter` that buffers each log event and writes it redacted.
#[derive(Debug, Clone)]
pub struct RedactingMakeWriter<W> {
    redactor: SharedRedactor,
    make_inner: W,
}

impl<W> RedactingMakeWriter<W> {
    pub fn new(redactor: SharedRedactor, make_inner: W) -> Self {
        RedactingMakeWriter {
            redactor,
            make_inner,
        }
    }
}

/// Per-event writer; flushes redacted content on drop.
#[derive(Debug)]
pub struct RedactingWriter<W: Write> {
    redactor: SharedRedactor,
    buf: Vec<u8>,
    inner: W,
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.buf);
        let redacted = self.redactor.redact(&text);
        self.buf.clear();
        self.inner.write_all(redacted.as_bytes())?;
        self.inner.flush()
    }
}

impl<W: Write> Drop for RedactingWriter<W> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl<'a, M> MakeWriter<'a> for RedactingMakeWriter<M>
where
    M: MakeWriter<'a>,
{
    type Writer = RedactingWriter<M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter {
            redactor: self.redactor.clone(),
            buf: Vec::with_capacity(256),
            inner: self.make_inner.make_writer(),
        }
    }
}

/// Install the global tracing subscriber (stderr, redacted). Safe to call once.
pub fn init(redactor: SharedRedactor, verbosity: u8, json: bool) {
    let default = match verbosity {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter =
        EnvFilter::try_from_env("CONFIGGUARD_LOG").unwrap_or_else(|_| EnvFilter::new(default));
    let writer = RedactingMakeWriter::new(redactor, io::stderr);
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_target(false);
    let _ = if json {
        builder.json().try_init()
    } else {
        builder.try_init()
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Sink {
        type Writer = Sink;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn log_events_are_redacted() {
        let redactor = SharedRedactor::new();
        redactor.register(&SecretValue::new("p4ssw0rd-very-secret"));
        let sink = Sink::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(RedactingMakeWriter::new(redactor, sink.clone()))
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(
                value = "p4ssw0rd-very-secret",
                "leaking p4ssw0rd-very-secret"
            );
        });
        let out = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(out.contains("[REDACTED]"), "{out}");
        assert!(!out.contains("p4ssw0rd-very-secret"), "{out}");
    }
}
