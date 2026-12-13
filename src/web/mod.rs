//! Local-only HTTP dashboard. Uploads and decoded data remain in memory.
//! Requests are handled serially with byte/time ceilings and no worker backlog
//! in the process. The OS owns the bounded TCP listen queue.
mod http;
#[cfg(test)]
mod tests;

use std::{
    io::{self, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    time::Duration,
};

use crate::{
    CancellationToken, Finding, RuleSet, ScanReport, Scanner, Severity, builtin_rules, report,
};

pub const MAX_UPLOAD_BYTES: usize = 32 * 1024 * 1024;

pub struct Dashboard {
    scanner: Scanner,
    packs: Vec<(&'static str, RuleSet)>,
}

impl Dashboard {
    pub fn new(scanner: Scanner) -> Self {
        Self {
            scanner,
            packs: vec![("Built-in YARA", builtin_rules())],
        }
    }

    pub fn with_rules(mut self, rules: RuleSet) -> Self {
        self.packs[0] = ("Local YARA", rules);
        self
    }

    pub fn with_external_rules(mut self, rules: RuleSet) -> Self {
        self.packs.push(("YARA-Forge / external", rules));
        self
    }

    pub fn upload_limit(&self) -> usize {
        self.scanner
            .config()
            .max_file_size
            .min(MAX_UPLOAD_BYTES as u64) as usize
    }

    pub fn analyze(&self, name: &str, bytes: &[u8]) -> io::Result<ScanReport> {
        if bytes.len() > self.upload_limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "upload size limit exceeded",
            ));
        }
        let started = std::time::Instant::now();
        let mut scan = self.scanner.scan_bytes(name, bytes)?;
        let file = scan
            .files
            .first_mut()
            .ok_or_else(|| io::Error::other("missing upload verdict"))?;
        if matches!(file.status, crate::FileStatus::Scanned) {
            for (source, rules) in &self.packs {
                for matched in rules.scan_summary(bytes) {
                    let score = crate::rules::severity_score(
                        matched.meta.get("severity").map(String::as_str),
                    );
                    file.score = file.score.max(score);
                    file.findings.push(Finding {
                        engine: "signature-rules".into(),
                        rule_id: format!("yara.{}", matched.rule),
                        offset: matched.offsets.values().flatten().min().map(|&n| n as u64),
                        explanation: format!(
                            "{source}: {} (matched {})",
                            matched.rule,
                            matched.matched_strings.join(", ")
                        ),
                    });
                }
            }
            file.severity = Severity::from_score(file.score);
        }
        file.elapsed = started.elapsed();
        scan.elapsed = started.elapsed();
        scan.summary.max_score = file.score;
        Ok(scan)
    }

    fn write_json<W: Write + ?Sized>(
        &self,
        scan: Option<&ScanReport>,
        out: &mut W,
    ) -> io::Result<()> {
        write!(
            out,
            "{{\"schema_version\": 1, \"max_upload_bytes\": {}, \"database_configured\": {}, \"rule_packs\": [",
            self.upload_limit(),
            self.scanner.database_configured()
        )?;
        for (n, (source, rules)) in self.packs.iter().enumerate() {
            if n != 0 {
                out.write_all(b",")?;
            }
            out.write_all(b"{\"source\": ")?;
            report::write_json_string(out, source)?;
            write!(out, ", \"rules\": {}}}", rules.rules.len())?;
        }
        out.write_all(b"]")?;
        if let Some(scan) = scan {
            out.write_all(b", \"report\": ")?;
            report::write_json(scan, out)?;
        }
        out.write_all(b"}")
    }
}

pub struct DashboardServer {
    listener: TcpListener,
    dashboard: Dashboard,
}

impl DashboardServer {
    /// No caller-supplied host: this listener can only bind IPv4 loopback.
    /// Port zero requests an ephemeral port for embedded use and tests.
    pub fn bind(port: u16, dashboard: Dashboard) -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            dashboard,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn run(&self, cancellation: &CancellationToken) -> io::Result<()> {
        let port = self.local_addr()?.port();
        while !cancellation.is_cancelled() {
            match self.listener.accept() {
                Ok((mut stream, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    // An individual reset, malformed request, or expired deadline
                    // must not terminate the listener for subsequent uploads.
                    let _ = http::handle(&mut stream, port, &self.dashboard, cancellation);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::park_timeout(Duration::from_millis(10));
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}
