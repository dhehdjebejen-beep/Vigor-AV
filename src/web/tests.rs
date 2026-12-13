use super::*;
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    thread,
};

struct RunningServer {
    address: SocketAddr,
    cancellation: CancellationToken,
    handle: Option<thread::JoinHandle<io::Result<()>>>,
}

impl RunningServer {
    fn new(dashboard: Dashboard) -> Self {
        let server = DashboardServer::bind(0, dashboard).unwrap();
        let address = server.local_addr().unwrap();
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        let cancellation = CancellationToken::new();
        let token = cancellation.clone();
        let handle = Some(thread::spawn(move || server.run(&token)));
        Self {
            address,
            cancellation,
            handle,
        }
    }

    fn send(&self, request: &[u8]) -> String {
        let mut stream = TcpStream::connect(self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        // Rejections may close a socket before a deliberately oversized request
        // is fully sent. The response remains the evidence under test.
        let _ = stream.write_all(request);
        let _ = stream.shutdown(Shutdown::Write);
        let mut response = Vec::new();
        match stream.read_to_end(&mut response) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            Err(e) => panic!("response read failed: {e}"),
        }
        String::from_utf8(response).unwrap()
    }

    fn get(&self, path: &str) -> String {
        self.send(format!("GET {path} HTTP/1.1\r\nHost: {}\r\n\r\n", self.address).as_bytes())
    }

    fn upload(&self, name: &str, bytes: &[u8]) -> String {
        self.upload_as(name, bytes, "json")
    }

    fn upload_as(&self, name: &str, bytes: &[u8], format: &str) -> String {
        let query = if format == "json" {
            format!("name={name}")
        } else {
            format!("name={name}&format={format}")
        };
        let mut request = format!("POST /api/analyze?{query} HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/octet-stream\r\nX-Vigor-Request: 1\r\nContent-Length: {}\r\n\r\n", self.address, self.address, bytes.len()).into_bytes();
        request.extend_from_slice(bytes);
        self.send(&request)
    }

    fn chunked_body(response: &str) -> Vec<u8> {
        let (headers, mut body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.contains("Transfer-Encoding: chunked"));
        assert!(!headers.contains("Content-Length:"));
        let mut decoded = Vec::new();
        loop {
            let (length, remaining) = body.split_once("\r\n").unwrap();
            let length = usize::from_str_radix(length, 16).unwrap();
            body = remaining;
            if length == 0 {
                assert_eq!(body, "\r\n");
                return decoded;
            }
            let bytes = body.as_bytes();
            decoded.extend_from_slice(&bytes[..length]);
            assert_eq!(&bytes[length..length + 2], b"\r\n");
            body = std::str::from_utf8(&bytes[length + 2..]).unwrap();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.cancellation.cancel();
        if let Some(handle) = self.handle.take() {
            handle.join().unwrap().unwrap();
        }
    }
}

fn small_dashboard() -> Dashboard {
    Dashboard::new(
        Scanner::new(crate::ScanConfig {
            threads: 1,
            max_file_size: 4096,
            ..crate::ScanConfig::default()
        })
        .unwrap(),
    )
    .with_rules(
        RuleSet::compile(crate::masked!([
            40, 47, 54, 63, 122, 41, 35, 52, 46, 50, 63, 46, 51, 57, 122, 33, 122, 41, 46, 40, 51,
            52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 12, 19, 29, 21, 8, 5, 9, 3, 20, 14,
            18, 31, 14, 19, 25, 5, 9, 19, 29, 20, 27, 22, 120, 122, 57, 53, 52, 62, 51, 46, 51, 53,
            52, 96, 122, 126, 59, 122, 39
        ]))
        .unwrap(),
    )
}

#[test]
fn server_shutdown_interrupts_idle_headers_and_incomplete_uploads() {
    for partial_body in [false, true] {
        let server = RunningServer::new(small_dashboard());
        // Establish a healthy request first, then occupy the one connection
        // handler with a peer that deliberately keeps its write side open.
        assert!(server.get("/api/config").starts_with("HTTP/1.1 200"));
        let mut stalled = TcpStream::connect(server.address).unwrap();
        let request = if partial_body {
            format!(
                "POST /api/analyze?name=notes.txt HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/octet-stream\r\nX-Vigor-Request: 1\r\nContent-Length: 10\r\n\r\na",
                server.address, server.address
            )
        } else {
            "GET / HTTP/1.1\r\n".into()
        };
        stalled.write_all(request.as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(50));
        let started = std::time::Instant::now();
        drop(server);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "shutdown waited for the upload deadline"
        );
    }
}

#[test]
fn serves_self_contained_assets_and_analyzes_memory_uploads() {
    let server = RunningServer::new(small_dashboard());
    for (path, mime, marker) in [
        ("/", "text/html", "Drop a file"),
        ("/app.js", "text/javascript", "textContent"),
        ("/style.css", "text/css", "color-scheme:dark"),
        ("/api/config", "application/json", "max_upload_bytes"),
        ("/schema.js", "text/javascript", "VigorSchema"),
        (
            "/schema.json",
            "application/schema+json",
            "urn:vigor:report:1",
        ),
    ] {
        let response = server.get(path);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains(mime) && response.contains(marker));
        assert!(response.contains("Content-Security-Policy: default-src 'none'"));
        assert!(response.contains("Cache-Control: no-store"));
        assert!(!response.contains("Access-Control-Allow-Origin"));
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(
            !headers.contains("Content-Disposition:"),
            "dashboard assets must open inline"
        );
        if path == "/api/config" {
            assert!(!RunningServer::chunked_body(&response).is_empty());
        } else {
            let length: usize = headers
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(body.len(), length);
        }
    }
    let response = server.upload(
        "sample.txt",
        b"VIGOR_SYNTHETIC_SIGNAL https://example.invalid/path",
    );
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("yara.synthetic"));
    assert!(response.contains("example.invalid"));
    assert!(response.contains("\"database_configured\": false"));
    assert!(response.contains("\"sha256\""));
    assert!(server.upload("empty.bin", b"").starts_with("HTTP/1.1 200"));
    assert!(server.get("/../../MISSION.md").starts_with("HTTP/1.1 404"));
}

#[test]
fn empty_only_upload_configuration_accepts_empty_files_and_rejects_nonempty_files() {
    let scanner = Scanner::new(crate::ScanConfig {
        threads: 1,
        max_file_size: 0,
        ..crate::ScanConfig::default()
    })
    .unwrap();
    let server = RunningServer::new(Dashboard::new(scanner).with_rules(RuleSet::default()));
    let config =
        String::from_utf8(RunningServer::chunked_body(&server.get("/api/config"))).unwrap();
    assert!(config.contains("\"schema_version\": 1"));
    assert!(config.contains("\"max_upload_bytes\": 0"));
    assert!(server.upload("empty.txt", b"").starts_with("HTTP/1.1 200"));
    assert!(
        server
            .upload("nonempty.txt", b"x")
            .starts_with("HTTP/1.1 413")
    );
}

#[test]
fn http10_exports_use_close_delimited_bodies_without_chunk_framing() {
    let server = RunningServer::new(small_dashboard());
    let config = server.send(
        format!(
            "GET /api/config HTTP/1.0\r\nHost: {}\r\n\r\n",
            server.address
        )
        .as_bytes(),
    );
    let (headers, body) = config.split_once("\r\n\r\n").unwrap();
    assert!(!headers.contains("Transfer-Encoding:"));
    assert!(!headers.contains("Content-Length:"));
    assert!(headers.contains("Connection: close"));
    assert_eq!(
        body.as_bytes(),
        RunningServer::chunked_body(&server.get("/api/config"))
    );

    for (format, mime, prefix) in [
        ("json", "application/json", "{\"schema_version\":"),
        ("html", "text/html", "<!doctype html>"),
        ("csv", "text/csv", crate::report::CSV_COLUMNS),
    ] {
        let payload = "Notes https://example.invalid/évidence\n";
        let mut request = format!(
            "POST /api/analyze?name=sample.txt&format={format} HTTP/1.0\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/octet-stream\r\nX-Vigor-Request: 1\r\nContent-Length: {}\r\n\r\n",
            server.address, server.address, payload.len()
        )
        .into_bytes();
        request.extend_from_slice(payload.as_bytes());
        let response = server.send(&request);
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.0 200"), "{headers}");
        assert!(headers.contains(&format!("Content-Type: {mime}")));
        assert!(headers.contains("Connection: close"));
        assert!(!headers.contains("Transfer-Encoding:"));
        assert!(!headers.contains("Content-Length:"));
        assert!(body.starts_with(prefix));
        assert!(body.contains("sample.txt"));
        assert!(!body.ends_with("0\r\n\r\n"));
    }
}

#[test]
fn rejects_host_rebinding_cross_origin_ambiguous_lengths_and_oversized_headers() {
    use http::Request;
    let parse = |extra: &str| {
        Request::parse(
            format!("POST /api/analyze?name=a.bin HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n{extra}\r\n")
                .as_bytes(),
            8787,
            32,
        )
    };
    for extra in [
        "Content-Length: 33\r\n",
        "Content-Length: -1\r\n",
        "Content-Length: +1\r\n",
        "Content-Length: 1\r\ncontent-length: 1\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Origin: http://remote.invalid\r\n",
        "Origin: null\r\n",
        "Origin: http://127.0.0.1:8788\r\n",
        "Sec-Fetch-Site: cross-site\r\n",
        "Expect: 100-continue\r\n",
        "Bad Header: a\r\n",
        "Folded: a\r\n x\r\n",
    ] {
        assert!(parse(extra).is_err(), "accepted {extra}");
    }
    for host in [
        "remote.invalid:8787",
        "0.0.0.0:8787",
        "127.0.0.2:8787",
        "localhost:80",
        "127.0.0.1:8787.evil.invalid",
    ] {
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(
            Request::parse(request.as_bytes(), 8787, 32).unwrap_err().0,
            403
        );
    }
    assert!(Request::parse(b"GET / HTTP/1.1\r\n\r\n", 8787, 32).is_err());
    assert!(Request::parse(&vec![b'a'; 16385], 8787, 32).is_err());
    assert!(parse("Origin: http://127.0.0.1:8787\r\nContent-Length: 0\r\n").is_ok());
}

#[test]
fn malformed_uploads_do_not_terminate_listener_or_allow_local_path_reads() {
    let server = RunningServer::new(small_dashboard());
    let address = server.address;
    for (extra, body, expected) in [
        ("", "", 411),
        ("Content-Length: 0\r\n", "", 403),
        (
            "Content-Length: 0\r\nOrigin: http://evil.invalid\r\n",
            "",
            403,
        ),
        (
            "Content-Length: 0\r\nOrigin: SAME\r\nX-Vigor-Request: 1\r\nContent-Type: text/plain\r\n",
            "",
            415,
        ),
        ("Content-Length: 4097\r\n", "", 413),
        (
            "Content-Length: 3\r\nOrigin: SAME\r\nX-Vigor-Request: 1\r\nContent-Type: application/octet-stream\r\n",
            "ab",
            400,
        ),
    ] {
        let extra = extra.replace("SAME", &format!("http://{address}"));
        let response = server.send(
            format!(
                "POST /api/analyze?name=a.bin HTTP/1.1\r\nHost: {address}\r\n{extra}\r\n{body}"
            )
            .as_bytes(),
        );
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected}")),
            "{response}"
        );
    }
    for name in [
        "..%2FMISSION.md",
        "%2e%2e%5cMISSION.md",
        "C%3A%5Ctest",
        "%00bad",
        "%FF",
        "%",
        ".",
        "..",
        "a&path=MISSION.md",
    ] {
        assert!(
            server.upload(name, b"inert").starts_with("HTTP/1.1 400"),
            "accepted {name}"
        );
    }
    assert!(server.get("/").starts_with("HTTP/1.1 200"));
}

#[test]
fn upload_names_are_unicode_safe_and_remain_inert_in_json_and_dom() {
    assert_eq!(http::decode_name("caf%C3%A9.txt").unwrap(), "café.txt");
    assert!(http::decode_name(&"a".repeat(241)).is_err());
    let server = RunningServer::new(small_dashboard());
    let response = server.upload("%3Cimg%20onerror%3Dtest%3E.txt", b"plain data");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\\u003cimg onerror=test\\u003e.txt"));
    let json = String::from_utf8(RunningServer::chunked_body(&response)).unwrap();
    assert!(!json.contains(['<', '>', '&']));
    let javascript = include_str!("app.js");
    assert!(!javascript.contains("innerHTML") && !javascript.contains("insertAdjacentHTML"));
    assert!(!javascript.contains(crate::masked!([63, 44, 59, 54, 114])));
}

#[test]
fn bidi_upload_names_are_json_escaped_and_rendered_as_visible_controls() {
    let server = RunningServer::new(small_dashboard());
    let response = server.upload("invoice%E2%80%AEfdp.exe", b"ordinary synthetic text");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("invoice\\u202efdp.exe"));
    assert!(!response.contains('\u{202e}'));

    let javascript = include_str!("app.js");
    assert!(javascript.contains("RIGHT-TO-LEFT OVERRIDE"));
    assert!(javascript.contains("displayText(file.path)"));
}

#[test]
fn upload_report_format_can_be_exported_as_self_contained_html() {
    let server = RunningServer::new(small_dashboard());
    let response = server.upload_as("sample.txt", b"ordinary synthetic text", "html");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("Content-Type: text/html; charset=utf-8"));
    assert!(response.contains("Content-Disposition: attachment; filename=\"vigor-report.html\""));
    assert!(response.contains("Content-Security-Policy: default-src 'none'"));
    assert!(response.contains("<!doctype html>"));
    assert!(response.contains("VIGOR / STATIC ANALYSIS"));
    assert!(response.contains("ordinary synthetic text") || response.contains("No findings"));

    let csv = server.upload_as("sample.txt", b"ordinary synthetic text", "csv");
    assert!(csv.starts_with("HTTP/1.1 200"), "{csv}");
    assert!(csv.contains("Content-Type: text/csv; charset=utf-8"));
    assert!(csv.contains("Content-Disposition: attachment; filename=\"vigor-report.csv\""));
    assert!(csv.contains("schema_version,record_type,path,status,score,severity,size,sha256"));
    assert!(
        String::from_utf8(RunningServer::chunked_body(&csv))
            .unwrap()
            .starts_with(crate::report::CSV_COLUMNS)
    );
    assert!(
        String::from_utf8(RunningServer::chunked_body(&response))
            .unwrap()
            .contains("<!doctype html>")
    );

    for query in [
        "name=sample.txt&format=xml",
        "name=sample.txt&format=html&format=json",
        "name=sample.txt&format=csv&format=json",
        "name=sample.txt&format=threat-html&format=html",
        "name=sample.txt&format=threat-json&format=threat-csv",
        "name=sample.txt&extra=1",
    ] {
        let request = format!(
            "POST /api/analyze?{query} HTTP/1.1\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/octet-stream\r\nX-Vigor-Request: 1\r\nContent-Length: 0\r\n\r\n",
            server.address, server.address
        );
        assert!(
            server.send(request.as_bytes()).starts_with("HTTP/1.1 400"),
            "accepted {query}"
        );
    }
}

#[test]
fn threat_upload_exports_preserve_evidence_and_filter_clean_files_in_both_http_versions() {
    let server = RunningServer::new(small_dashboard());
    let name = "%3D%3Cimg%20data-probe%3D%22inert%22%3E%E2%80%AE.txt";
    let bytes = b"VIGOR_SYNTHETIC_SIGNAL https://example.invalid/evidence";
    for format in ["threat-json", "threat-html", "threat-csv"] {
        for http11 in [true, false] {
            let version = if http11 { "1.1" } else { "1.0" };
            let request = format!(
                "POST /api/analyze?name={name}&format={format} HTTP/{version}\r\nHost: {}\r\nOrigin: http://{}\r\nContent-Type: application/octet-stream\r\nX-Vigor-Request: 1\r\nContent-Length: {}\r\n\r\n{}",
                server.address,
                server.address,
                bytes.len(),
                std::str::from_utf8(bytes).unwrap()
            );
            let response = server.send(request.as_bytes());
            assert!(
                response.starts_with(&format!("HTTP/{version} 200")),
                "{response}"
            );
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(
                !headers.contains("data-probe"),
                "upload names must never enter headers"
            );
            let body = if http11 {
                String::from_utf8(RunningServer::chunked_body(&response)).unwrap()
            } else {
                assert!(!headers.contains("Transfer-Encoding:"));
                body.to_string()
            };
            assert!(body.contains("https://example.invalid/evidence"));
            match format {
                "threat-json" => {
                    assert!(!body.contains(['<', '>', '&']));
                    assert!(body.contains("\"view\": \"threats\""));
                    assert!(
                        body.contains("=\\u003cimg data-probe=\\\"inert\\\"\\u003e\\u202e.txt")
                    );
                }
                "threat-html" => {
                    assert!(body.contains("&lt;img data-probe=&quot;inert&quot;&gt;"));
                    assert!(!body.contains("<img data-probe"));
                    assert!(body.contains("⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧"));
                }
                _ => {
                    assert!(body.starts_with(crate::report::CSV_COLUMNS));
                    assert!(body.contains(r#"1,threat_file,"'="#));
                    assert!(body.contains("1,threat_ioc,"));
                }
            }
        }
        let response = server.upload_as("clean.txt", b"ordinary synthetic notes", format);
        assert!(response.starts_with("HTTP/1.1 200"));
        let body = String::from_utf8(RunningServer::chunked_body(&response)).unwrap();
        match format {
            "threat-json" => assert!(body.contains("\"files\": []")),
            "threat-html" => assert!(body.contains("No nonzero-score file verdicts")),
            _ => assert_eq!(body, crate::report::CSV_COLUMNS),
        }
    }
    assert!(server.get("/api/config").starts_with("HTTP/1.1 200"));
}

#[test]
fn external_rules_and_database_verdicts_reach_dashboard() {
    use crate::{
        db::{HashDatabase, IocRecord},
        hashes::StreamingHasher,
    };
    let bytes = b"VIGOR_SYNTHETIC_SIGNAL";
    let mut hasher = StreamingHasher::new();
    hasher.update(bytes);
    let database =
        HashDatabase::new([IocRecord::new(hasher.finalize().sha256, "synthetic feed")]).unwrap();
    let scanner = Scanner::new(crate::ScanConfig::default())
        .unwrap()
        .with_database(database);
    let external = crate::rules::ExternalRulePack::compile(crate::masked!([
        40, 47, 54, 63, 122, 63, 34, 46, 63, 40, 52, 59, 54, 5, 46, 63, 41, 46, 122, 33, 122, 41,
        46, 40, 51, 52, 61, 41, 96, 122, 126, 59, 122, 103, 122, 120, 12, 19, 29, 21, 8, 5, 9, 3,
        20, 14, 18, 31, 14, 19, 25, 5, 9, 19, 29, 20, 27, 22, 120, 122, 57, 53, 52, 62, 51, 46, 51,
        53, 52, 96, 122, 126, 59, 122, 39
    ]))
    .unwrap();
    let server = RunningServer::new(
        Dashboard::new(scanner)
            .with_rules(RuleSet::default())
            .with_external_rules(external.rules),
    );
    let response = server.upload("sample.bin", bytes);
    for expected in [
        "yara.external_test",
        "YARA-Forge / external",
        "db.sha256",
        "\"database_configured\": true",
        "\"score\": 100",
    ] {
        assert!(
            response.contains(expected),
            "missing {expected}: {response}"
        );
    }
    let response = server.upload("benign.txt", b"ordinary synthetic text");
    assert!(!response.contains("db.sha256") && !response.contains("yara.external_test"));
}
