use super::Dashboard;
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

const MAX_HEADERS: usize = 16 * 1024;
const READ_DEADLINE: Duration = Duration::from_secs(30);
const WRITE_DEADLINE: Duration = Duration::from_secs(30);
const IO_POLL_INTERVAL: Duration = Duration::from_millis(100);
const SECURITY: &str = "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\nContent-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n";

#[derive(Debug)]
pub(super) struct Rejection(pub u16, pub &'static str);
type Result<T> = std::result::Result<T, Rejection>;

#[derive(Debug)]
pub(super) struct Request {
    method: String,
    target: String,
    http11: bool,
    headers: BTreeMap<String, String>,
    length: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OutputFormat {
    Json,
    Html,
    Csv,
    ThreatJson,
    ThreatHtml,
    ThreatCsv,
}

impl OutputFormat {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "json" => Ok(Self::Json),
            "html" => Ok(Self::Html),
            "csv" => Ok(Self::Csv),
            "threat-json" => Ok(Self::ThreatJson),
            "threat-html" => Ok(Self::ThreatHtml),
            "threat-csv" => Ok(Self::ThreatCsv),
            _ => Err(Rejection(400, "unsupported report format")),
        }
    }
}

enum ResponseBody<'a> {
    Text(String),
    JsonDashboard(&'a Dashboard, Option<crate::ScanReport>),
    Html(crate::ScanReport),
    Csv(crate::ScanReport),
    ThreatJson(crate::ScanReport),
    ThreatHtml(crate::ScanReport),
    ThreatCsv(crate::ScanReport),
}

struct Response<'a> {
    mime: &'static str,
    body: ResponseBody<'a>,
    chunked: bool,
}

impl Request {
    pub(super) fn parse(bytes: &[u8], port: u16, limit: usize) -> Result<Self> {
        if bytes.len() > MAX_HEADERS {
            return Err(Rejection(431, "request headers too large"));
        }
        if !bytes.is_ascii() {
            return Err(Rejection(400, "headers must be ASCII"));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Rejection(400, "invalid headers"))?;
        let mut lines = text
            .strip_suffix("\r\n\r\n")
            .ok_or(Rejection(400, "incomplete headers"))?
            .split("\r\n");
        let parts: Vec<_> = lines.next().unwrap_or_default().split(' ').collect();
        if parts.len() != 3
            || !matches!(parts[2], "HTTP/1.1" | "HTTP/1.0")
            || !parts[1].starts_with('/')
            || parts[1].starts_with("//")
            || parts
                .iter()
                .any(|p| p.is_empty() || p.bytes().any(|b| b.is_ascii_control()))
        {
            return Err(Rejection(400, "invalid request line"));
        }
        let mut headers = BTreeMap::new();
        for (n, line) in lines.enumerate() {
            if n >= 64 {
                return Err(Rejection(431, "too many headers"));
            }
            let (name, value) = line
                .split_once(':')
                .ok_or(Rejection(400, "invalid header"))?;
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
            {
                return Err(Rejection(400, "invalid header"));
            }
            if headers
                .insert(name.to_ascii_lowercase(), value.trim().to_owned())
                .is_some()
            {
                return Err(Rejection(400, "duplicate header"));
            }
        }
        let host = headers.get("host").ok_or(Rejection(400, "Host required"))?;
        let allowed = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
        if !(allowed.iter().any(|h| host.eq_ignore_ascii_case(h))
            || port == 80 && matches!(host.as_str(), "127.0.0.1" | "localhost"))
        {
            return Err(Rejection(403, "loopback Host required"));
        }
        if let Some(origin) = headers.get("origin")
            && !origin.eq_ignore_ascii_case(&format!("http://{host}"))
        {
            return Err(Rejection(403, "same origin required"));
        }
        if headers
            .get("sec-fetch-site")
            .is_some_and(|v| !matches!(v.as_str(), "same-origin" | "none"))
        {
            return Err(Rejection(403, "cross-site requests forbidden"));
        }
        if headers.contains_key("transfer-encoding") {
            return Err(Rejection(400, "transfer encoding unsupported"));
        }
        if headers.contains_key("expect") {
            return Err(Rejection(417, "Expect unsupported"));
        }
        let length = if let Some(value) = headers.get("content-length") {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Rejection(400, "invalid Content-Length"));
            }
            value
                .parse::<usize>()
                .map_err(|_| Rejection(413, "upload too large"))?
        } else {
            0
        };
        if length > limit {
            return Err(Rejection(413, "upload too large"));
        }
        Ok(Self {
            method: parts[0].into(),
            target: parts[1].into(),
            http11: parts[2] == "HTTP/1.1",
            headers,
            length,
        })
    }

    fn upload(&self) -> Result<(String, OutputFormat)> {
        if self.method != "POST" {
            return Err(Rejection(405, "POST required"));
        }
        if !self.headers.contains_key("content-length") {
            return Err(Rejection(411, "Content-Length required"));
        }
        if !self.headers.contains_key("origin")
            || self.headers.get("x-vigor-request").map(String::as_str) != Some("1")
        {
            return Err(Rejection(403, "same-origin upload header required"));
        }
        if self.headers.get("content-type").map(String::as_str) != Some("application/octet-stream")
        {
            return Err(Rejection(415, "application/octet-stream required"));
        }
        let query = self
            .target
            .strip_prefix("/api/analyze?")
            .ok_or(Rejection(400, "filename required"))?;
        let mut name = None;
        let mut format = None;
        for parameter in query.split('&') {
            let (key, value) = parameter
                .split_once('=')
                .ok_or(Rejection(400, "invalid query"))?;
            match key {
                "name" if name.is_none() => name = Some(value),
                "name" => return Err(Rejection(400, "duplicate filename")),
                "format" if format.is_none() => format = Some(OutputFormat::parse(value)?),
                "format" => return Err(Rejection(400, "duplicate report format")),
                _ => return Err(Rejection(400, "unsupported query parameter")),
            }
        }
        // Split the raw query before decoding the filename, exactly once. A
        // filename containing percent sequences must never select an exporter.
        let name = decode_name(name.ok_or(Rejection(400, "filename required"))?)?;
        Ok((name, format.unwrap_or(OutputFormat::Json)))
    }
}

pub(super) fn decode_name(value: &str) -> Result<String> {
    if value.len() > 2048 {
        return Err(Rejection(400, "filename too long"));
    }
    let bytes = value.as_bytes();
    let mut decoded = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes
                .get(i + 1..i + 3)
                .ok_or(Rejection(400, "invalid filename encoding"))?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return Err(Rejection(400, "invalid filename encoding"));
            }
            let part = std::str::from_utf8(hex)
                .map_err(|_| Rejection(400, "invalid filename encoding"))?;
            decoded.push(
                u8::from_str_radix(part, 16)
                    .map_err(|_| Rejection(400, "invalid filename encoding"))?,
            );
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let name = String::from_utf8(decoded).map_err(|_| Rejection(400, "filename must be UTF-8"))?;
    if name.is_empty()
        || name.len() > 240
        || name == "."
        || name == ".."
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':' | '?' | '#' | '&'))
    {
        return Err(Rejection(400, "a single filename is required"));
    }
    Ok(name)
}

pub(super) fn handle(
    stream: &mut TcpStream,
    port: u16,
    dashboard: &Dashboard,
    cancellation: &crate::CancellationToken,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let mut stream = Connection {
        stream,
        cancellation,
        deadline: Instant::now() + READ_DEADLINE,
    };
    let result = receive(&mut stream, port, dashboard);
    // Shutdown must not try to send an error response to an abandoned upload.
    stream.deadline = Instant::now() + WRITE_DEADLINE;
    stream.check_remaining()?;
    match result {
        Ok(Response {
            mime,
            body,
            chunked,
        }) => match body {
            ResponseBody::Text(body) => respond(&mut stream, 200, mime, body.as_bytes()),
            ResponseBody::JsonDashboard(dashboard, scan) => {
                respond_streamed(&mut stream, 200, mime, chunked, |out| {
                    dashboard.write_json(scan.as_ref(), out)
                })
            }
            ResponseBody::Html(scan) => respond_streamed(&mut stream, 200, mime, chunked, |out| {
                crate::report::write_html(&scan, out)
            }),
            ResponseBody::Csv(scan) => respond_streamed(&mut stream, 200, mime, chunked, |out| {
                crate::report::write_csv(&scan, out)
            }),
            ResponseBody::ThreatHtml(scan) => {
                respond_streamed(&mut stream, 200, mime, chunked, |out| {
                    crate::report::write_threat_html(&scan, out)
                })
            }
            ResponseBody::ThreatJson(scan) => {
                respond_streamed(&mut stream, 200, mime, chunked, |out| {
                    crate::report::write_threat_json(&scan, out)
                })
            }
            ResponseBody::ThreatCsv(scan) => {
                respond_streamed(&mut stream, 200, mime, chunked, |out| {
                    crate::report::write_threat_csv(&scan, out)
                })
            }
        },
        Err(Rejection(code, message)) => {
            let mut body = String::from("{\"error\": ");
            crate::report::json_string(&mut body, message);
            body.push('}');
            respond(
                &mut stream,
                code,
                "application/json; charset=utf-8",
                body.as_bytes(),
            )
        }
    }
}

fn receive<'a>(
    stream: &mut impl Read,
    port: u16,
    dashboard: &'a Dashboard,
) -> Result<Response<'a>> {
    // A bounded BufReader consumes headers efficiently without losing body bytes.
    let mut reader = io::BufReader::with_capacity(8192, stream);
    let mut headers = Vec::new();
    use io::BufRead;
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= MAX_HEADERS {
            return Err(Rejection(431, "request headers too large"));
        }
        let available = reader.fill_buf().map_err(read_error)?;
        if available.is_empty() {
            return Err(Rejection(400, "incomplete headers"));
        }
        let count = available
            .iter()
            .position(|&b| b == b'\n')
            .map_or(available.len(), |n| n + 1)
            .min(MAX_HEADERS - headers.len());
        headers.extend_from_slice(&available[..count]);
        reader.consume(count);
    }
    let request = Request::parse(&headers, port, dashboard.upload_limit())?;
    if request.method == "GET" {
        if request.length != 0 {
            return Err(Rejection(400, "GET body unsupported"));
        }
        let (mime, body) = match request.target.as_str() {
            "/" => Ok((
                "text/html; charset=utf-8",
                ResponseBody::Text(include_str!("index.html").into()),
            )),
            "/app.js" => Ok((
                "text/javascript; charset=utf-8",
                ResponseBody::Text(include_str!("app.js").into()),
            )),
            "/style.css" => Ok((
                "text/css; charset=utf-8",
                ResponseBody::Text(include_str!("style.css").into()),
            )),
            "/schema.js" => Ok((
                "text/javascript; charset=utf-8",
                ResponseBody::Text(include_str!("schema.js").into()),
            )),
            "/schema.json" => Ok((
                "application/schema+json; charset=utf-8",
                ResponseBody::Text(crate::report::JSON_SCHEMA.into()),
            )),
            "/api/config" => Ok((
                "application/json; charset=utf-8",
                ResponseBody::JsonDashboard(dashboard, None),
            )),
            _ => Err(Rejection(404, "route not found")),
        }?;
        return Ok(Response {
            mime,
            body,
            chunked: request.http11,
        });
    }
    if !request.target.starts_with("/api/analyze?") {
        return Err(Rejection(404, "route not found"));
    }
    let (name, output_format) = request.upload()?;
    let mut bytes = vec![0; request.length];
    let mut filled = 0;
    while filled < bytes.len() {
        let end = bytes.len().min(filled + 16 * 1024);
        let read = reader.read(&mut bytes[filled..end]).map_err(read_error)?;
        if read == 0 {
            return Err(Rejection(400, "truncated upload"));
        }
        filled += read;
    }
    let scan = dashboard
        .analyze(&name, &bytes)
        .map_err(|_| Rejection(500, "analysis failed"))?;
    let (mime, body) = match output_format {
        OutputFormat::Json => (
            "application/json; charset=utf-8",
            ResponseBody::JsonDashboard(dashboard, Some(scan)),
        ),
        OutputFormat::Html => ("text/html; charset=utf-8", ResponseBody::Html(scan)),
        OutputFormat::Csv => ("text/csv; charset=utf-8", ResponseBody::Csv(scan)),
        OutputFormat::ThreatJson => (
            "application/json; charset=utf-8",
            ResponseBody::ThreatJson(scan),
        ),
        OutputFormat::ThreatHtml => ("text/html; charset=utf-8", ResponseBody::ThreatHtml(scan)),
        OutputFormat::ThreatCsv => ("text/csv; charset=utf-8", ResponseBody::ThreatCsv(scan)),
    };
    Ok(Response {
        mime,
        body,
        chunked: request.http11,
    })
}

fn read_error(error: io::Error) -> Rejection {
    if matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) {
        Rejection(408, "request deadline exceeded")
    } else {
        Rejection(400, "request read failed")
    }
}

/// Socket timeouts alone reset after each successful operation. A trickling
/// peer could otherwise occupy this serial server indefinitely while reading a
/// large export. Bound each complete I/O phase and poll cancellation even when
/// no bytes arrive or the peer stops consuming output.
struct Connection<'a> {
    stream: &'a mut TcpStream,
    cancellation: &'a crate::CancellationToken,
    deadline: Instant,
}

impl Connection<'_> {
    fn check_remaining(&self) -> io::Result<Duration> {
        if self.cancellation.is_cancelled() {
            // Interrupted would be retried forever by Write::write_all.
            return Err(io::ErrorKind::ConnectionAborted.into());
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }

    fn timeout(&self) -> io::Result<Duration> {
        Ok(self
            .check_remaining()?
            .min(IO_POLL_INTERVAL)
            .max(Duration::from_millis(1)))
    }
}

fn retryable_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

impl Read for Connection<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        loop {
            self.stream.set_read_timeout(Some(self.timeout()?))?;
            match self.stream.read(bytes) {
                Err(error) if retryable_io(&error) => continue,
                result => return result,
            }
        }
    }
}

impl Write for Connection<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        loop {
            self.stream.set_write_timeout(Some(self.timeout()?))?;
            match self.stream.write(bytes) {
                Err(error) if retryable_io(&error) => continue,
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_remaining()?;
        self.stream.flush()
    }
}

fn respond(stream: &mut impl Write, status: u16, mime: &str, bytes: &[u8]) -> io::Result<()> {
    let reason = reason_phrase(status);
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n{SECURITY}\r\n",
        bytes.len()
    )?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn respond_streamed(
    stream: &mut impl Write,
    status: u16,
    mime: &str,
    chunked: bool,
    render: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<()> {
    let reason = reason_phrase(status);
    // HTTP/1.0 clients cannot decode transfer coding. Bound the writer in both
    // modes and let closing the connection delimit the legacy response body.
    let version = if chunked { "1.1" } else { "1.0" };
    let transfer = if chunked {
        "Transfer-Encoding: chunked\r\n"
    } else {
        ""
    };
    let download_headers = match mime {
        "text/html; charset=utf-8" => {
            "Content-Disposition: attachment; filename=\"vigor-report.html\"\r\nX-Download-Options: noopen\r\n"
        }
        "text/csv; charset=utf-8" => {
            "Content-Disposition: attachment; filename=\"vigor-report.csv\"\r\nX-Download-Options: noopen\r\n"
        }
        _ => "",
    };
    write!(
        stream,
        "HTTP/{version} {status} {reason}\r\nContent-Type: {mime}\r\n{transfer}Connection: close\r\n{download_headers}{SECURITY}\r\n"
    )?;
    {
        let body = ResponseWriter { stream, chunked };
        let mut buffer = io::BufWriter::with_capacity(16 * 1024, body);
        let result = render(&mut buffer).and_then(|()| buffer.flush());
        // Do not let BufWriter's destructor publish an incomplete tail or retry
        // a failed chunk: the next bytes could be interpreted as chunk framing.
        let _ = buffer.into_parts();
        result?;
    }
    if chunked {
        stream.write_all(b"0\r\n\r\n")?;
    }
    stream.flush()
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

struct ResponseWriter<'a, W: Write> {
    stream: &'a mut W,
    chunked: bool,
}

impl<W: Write> Write for ResponseWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if !self.chunked {
            return self.stream.write(&bytes[..bytes.len().min(16 * 1024)]);
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        // BufWriter can bypass its buffer for a large borrowed string. Split
        // those writes too, without allocating or requiring UTF-8 boundaries.
        for chunk in bytes.chunks(16 * 1024) {
            write!(self.stream, "{:x}\r\n", chunk.len())?;
            self.stream.write_all(chunk)?;
            self.stream.write_all(b"\r\n")?;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_query_decodes_filename_once_and_keeps_export_selection_independent() {
        let parse = |query: &str| {
            let headers = format!(
                "POST /api/analyze?{query} HTTP/1.1\r\nHost: localhost:8787\r\nOrigin: http://localhost:8787\r\nContent-Type: application/octet-stream\r\nX-Vigor-Request: 1\r\nContent-Length: 0\r\n\r\n"
            );
            Request::parse(headers.as_bytes(), 8787, 0)?.upload()
        };
        let encoded = "report%2526format%253Dcsv%2B%3D.txt";
        let expected_name = "report%26format%3Dcsv+=.txt";
        assert_eq!(
            parse(&format!("name={encoded}")).unwrap(),
            (expected_name.into(), OutputFormat::Json)
        );
        for (value, format) in [
            ("json", OutputFormat::Json),
            ("html", OutputFormat::Html),
            ("csv", OutputFormat::Csv),
            ("threat-json", OutputFormat::ThreatJson),
            ("threat-html", OutputFormat::ThreatHtml),
            ("threat-csv", OutputFormat::ThreatCsv),
        ] {
            for query in [
                format!("name={encoded}&format={value}"),
                format!("format={value}&name={encoded}"),
            ] {
                assert_eq!(parse(&query).unwrap(), (expected_name.into(), format));
            }
        }
        for query in [
            "name=a&format=threat-json&%66ormat=csv",
            "name=a&format=threat-json&format=threat-json",
            "name=a&format=threat-json&format=csv",
            "name=a&format=threat-json&name=b",
            "name=a%26format%3Dcsv&format=threat-json",
            "name=a&format=threat%2Djson",
            "name=a&format=THREAT-JSON",
            "name=a&format=threat-json&",
            "format=threat-json",
            "name=a&format=",
        ] {
            assert_eq!(parse(query).unwrap_err().0, 400, "accepted {query}");
        }
    }

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn cancelled_and_expired_connections_never_publish_or_consume_bytes() {
        for cancelled in [false, true] {
            let (mut client, mut server) = socket_pair();
            client.write_all(b"unconsumed").unwrap();
            let cancellation = crate::CancellationToken::new();
            if cancelled {
                cancellation.cancel();
            }
            let mut connection = Connection {
                stream: &mut server,
                cancellation: &cancellation,
                deadline: if cancelled {
                    Instant::now() + Duration::from_secs(5)
                } else {
                    Instant::now()
                },
            };
            let expected = if cancelled {
                io::ErrorKind::ConnectionAborted
            } else {
                io::ErrorKind::TimedOut
            };
            assert_eq!(connection.read(&mut [0; 1]).unwrap_err().kind(), expected);
            assert_eq!(
                connection.write_all(b"unpublished").unwrap_err().kind(),
                expected
            );
            assert_eq!(connection.flush().unwrap_err().kind(), expected);
            // The rejected read must leave even already-buffered socket input
            // untouched. No output can leak after cancellation or a deadline.
            let mut unread = [0; 10];
            server.read_exact(&mut unread).unwrap();
            assert_eq!(&unread, b"unconsumed");
            client.set_nonblocking(true).unwrap();
            assert_eq!(
                client.read(&mut [0; 1]).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn idle_connection_read_obeys_the_absolute_deadline() {
        let (_client, mut server) = socket_pair();
        let cancellation = crate::CancellationToken::new();
        let deadline = Instant::now() + Duration::from_millis(20);
        let mut connection = Connection {
            stream: &mut server,
            cancellation: &cancellation,
            deadline,
        };
        let error = connection.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(Instant::now() >= deadline);
        assert_eq!(read_error(error).0, 408);
    }

    #[test]
    fn successful_reads_and_writes_do_not_extend_connection_deadlines() {
        let (mut client, mut server) = socket_pair();
        let cancellation = crate::CancellationToken::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut connection = Connection {
            stream: &mut server,
            cancellation: &cancellation,
            deadline,
        };
        for _ in 0..3 {
            client.write_all(b"input").unwrap();
            let mut input = [0; 5];
            connection.read_exact(&mut input).unwrap();
            assert_eq!(&input, b"input");
            connection.write_all(b"output").unwrap();
            connection.flush().unwrap();
            let mut output = [0; 6];
            client.read_exact(&mut output).unwrap();
            assert_eq!(&output, b"output");
            assert_eq!(connection.deadline, deadline);
        }
        cancellation.cancel();
        assert_eq!(
            connection.write_all(b"tail").unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }

    #[test]
    fn cancellation_interrupts_an_active_response_without_finishing_its_body() {
        let (_client, mut server) = socket_pair();
        let cancellation = crate::CancellationToken::new();
        let token = cancellation.clone();
        let (started, ready) = std::sync::mpsc::channel();
        let (finished, result) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut connection = Connection {
                stream: &mut server,
                cancellation: &token,
                deadline: Instant::now() + Duration::from_secs(5),
            };
            let error = (|| -> io::Result<()> {
                let bytes = [b'x'; 16 * 1024];
                connection.write_all(&bytes)?;
                started.send(()).unwrap();
                // The client deliberately never drains the socket. Only a
                // cancellation or the absolute deadline may end this response.
                loop {
                    connection.write_all(&bytes)?;
                }
            })()
            .unwrap_err();
            finished.send(error.kind()).unwrap();
        });
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        cancellation.cancel();
        assert_eq!(
            result.recv_timeout(Duration::from_secs(2)).unwrap(),
            io::ErrorKind::ConnectionAborted
        );
        worker.join().unwrap();
    }

    #[test]
    fn large_unicode_responses_have_bounded_chunks_and_exact_framing() {
        let payload = "é😀".repeat(65_536);
        let mut response = Vec::new();
        respond_streamed(&mut response, 200, "text/csv; charset=utf-8", true, |out| {
            out.write_all(payload.as_bytes())?;
            out.write_all(b"tail")
        })
        .unwrap();
        let boundary = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let headers = std::str::from_utf8(&response[..boundary]).unwrap();
        assert!(headers.contains("Transfer-Encoding: chunked"));
        assert!(headers.contains("filename=\"vigor-report.csv\""));
        assert!(!headers.contains("Content-Length:"));
        let mut body = &response[boundary + 4..];
        let mut decoded = Vec::new();
        let mut chunks = 0;
        loop {
            let end = body.windows(2).position(|w| w == b"\r\n").unwrap();
            let length =
                usize::from_str_radix(std::str::from_utf8(&body[..end]).unwrap(), 16).unwrap();
            body = &body[end + 2..];
            if length == 0 {
                assert_eq!(body, b"\r\n");
                break;
            }
            assert!(length <= 16 * 1024);
            decoded.extend_from_slice(&body[..length]);
            assert_eq!(&body[length..length + 2], b"\r\n");
            body = &body[length + 2..];
            chunks += 1;
        }
        assert!(chunks > 1);
        assert_eq!(
            String::from_utf8(decoded).unwrap(),
            format!("{payload}tail")
        );
    }

    #[test]
    fn legacy_response_streaming_bounds_writes_and_preserves_unicode_with_short_writes() {
        #[derive(Default)]
        struct ShortWriter {
            bytes: Vec<u8>,
            largest_write: usize,
        }

        impl Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.largest_write = self.largest_write.max(bytes.len());
                let count = bytes.len().min(97);
                self.bytes.extend_from_slice(&bytes[..count]);
                Ok(count)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let payload = "é😀".repeat(65_536);
        let mut writer = ShortWriter::default();
        respond_streamed(&mut writer, 200, "text/csv; charset=utf-8", false, |out| {
            out.write_all(payload.as_bytes())?;
            out.write_all(b"tail")
        })
        .unwrap();
        assert!(writer.largest_write <= 16 * 1024);
        let response = String::from_utf8(writer.bytes).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.0 200"));
        assert!(headers.contains("filename=\"vigor-report.csv\""));
        assert!(!headers.contains("Transfer-Encoding:") && !headers.contains("Content-Length:"));
        assert_eq!(body, format!("{payload}tail"));
    }

    #[test]
    fn incomplete_exports_never_emit_a_successful_chunk_terminator() {
        let mut response = Vec::new();
        let error = respond_streamed(&mut response, 200, "application/json", true, |out| {
            out.write_all(b"{\"partial\":")?;
            Err(io::ErrorKind::BrokenPipe.into())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert!(!response.ends_with(b"0\r\n\r\n"));
        assert!(response.ends_with(b"\r\n\r\n"));
        let boundary = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert_eq!(response.len(), boundary + 4, "discard the uncommitted body");

        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        assert_eq!(
            respond_streamed(&mut Broken, 200, "application/json", true, |_| Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn failed_response_writes_are_never_replayed_as_a_second_chunk() {
        #[derive(Default)]
        struct FailOnce {
            bytes: Vec<u8>,
            body: bool,
            failed: bool,
            calls_after_failure: usize,
        }
        impl Write for FailOnce {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.failed {
                    self.calls_after_failure += 1;
                } else if self.body {
                    self.failed = true;
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.bytes.extend_from_slice(bytes);
                self.body |= self.bytes.ends_with(b"\r\n\r\n");
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                if self.failed {
                    self.calls_after_failure += 1;
                }
                Ok(())
            }
        }
        for chunked in [false, true] {
            let mut writer = FailOnce::default();
            let error = respond_streamed(&mut writer, 200, "application/json", chunked, |out| {
                out.write_all(b"{\"complete\":true}")
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
            assert!(writer.failed);
            assert_eq!(writer.calls_after_failure, 0);
            assert!(!writer.bytes.ends_with(b"0\r\n\r\n"));
        }
    }
}
