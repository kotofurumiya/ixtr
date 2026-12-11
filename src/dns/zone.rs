use std::fmt;
use std::path::Path;
use std::str::FromStr;

use thiserror::Error;

use crate::dns::dns_message::Domain;
use crate::dns::dns_message::RecordClass;
use crate::dns::dns_message::RecordType;

/// Error type for zone file operations.
#[derive(Debug, Error)]
pub enum ZoneError {
    #[error("parse error at line {line}: {message}")]
    ParseError { line: usize, message: String },

    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("HTTP error: {0}")]
    HttpError(String),

    #[error("missing $ORIGIN directive")]
    MissingOrigin,

    /// $INCLUDE is intentionally unsupported for security and simplicity.
    #[error("$INCLUDE is not supported")]
    IncludeNotSupported,
}

/// A single resource record in master file (text) format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRecord {
    /// Absolute domain name (trailing dot stripped per Domain convention).
    pub name: Domain,
    pub ttl: u32,
    pub class: RecordClass,
    pub rtype: RecordType,
    /// Master file rdata string, e.g. "192.0.2.1" or "10 mail.example.com.".
    pub rdata: String,
}

/// A DNS zone file in RFC 1035 master file format.
#[derive(Debug, Clone)]
pub struct ZoneFile {
    pub origin: Domain,
    pub default_ttl: u32,
    pub records: Vec<ZoneRecord>,
}

impl fmt::Display for ZoneFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "$ORIGIN {}.", self.origin)?;
        writeln!(f, "$TTL {}", self.default_ttl)?;
        for record in &self.records {
            writeln!(
                f,
                "{}. {} {} {} {}",
                record.name, record.ttl, record.class, record.rtype, record.rdata
            )?;
        }
        Ok(())
    }
}

impl ZoneFile {
    /// Reads and parses the zone file at `path`. See [`ZoneFile::parse`] for
    /// the meaning of `origin`.
    pub fn from_file(path: impl AsRef<Path>, origin: Option<Domain>) -> Result<Self, ZoneError> {
        Self::parse(&std::fs::read_to_string(path)?, origin)
    }

    /// Fetches and parses the zone file at `url`. A non-success HTTP status is
    /// an error. See [`ZoneFile::parse`] for the meaning of `origin`.
    pub async fn from_url(url: &str, origin: Option<Domain>) -> Result<Self, ZoneError> {
        let http_err = |e: reqwest::Error| ZoneError::HttpError(e.to_string());
        // Some servers, www.internic.net among them, answer 403 to requests
        // that carry no User-Agent.
        let client = reqwest::Client::builder()
            .user_agent(concat!("ixtr/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(http_err)?;
        let text = client
            .get(url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(http_err)?
            .text()
            .await
            .map_err(http_err)?;
        Self::parse(&text, origin)
    }

    /// Parses master file text.
    ///
    /// `origin` is the origin in effect before any `$ORIGIN` directive, the
    /// one RFC 1035 §5.1 leaves to the loading context; a root hints file,
    /// for instance, has no `$ORIGIN` and is read with the root as origin.
    /// With `None`, the text itself must set the origin, or parsing fails
    /// with [`ZoneError::MissingOrigin`].
    pub fn parse(s: &str, origin: Option<Domain>) -> Result<Self, ZoneError> {
        let logical_lines = preprocess(s)?;

        let mut state = ParseState {
            origin,
            default_ttl: None,
            last_name: None,
            last_ttl: None,
        };
        let mut records = Vec::new();

        for line in &logical_lines {
            if line.tokens.is_empty() {
                continue;
            }

            match line.tokens[0].as_str() {
                "$ORIGIN" => {
                    let domain_str = line.tokens.get(1).ok_or_else(|| ZoneError::ParseError {
                        line: line.line_number,
                        message: "$ORIGIN requires a domain argument".into(),
                    })?;
                    let origin = Domain::new(domain_str);
                    state.last_name = None;
                    state.origin = Some(origin);
                }
                "$TTL" => {
                    let ttl_str = line.tokens.get(1).ok_or_else(|| ZoneError::ParseError {
                        line: line.line_number,
                        message: "$TTL requires a value argument".into(),
                    })?;
                    let ttl = parse_ttl(ttl_str).ok_or_else(|| ZoneError::ParseError {
                        line: line.line_number,
                        message: format!("invalid $TTL value: {ttl_str}"),
                    })?;
                    state.default_ttl = Some(ttl);
                }
                "$INCLUDE" => return Err(ZoneError::IncludeNotSupported),
                _ => {
                    let record = parse_record_line(line, &mut state)?;
                    records.push(record);
                }
            }
        }

        let origin = state.origin.ok_or(ZoneError::MissingOrigin)?;
        let default_ttl = state.default_ttl.unwrap_or(0);

        Ok(ZoneFile {
            origin,
            default_ttl,
            records,
        })
    }
}

impl FromStr for ZoneFile {
    type Err = ZoneError;

    /// Parses text that sets its own origin with `$ORIGIN`.
    fn from_str(s: &str) -> Result<Self, ZoneError> {
        Self::parse(s, None)
    }
}

struct LogicalLine {
    tokens: Vec<String>,
    /// True when the first physical line of this logical record starts with whitespace.
    /// Per RFC 1035, a blank-leading line inherits the previous owner name.
    starts_with_whitespace: bool,
    line_number: usize,
}

struct ParseState {
    origin: Option<Domain>,
    default_ttl: Option<u32>,
    last_name: Option<Domain>,
    last_ttl: Option<u32>,
}

/// Expand the raw zone text into logical lines.
///
/// Strips comments (`;` outside quotes), collapses `(...)` continuation
/// groups into a single line, and records whether each logical line began
/// with leading whitespace (for owner-name inheritance).
fn preprocess(input: &str) -> Result<Vec<LogicalLine>, ZoneError> {
    let mut result = Vec::new();
    let mut continuation = String::new();
    let mut continuation_line = 1usize;
    let mut continuation_starts_ws = false;
    let mut in_parens = false;
    let mut paren_depth: u32 = 0;

    for (idx, line) in input.lines().enumerate() {
        let physical_line = idx + 1;

        if !in_parens && continuation.is_empty() {
            // Start of a new logical line.
            continuation_line = physical_line;
            continuation_starts_ws = line.starts_with(|c: char| c.is_whitespace());
        }

        let (stripped, opened, closed) = strip_line(line);

        // Track parenthesis depth so nested groups (unusual but possible) work.
        paren_depth += opened;
        if closed > paren_depth {
            return Err(ZoneError::ParseError {
                line: physical_line,
                message: "unexpected closing parenthesis".into(),
            });
        }
        paren_depth -= closed;
        in_parens = paren_depth > 0;

        continuation.push_str(&stripped);
        continuation.push(' ');

        if !in_parens {
            let tokens: Vec<String> = continuation.split_whitespace().map(String::from).collect();
            if !tokens.is_empty() {
                result.push(LogicalLine {
                    tokens,
                    starts_with_whitespace: continuation_starts_ws,
                    line_number: continuation_line,
                });
            }
            continuation.clear();
        }
    }

    if in_parens {
        return Err(ZoneError::ParseError {
            line: continuation_line,
            message: "unclosed parenthesis at end of file".into(),
        });
    }

    Ok(result)
}

/// Strip an inline comment and track parentheses for one physical line.
///
/// Returns `(content, open_count, close_count)`. Quotes protect both `;` and
/// `()`/`)` so that TXT rdata like `"v=spf1; ~all"` is handled correctly.
fn strip_line(line: &str) -> (String, u32, u32) {
    let mut output = String::with_capacity(line.len());
    let mut in_quote = false;
    let mut open_count: u32 = 0;
    let mut close_count: u32 = 0;

    for ch in line.chars() {
        if in_quote {
            if ch == '"' {
                in_quote = false;
            }
            output.push(ch);
        } else {
            match ch {
                '"' => {
                    in_quote = true;
                    output.push(ch);
                }
                ';' => break, // rest of line is a comment
                '(' => open_count += 1,
                ')' => close_count += 1,
                _ => output.push(ch),
            }
        }
    }

    (output, open_count, close_count)
}

fn parse_record_line(line: &LogicalLine, state: &mut ParseState) -> Result<ZoneRecord, ZoneError> {
    let tokens = &line.tokens;
    let mut idx = 0;

    // Determine the owner name.
    let name = if line.starts_with_whitespace {
        // Inherit the previous record's owner.
        state
            .last_name
            .clone()
            .ok_or_else(|| ZoneError::ParseError {
                line: line.line_number,
                message: "blank owner name with no preceding record".into(),
            })?
    } else {
        let t = tokens.get(idx).ok_or_else(|| ZoneError::ParseError {
            line: line.line_number,
            message: "empty record line".into(),
        })?;
        idx += 1;
        let n = absolutize(t, state.origin.as_ref(), line.line_number)?;
        state.last_name = Some(n.clone());
        n
    };

    // Parse TTL and CLASS in any order, stopping at the first RecordType token.
    let mut ttl_opt: Option<u32> = None;
    let mut class_opt: Option<RecordClass> = None;
    let mut rtype_opt: Option<RecordType> = None;

    while idx < tokens.len() {
        let t = &tokens[idx];

        // Try TTL (numeric, possibly with a time suffix like 1h, 30m).
        if ttl_opt.is_none()
            && let Some(n) = parse_ttl(t)
        {
            ttl_opt = Some(n);
            idx += 1;
            continue;
        }

        // Try CLASS (IN / CS / CH / HS).
        if class_opt.is_none()
            && let Ok(c) = t.parse::<RecordClass>()
        {
            class_opt = Some(c);
            idx += 1;
            continue;
        }

        // Must be the record type.
        match t.parse::<RecordType>() {
            Ok(rt) => {
                rtype_opt = Some(rt);
                idx += 1;
                break;
            }
            Err(_) => {
                return Err(ZoneError::ParseError {
                    line: line.line_number,
                    message: format!("expected record type, got '{t}'"),
                });
            }
        }
    }

    let rtype = rtype_opt.ok_or_else(|| ZoneError::ParseError {
        line: line.line_number,
        message: "missing record type".into(),
    })?;

    let ttl = ttl_opt
        .or(state.last_ttl)
        .or(state.default_ttl)
        .ok_or_else(|| ZoneError::ParseError {
            line: line.line_number,
            message: "no TTL and no $TTL default set".into(),
        })?;
    state.last_ttl = Some(ttl);

    let class = class_opt.unwrap_or(RecordClass::IN);

    // Everything after the record type is rdata.
    let rdata = tokens[idx..].join(" ");

    Ok(ZoneRecord {
        name,
        ttl,
        class,
        rtype,
        rdata,
    })
}

/// Resolve an owner name token to an absolute Domain.
fn absolutize(name: &str, origin: Option<&Domain>, line: usize) -> Result<Domain, ZoneError> {
    if name == "@" {
        // @ is shorthand for the current origin.
        origin.ok_or(ZoneError::MissingOrigin).cloned()
    } else if name.ends_with('.') {
        // Already absolute.
        Ok(Domain::new(name))
    } else {
        // Relative name: append origin.
        let o = origin.ok_or(ZoneError::MissingOrigin)?;
        let _ = line; // available for future diagnostics
        Ok(Domain::new(format!("{name}.{o}")))
    }
}

/// Parse a TTL value, supporting optional BIND-style time-unit suffixes
/// (w=weeks, d=days, h=hours, m=minutes, s=seconds).
fn parse_ttl(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let last = *s.as_bytes().last()?;
    let (digits, multiplier) = match last {
        b'w' | b'W' => (&s[..s.len() - 1], 7 * 24 * 3600u32),
        b'd' | b'D' => (&s[..s.len() - 1], 24 * 3600),
        b'h' | b'H' => (&s[..s.len() - 1], 3600),
        b'm' | b'M' => (&s[..s.len() - 1], 60),
        b's' | b'S' => (&s[..s.len() - 1], 1),
        _ => (s, 1),
    };
    digits.parse::<u32>().ok()?.checked_mul(multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soa_zone() -> &'static str {
        "$ORIGIN example.com.\n\
         $TTL 3600\n\
         @ IN SOA ns1.example.com. admin.example.com. (\n\
             2024010101 ; serial\n\
             3600       ; refresh\n\
             900        ; retry\n\
             604800     ; expire\n\
             300        ; minimum\n\
         )\n"
    }

    #[test]
    fn test_parse_minimal_soa() {
        let zone: ZoneFile = soa_zone().parse().unwrap();
        assert_eq!(zone.origin, Domain::new("example.com"));
        assert_eq!(zone.default_ttl, 3600);
        assert_eq!(zone.records.len(), 1);
        let r = &zone.records[0];
        assert_eq!(r.name, Domain::new("example.com"));
        assert_eq!(r.rtype, RecordType::SOA);
        assert_eq!(r.ttl, 3600);
        assert_eq!(r.class, RecordClass::IN);
        assert_eq!(
            r.rdata,
            "ns1.example.com. admin.example.com. 2024010101 3600 900 604800 300"
        );
    }

    #[test]
    fn test_parse_various_record_types() {
        let input = "$ORIGIN example.com.\n\
                     $TTL 300\n\
                     @ IN A 192.0.2.1\n\
                     @ IN AAAA 2001:db8::1\n\
                     @ IN MX 10 mail.example.com.\n\
                     www IN CNAME example.com.\n\
                     @ IN NS ns1.example.com.\n\
                     @ IN TXT \"hello world\"\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records.len(), 6);
        assert_eq!(zone.records[0].rtype, RecordType::A);
        assert_eq!(zone.records[0].rdata, "192.0.2.1");
        assert_eq!(zone.records[1].rtype, RecordType::AAAA);
        assert_eq!(zone.records[2].rtype, RecordType::MX);
        assert_eq!(zone.records[2].rdata, "10 mail.example.com.");
        assert_eq!(zone.records[3].name, Domain::new("www.example.com"));
        assert_eq!(zone.records[4].rtype, RecordType::NS);
        assert_eq!(zone.records[5].rtype, RecordType::TXT);
        assert_eq!(zone.records[5].rdata, "\"hello world\"");
    }

    #[test]
    fn test_at_expands_to_origin() {
        let input = "$ORIGIN example.com.\n$TTL 60\n@ IN A 1.2.3.4\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].name, Domain::new("example.com"));
    }

    #[test]
    fn test_relative_name_absolutized() {
        let input = "$ORIGIN example.com.\n$TTL 60\nwww IN A 1.2.3.4\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].name, Domain::new("www.example.com"));
    }

    #[test]
    fn test_blank_owner_inherits_previous() {
        // The second record line has a leading space so the owner is inherited.
        let input = concat!(
            "$ORIGIN example.com.\n",
            "$TTL 60\n",
            "@ IN A 1.2.3.4\n",
            " IN A 1.2.3.5\n", // leading space → inherit @
        );
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records.len(), 2);
        assert_eq!(zone.records[1].name, Domain::new("example.com"));
        assert_eq!(zone.records[1].rdata, "1.2.3.5");
    }

    #[test]
    fn test_ttl_default_applied_when_omitted() {
        let input = "$ORIGIN example.com.\n$TTL 7200\n@ IN A 1.2.3.4\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].ttl, 7200);
    }

    #[test]
    fn test_class_defaults_to_in() {
        let input = "$ORIGIN example.com.\n$TTL 60\n@ A 1.2.3.4\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].class, RecordClass::IN);
    }

    #[test]
    fn test_ttl_before_class() {
        let input = "$ORIGIN example.com.\n$TTL 60\n@ 300 IN A 1.2.3.4\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].ttl, 300);
    }

    #[test]
    fn test_class_before_ttl() {
        let input = "$ORIGIN example.com.\n$TTL 60\n@ IN 300 A 1.2.3.4\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].ttl, 300);
        assert_eq!(zone.records[0].class, RecordClass::IN);
    }

    #[test]
    fn test_comment_stripped() {
        let input = "$ORIGIN example.com. ; the origin\n\
                     $TTL 60 ; default ttl\n\
                     @ IN A 1.2.3.4 ; primary address\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].rdata, "1.2.3.4");
    }

    #[test]
    fn test_semicolon_inside_txt_not_stripped() {
        let input = "$ORIGIN example.com.\n\
                     $TTL 60\n\
                     @ IN TXT \"v=spf1; ~all\"\n";
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records[0].rdata, "\"v=spf1; ~all\"");
    }

    #[test]
    fn test_multiline_parens() {
        let input = soa_zone();
        let zone: ZoneFile = input.parse().unwrap();
        assert_eq!(zone.records.len(), 1);
        let soa = &zone.records[0];
        assert!(soa.rdata.contains("2024010101"));
        assert!(soa.rdata.contains("604800"));
    }

    #[test]
    fn test_ttl_time_suffixes() {
        assert_eq!(parse_ttl("1h"), Some(3600));
        assert_eq!(parse_ttl("30m"), Some(1800));
        assert_eq!(parse_ttl("1d"), Some(86400));
        assert_eq!(parse_ttl("1w"), Some(604800));
        assert_eq!(parse_ttl("60s"), Some(60));
        assert_eq!(parse_ttl("3600"), Some(3600));
        assert_eq!(parse_ttl("abc"), None);
    }

    #[test]
    fn test_missing_origin_error() {
        let input = "$TTL 60\n@ IN A 1.2.3.4\n";
        // @ requires origin, but no $ORIGIN set → MissingOrigin
        let err = input.parse::<ZoneFile>().unwrap_err();
        assert!(matches!(err, ZoneError::MissingOrigin));
    }

    #[test]
    fn test_include_not_supported() {
        let input = "$ORIGIN example.com.\n$INCLUDE /etc/named/example.com\n";
        let err = input.parse::<ZoneFile>().unwrap_err();
        assert!(matches!(err, ZoneError::IncludeNotSupported));
    }

    #[test]
    fn test_display_round_trip() {
        let input = "$ORIGIN example.com.\n\
                     $TTL 3600\n\
                     @ IN A 1.2.3.4\n\
                     www IN CNAME example.com.\n";
        let zone: ZoneFile = input.parse().unwrap();
        let output = zone.to_string();
        let zone2: ZoneFile = output.parse().unwrap();
        assert_eq!(zone.origin, zone2.origin);
        assert_eq!(zone.default_ttl, zone2.default_ttl);
        assert_eq!(zone.records.len(), zone2.records.len());
        for (r1, r2) in zone.records.iter().zip(zone2.records.iter()) {
            assert_eq!(r1.name, r2.name);
            assert_eq!(r1.ttl, r2.ttl);
            assert_eq!(r1.class, r2.class);
            assert_eq!(r1.rtype, r2.rtype);
            assert_eq!(r1.rdata, r2.rdata);
        }
    }

    #[test]
    fn parse_uses_the_context_origin_until_the_text_sets_one() {
        let input = ". 3600000 NS A.ROOT-SERVERS.NET.\n\
                     A.ROOT-SERVERS.NET. 3600000 A 198.41.0.4\n\
                     b 60 A 192.0.2.1\n";

        let zone = ZoneFile::parse(input, Some(Domain::new("."))).unwrap();
        assert_eq!(zone.records.len(), 3);
        assert_eq!(zone.records[0].name, Domain::new("."));
        assert_eq!(zone.records[1].name, Domain::new("A.ROOT-SERVERS.NET"));
        assert_eq!(zone.records[2].name, Domain::new("b"));

        let err = ZoneFile::parse(input, None).unwrap_err();
        assert!(matches!(err, ZoneError::MissingOrigin));
    }

    #[test]
    fn parse_lets_origin_directive_override_the_context_origin() {
        let input = "$ORIGIN example.com.\nwww 60 A 192.0.2.1\n";
        let zone = ZoneFile::parse(input, Some(Domain::new("."))).unwrap();
        assert_eq!(zone.records[0].name, Domain::new("www.example.com"));
    }

    /// Serves a root hints body, but answers 403 to requests without a
    /// User-Agent, as www.internic.net does.
    async fn spawn_hints_server() -> std::net::SocketAddr {
        use axum::http::{HeaderMap, StatusCode, header};
        use axum::routing::get;

        async fn named_root(headers: HeaderMap) -> (StatusCode, &'static str) {
            if headers.contains_key(header::USER_AGENT) {
                (StatusCode::OK, ". 3600000 NS A.ROOT-SERVERS.NET.\n")
            } else {
                (StatusCode::FORBIDDEN, "403: Forbidden")
            }
        }

        let app = axum::Router::new()
            .route("/named.root", get(named_root))
            .route(
                "/missing",
                get(|| async { (StatusCode::NOT_FOUND, "@ A 1.2.3.4") }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        addr
    }

    #[tokio::test]
    async fn from_url_sends_a_user_agent() {
        let addr = spawn_hints_server().await;
        let zone = ZoneFile::from_url(&format!("http://{addr}/named.root"), Some(Domain::new(".")))
            .await
            .unwrap();
        assert_eq!(zone.records.len(), 1);
    }

    #[tokio::test]
    async fn from_url_rejects_an_error_status_instead_of_parsing_its_body() {
        let addr = spawn_hints_server().await;
        let err = ZoneFile::from_url(&format!("http://{addr}/missing"), Some(Domain::new(".")))
            .await
            .unwrap_err();
        assert!(matches!(err, ZoneError::HttpError(_)), "{err:?}");
    }

    #[test]
    fn test_from_file_not_found() {
        let err = ZoneFile::from_file("/nonexistent/path/zone.txt", None).unwrap_err();
        assert!(matches!(err, ZoneError::IoError(_)));
    }

    #[test]
    fn test_from_file_valid() {
        use std::io::Write;
        let path = std::env::temp_dir().join("ixtr_zone_test.txt");
        let mut f = std::fs::File::create(&path).unwrap();
        write!(f, "$ORIGIN example.com.\n$TTL 60\n@ IN A 1.2.3.4\n").unwrap();
        let zone = ZoneFile::from_file(&path, None).unwrap();
        assert_eq!(zone.records.len(), 1);
        std::fs::remove_file(&path).ok();
    }
}
