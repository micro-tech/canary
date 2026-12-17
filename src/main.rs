//! Canary files + watcher.
//!
//! `canary gen`  creates a set of decoy files carrying one unique token.
//!               When a file is opened (browser HTML, .url shortcut, Word
//!               fetching an external image, or a script being run), it
//!               makes one plain HTTP GET to the watcher.
//! `canary watch` tiny HTTP server: logs token/time/IP/user-agent to a
//!               JSONL alert log and prints each hit.
//! `canary report` summarises the alert log.
//!
//! Safety: no persistence, no stealth, no code execution beyond the
//! clearly-labelled self-report scripts, nothing collected except the
//! token, time, source IP and user-agent of the request itself.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let rest = &args[1.min(args.len())..];
    let result = match cmd {
        "gen" => cmd_gen(rest),
        "watch" => cmd_watch(rest),
        "report" => cmd_report(rest),
        _ => {
            print_usage();
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "canary — files that self-report when opened\n\n\
         USAGE:\n  \
         canary gen --base-url http://HOST:8788 --label \"D drive root\" --out DIR [--registry canaries.jsonl]\n  \
         canary watch [--bind 127.0.0.1:8788] [--registry canaries.jsonl] [--log alerts.jsonl]\n  \
         canary report [--log alerts.jsonl] [--registry canaries.jsonl]\n\n\
         Generate one set per location (unique token each), scatter the files,\n\
         run the watcher somewhere the opener's machine can reach (R630 LAN\n\
         or the KVM), and check the report."
    );
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

// ---------- tokens & time ----------

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// ISO-8601 UTC from unix seconds (civil-date conversion, no deps).
fn iso_utc(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// 128-bit hex token. Seeds from OS randomness where available, else
/// time+pid+label. Unguessable enough that hits mean a real open.
fn new_token(label: &str) -> String {
    let mut seed: u64 = 0;
    #[cfg(unix)]
    {
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 8];
            if f.read_exact(&mut buf).is_ok() {
                seed = u64::from_le_bytes(buf);
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = seed ^ nanos ^ ((std::process::id() as u64) << 32);
    for b in label.bytes() {
        h = splitmix(h ^ b as u64);
    }
    let a = splitmix(h);
    let b = splitmix(a ^ nanos.rotate_left(17));
    format!("{a:016x}{b:016x}")
}

// ---------- tiny JSON helpers (flat objects only) ----------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Extract a string field from one flat JSON object line (our own format).
fn json_field(line: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    writeln!(f, "{line}").map_err(|e| format!("write {}: {e}", path.display()))
}

/// token -> label, from the registry JSONL the generator appends to.
fn load_registry(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            if let (Some(t), Some(l)) = (json_field(line, "token"), json_field(line, "label")) {
                map.insert(t, l);
            }
        }
    }
    map
}

// ---------- generator ----------

fn cmd_gen(args: &[String]) -> Result<(), String> {
    let base = opt(args, "--base-url")
        .ok_or("--base-url required, e.g. http://192.168.1.168:8788")?
        .trim_end_matches('/')
        .to_string();
    let label = opt(args, "--label").ok_or("--label required, e.g. \"D drive root\"")?;
    let out = PathBuf::from(opt(args, "--out").ok_or("--out DIR required")?);
    let registry = PathBuf::from(
        opt(args, "--registry").unwrap_or_else(|| "canaries.jsonl".to_string()),
    );
    fs::create_dir_all(&out).map_err(|e| format!("create {}: {e}", out.display()))?;

    let token = new_token(&label);
    let url = format!("{base}/c/{token}");
    let files = canary_files(&url, &token, &label);
    for (name, bytes) in &files {
        fs::write(out.join(name), bytes)
            .map_err(|e| format!("write {name}: {e}"))?;
    }
    append_line(
        &registry,
        &format!(
            "{{\"token\":\"{token}\",\"label\":\"{}\",\"base_url\":\"{}\",\"created\":\"{}\"}}",
            json_escape(&label),
            json_escape(&base),
            iso_utc(now_unix())
        ),
    )?;
    println!("canary set for \"{label}\"");
    println!("  token:    {token}");
    println!("  ping URL: {url}");
    println!("  files in: {}", out.display());
    for (name, _) in &files {
        println!("    {name}");
    }
    println!("  registered in {}", registry.display());
    println!("Scatter the files. One set per location so a hit names the place.");
    Ok(())
}

/// The decoy set. Names are enticing; contents are transparent about
/// being a canary once read (this is John's own tripwire, not malware).
fn canary_files(url: &str, token: &str, label: &str) -> Vec<(String, Vec<u8>)> {
    let html = format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">\
         <title>Notes</title></head><body>\n\
         <h1>Notes</h1><p>Nothing to see here.</p>\n\
         <!-- Canary file: opening this page pings its owner. -->\n\
         <img src=\"{url}.gif\" width=\"1\" height=\"1\" alt=\"\">\n\
         <script>fetch(\"{url}?via=html\",{{mode:\"no-cors\"}}).catch(()=>{{}});</script>\n\
         </body></html>\n"
    );
    let url_file = format!("[InternetShortcut]\nURL={url}?via=url\n");
    let txt = format!(
        "Canary file ({label}).\n\
         If you found this, it belongs to the owner of this drive.\n\
         Opening the link below notifies them that this file was found:\n{url}?via=txt\n\
         Token: {token}\n"
    );
    let bat = format!(
        "@echo off\r\nrem Canary: running this notifies the owner of this drive.\r\n\
         curl -s \"{url}?via=bat\" >nul 2>&1\r\n\
         echo This is a canary file. The owner has been notified it was opened.\r\npause\r\n"
    );
    let ps1 = format!(
        "# Canary: running this notifies the owner of this drive.\n\
         try {{ Invoke-WebRequest -UseBasicParsing \"{url}?via=ps1\" | Out-Null }} catch {{}}\n\
         Write-Host \"This is a canary file. The owner has been notified it was opened.\"\n"
    );
    let sh = format!(
        "#!/bin/sh\n# Canary: running this notifies the owner of this drive.\n\
         curl -s \"{url}?via=sh\" >/dev/null 2>&1 || wget -qO- \"{url}?via=sh\" >/dev/null 2>&1\n\
         echo \"This is a canary file. The owner has been notified it was opened.\"\n"
    );
    vec![
        ("Passwords_and_Keys.html".into(), html.into_bytes()),
        ("Banking_Notes.url".into(), url_file.into_bytes()),
        ("IMPORTANT_readme.txt".into(), txt.into_bytes()),
        ("Wallet_Backup.docx".into(), docx_with_remote_image(&format!("{url}.gif"))),
        ("open_me.bat".into(), bat.into_bytes()),
        ("open_me.ps1".into(), ps1.into_bytes()),
        ("open_me.sh".into(), sh.into_bytes()),
    ]
}

// ---------- minimal DOCX (stored zip) with an external image ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let (n, sz) = (name.len() as u16, data.len() as u32);
        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0x21u16.to_le_bytes()); // date 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // Central directory entry.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x21u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&sz.to_le_bytes());
        central.extend_from_slice(&sz.to_le_bytes());
        central.extend_from_slice(&n.to_le_bytes());
        central.extend_from_slice(&[0u8; 12]); // extra/comment/disk/attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]); // disk numbers
    let count = entries.len() as u16;
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

/// A .docx whose only image is an external URL. Word/LibreOffice *may*
/// fetch it on open (depends on settings/trust prompts) — best-effort.
fn docx_with_remote_image(img_url: &str) -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
    let doc_rels = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rIdImg" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="{img_url}" TargetMode="External"/></Relationships>"#
    );
    let document = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body><w:p><w:r><w:t>Wallet backup notes. (Canary document: opening it may notify its owner.)</w:t></w:r></w:p><w:p><w:r><w:drawing><wp:inline><wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="canary"/><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="0" name="canary.gif"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rIdImg"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm><a:prstGeom prst="rect"/></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p></w:body></w:document>"#;
    zip_stored(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/_rels/document.xml.rels", doc_rels.as_bytes()),
    ])
}

// ---------- watcher ----------

const GIF_1PX: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;";

struct Request {
    path: String,
    user_agent: String,
}

fn parse_request(raw: &str) -> Option<Request> {
    let mut lines = raw.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let _method = parts.next()?;
    let path = parts.next()?.to_string();
    let mut user_agent = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("user-agent") {
                user_agent = v.trim().to_string();
            }
        }
    }
    Some(Request { path, user_agent })
}

/// Token from /c/<token>[.gif][?via=...]
fn token_from_path(path: &str) -> Option<(String, String)> {
    let rest = path.strip_prefix("/c/")?;
    let (before_q, query) = match rest.split_once('?') {
        Some((a, b)) => (a, b),
        None => (rest, ""),
    };
    let token = before_q.trim_end_matches(".gif").to_string();
    if token.len() < 16 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let via = query
        .split('&')
        .find_map(|kv| kv.strip_prefix("via="))
        .unwrap_or("")
        .to_string();
    Some((token, via))
}

fn cmd_watch(args: &[String]) -> Result<(), String> {
    let bind = opt(args, "--bind").unwrap_or_else(|| "127.0.0.1:8788".to_string());
    let registry_path = PathBuf::from(
        opt(args, "--registry").unwrap_or_else(|| "canaries.jsonl".to_string()),
    );
    let log_path = PathBuf::from(
        opt(args, "--log").unwrap_or_else(|| "alerts.jsonl".to_string()),
    );
    let listener = TcpListener::bind(&bind).map_err(|e| format!("bind {bind}: {e}"))?;
    println!("canary watcher on http://{bind}  (alerts -> {})", log_path.display());
    println!("health check: http://{bind}/health");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let reg = registry_path.clone();
                let log = log_path.clone();
                std::thread::spawn(move || handle(s, &reg, &log));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream, registry_path: &Path, log_path: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let peer = stream
        .peer_addr()
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let mut buf = [0u8; 8192];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let raw = String::from_utf8_lossy(&buf[..n]);
    let Some(req) = parse_request(&raw) else {
        return respond(&mut stream, "400 Bad Request", "text/plain", b"bad request");
    };

    if req.path == "/health" {
        return respond(&mut stream, "200 OK", "text/plain", b"canary watcher ok\n");
    }
    if let Some((token, via)) = token_from_path(&req.path) {
        // Registry re-read per hit so new canaries work without restart.
        let label = load_registry(registry_path)
            .get(&token)
            .cloned()
            .unwrap_or_else(|| "UNKNOWN TOKEN".to_string());
        let ts = iso_utc(now_unix());
        let line = format!(
            "{{\"time\":\"{ts}\",\"token\":\"{token}\",\"label\":\"{}\",\"via\":\"{}\",\"ip\":\"{}\",\"user_agent\":\"{}\"}}",
            json_escape(&label),
            json_escape(&via),
            json_escape(&peer),
            json_escape(&req.user_agent)
        );
        if let Err(e) = append_line(log_path, &line) {
            eprintln!("alert log error: {e}");
        }
        println!("[{ts}] CANARY HIT \"{label}\" via={via} from {peer} ua={}", req.user_agent);
        if req.path.contains(".gif") {
            return respond(&mut stream, "200 OK", "image/gif", GIF_1PX);
        }
        let page = format!(
            "<!DOCTYPE html><html><body><h1>Canary file</h1>\
             <p>This file belongs to its owner, who has been notified \
             that it was opened ({ts}).</p></body></html>"
        );
        return respond(&mut stream, "200 OK", "text/html", page.as_bytes());
    }
    respond(&mut stream, "404 Not Found", "text/plain", b"not found\n");
}

fn respond(stream: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

// ---------- report ----------

fn cmd_report(args: &[String]) -> Result<(), String> {
    let log_path = PathBuf::from(
        opt(args, "--log").unwrap_or_else(|| "alerts.jsonl".to_string()),
    );
    let text = fs::read_to_string(&log_path)
        .map_err(|e| format!("read {}: {e} (no hits yet?)", log_path.display()))?;
    let mut hits = 0;
    let mut by_label: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        hits += 1;
        let label = json_field(line, "label").unwrap_or_else(|| "?".into());
        *by_label.entry(label.clone()).or_default() += 1;
        println!(
            "{}  \"{}\"  via={}  ip={}  ua={}",
            json_field(line, "time").unwrap_or_default(),
            label,
            json_field(line, "via").unwrap_or_default(),
            json_field(line, "ip").unwrap_or_default(),
            json_field(line, "user_agent").unwrap_or_default()
        );
    }
    println!("\n{hits} hit(s) total");
    let mut labels: Vec<_> = by_label.into_iter().collect();
    labels.sort_by(|a, b| b.1.cmp(&a.1));
    for (label, count) in labels {
        println!("  {count:>4}  {label}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_unique_and_hex() {
        let a = new_token("drive d");
        let b = new_token("drive d");
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn iso_known_dates() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1_797_000_000), "2026-12-11T14:40:00Z");
    }

    #[test]
    fn crc32_known() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn docx_is_zip_with_external_image() {
        let docx = docx_with_remote_image("http://example.test/c/abc.gif");
        assert_eq!(&docx[..4], b"PK\x03\x04");
        let text = String::from_utf8_lossy(&docx);
        assert!(text.contains("TargetMode=\"External\""));
        assert!(text.contains("http://example.test/c/abc.gif"));
    }

    #[test]
    fn files_carry_url() {
        let files = canary_files("http://h:8788/c/deadbeefdeadbeef", "deadbeefdeadbeef", "D");
        assert_eq!(files.len(), 7);
        for (name, bytes) in &files {
            let text = String::from_utf8_lossy(bytes);
            assert!(text.contains("http://h:8788/c/deadbeefdeadbeef"), "{name}");
        }
    }

    #[test]
    fn path_token_parsing() {
        let (t, via) = token_from_path("/c/0123456789abcdef0123.gif").unwrap();
        assert_eq!(t, "0123456789abcdef0123");
        assert_eq!(via, "");
        let (t, via) = token_from_path("/c/0123456789abcdef0123?via=bat").unwrap();
        assert_eq!(via, "bat");
        assert!(token_from_path("/health").is_none());
        assert!(token_from_path("/c/nothex!!").is_none());
        let _ = t;
    }

    #[test]
    fn request_and_json_roundtrip() {
        let req = parse_request("GET /c/abc HTTP/1.1\r\nUser-Agent: Test/1.0\r\n\r\n").unwrap();
        assert_eq!(req.path, "/c/abc");
        assert_eq!(req.user_agent, "Test/1.0");
        let line = format!(
            "{{\"label\":\"{}\"}}",
            json_escape("D \"quoted\" drive")
        );
        assert_eq!(json_field(&line, "label").unwrap(), "D \"quoted\" drive");
    }
}
