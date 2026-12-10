//! Command line (doc/26 §6.1), allowlist entries and client-address
//! resolution (§6.2.2). Parsing is hand-written; there is no `clap`.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::str::FromStr;

use tokio_tungstenite::tungstenite::http::HeaderMap;

use crate::gate::MAX_PACT;

/// Usage text printed for `--help` and after a refusal.
pub const USAGE: &str = "\
usage: mesa-ws-relay --listen ADDR:PORT --allow A.B.C.D:PORT[-PORT] [--allow ...]
       [--allow-file PATH]
       [--udp-bind A.B.C.D] [--udp-ports LO-HI] [--port-quarantine-secs 120]
       [--max-sessions 64] [--max-per-ip 8]
       [--handshake-secs 5] [--max-pending 128] [--max-pending-per-ip 16]
       [--ping-secs 20] [--idle-secs 21600] [--queue 256]
       [--rate-pps 200] [--rate-bytes 262144]
       [--global-rate-pps 5000] [--global-rate-bytes 5000000]
       [--allow-origin ORIGIN ...] [--any-origin] [--trusted-proxy IP ...]
       [--trace] [--test-drop-every N]

The allowlist is the security boundary: the relay forwards only to the IPv4
UDP targets named by --allow and by the lines of --allow-file (one
A.B.C.D:PORT[-PORT] per line; blank lines and # comments are ignored). At
least one of the two is required. SIGHUP re-reads the file: sessions to
targets still listed stay open, sessions to targets no longer listed are
closed, and a file that cannot be read or parsed leaves the old list in force.
Deployments terminate wss:// at a reverse proxy.";

/// The most entries one `--allow-file` may hold.
pub const MAX_ALLOW_FILE_ENTRIES: usize = 4096;
/// The largest `--allow-file`, in bytes.
pub const MAX_ALLOW_FILE_BYTES: u64 = 1 << 20;

/// An inclusive port range. A single port has `first == last`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    pub fn overlaps(&self, other: &PortRange) -> bool {
        self.first <= other.last && other.first <= self.last
    }

    pub fn is_single(&self) -> bool {
        self.first == self.last
    }
}

impl FromStr for PortRange {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let port = |p: &str| -> Result<u16, String> {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("bad port {p:?}"));
            }
            match p.parse::<u16>() {
                Ok(0) | Err(_) => Err(format!("bad port {p:?}")),
                Ok(n) => Ok(n),
            }
        };
        let (first, last) = match s.split_once('-') {
            Some((a, b)) => (port(a)?, port(b)?),
            None => {
                let p = port(s)?;
                (p, p)
            }
        };
        if first > last {
            return Err(format!("empty port range {s:?}"));
        }
        Ok(Self { first, last })
    }
}

/// One `--allow` entry: an IPv4 address and a port or inclusive port range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Allow {
    pub ip: Ipv4Addr,
    pub ports: PortRange,
}

impl Allow {
    pub fn contains(&self, addr: SocketAddrV4) -> bool {
        *addr.ip() == self.ip && self.ports.contains(addr.port())
    }

    /// The single address this entry names, if it is not a range.
    pub fn single(&self) -> Option<SocketAddrV4> {
        self.ports
            .is_single()
            .then(|| SocketAddrV4::new(self.ip, self.ports.first))
    }
}

impl FromStr for Allow {
    type Err = String;

    /// `A.B.C.D:PORT` or `A.B.C.D:LO-HI`. IPv4 literals only.
    fn from_str(s: &str) -> Result<Self, String> {
        let (ip, ports) = s
            .rsplit_once(':')
            .ok_or_else(|| format!("--allow {s:?}: expected A.B.C.D:PORT[-PORT]"))?;
        let ip =
            Ipv4Addr::from_str(ip).map_err(|_| format!("--allow {s:?}: not an IPv4 literal"))?;
        let ports = ports.parse().map_err(|e| format!("--allow {s:?}: {e}"))?;
        Ok(Self { ip, ports })
    }
}

/// Parse the text of an `--allow-file`: one `A.B.C.D:PORT[-PORT]` per line.
/// Everything from a `#` to the end of its line is a comment; blank lines are
/// skipped. An error names the offending line and nothing is returned.
pub fn parse_allow_file(text: &str) -> Result<Vec<Allow>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        if out.len() == MAX_ALLOW_FILE_ENTRIES {
            return Err(format!(
                "allow file: more than {MAX_ALLOW_FILE_ENTRIES} entries"
            ));
        }
        let allow = Allow::from_str(entry)
            .map_err(|e| format!("allow file line {}: {}", i + 1, strip_flag(&e)))?;
        out.push(allow);
    }
    Ok(out)
}

/// `Allow::from_str` words its errors for the command line.
fn strip_flag(e: &str) -> &str {
    e.strip_prefix("--allow ").unwrap_or(e)
}

/// The target to use when the client names none: only when `list` is exactly
/// one single address.
pub fn default_target(list: &[Allow]) -> Option<SocketAddrV4> {
    match list {
        [only] => only.single(),
        _ => None,
    }
}

/// Whether `list` names `target`.
pub fn allows(list: &[Allow], target: SocketAddrV4) -> bool {
    list.iter().any(|a| a.contains(target))
}

/// Relay configuration. Every field has the documented default except
/// `listen`, which is required, and `allow` and `allow_file`, of which at
/// least one is required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub listen: SocketAddr,
    /// The `--allow` entries of the command line. They never change.
    pub allow: Vec<Allow>,
    /// `--allow-file`: more entries, re-read on demand ([`Config::load_allow`]).
    pub allow_file: Option<PathBuf>,
    pub udp_bind: Ipv4Addr,
    pub udp_ports: Option<PortRange>,
    pub port_quarantine_secs: u64,
    pub max_sessions: usize,
    pub max_per_ip: usize,
    pub handshake_secs: u64,
    pub max_pending: usize,
    pub max_pending_per_ip: usize,
    pub ping_secs: u64,
    pub idle_secs: u64,
    pub queue: usize,
    pub rate_pps: u64,
    pub rate_bytes: u64,
    pub global_rate_pps: u64,
    pub global_rate_bytes: u64,
    pub allow_origin: Vec<String>,
    pub any_origin: bool,
    pub trusted_proxy: Vec<IpAddr>,
    pub trace: bool,
    pub test_drop_every: Option<u64>,
}

impl Config {
    /// A configuration with every default, listening on `listen` and allowing
    /// `allow`. Not validated; [`Config::validate`] applies the start-up rules.
    pub fn new(listen: SocketAddr, allow: Vec<Allow>) -> Self {
        Self {
            listen,
            allow,
            allow_file: None,
            udp_bind: Ipv4Addr::UNSPECIFIED,
            udp_ports: None,
            port_quarantine_secs: 120,
            max_sessions: 64,
            max_per_ip: 8,
            handshake_secs: 5,
            max_pending: 128,
            max_pending_per_ip: 16,
            ping_secs: 20,
            idle_secs: 21_600,
            queue: 256,
            rate_pps: 200,
            rate_bytes: 262_144,
            global_rate_pps: 5_000,
            global_rate_bytes: 5_000_000,
            allow_origin: Vec::new(),
            any_origin: false,
            trusted_proxy: Vec::new(),
            trace: false,
            test_drop_every: None,
        }
    }

    /// Parse command-line arguments (without the program name), then apply
    /// every start-up refusal. `Err` carries a one-line reason.
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut args = args.into_iter().map(|s| s.as_ref().to_owned());
        let mut listen = None;
        let mut allow = Vec::new();
        let mut c = Config::new(SocketAddr::from(([127, 0, 0, 1], 0)), Vec::new());
        let mut seen = BTreeSet::new();
        while let Some(flag) = args.next() {
            let repeatable = matches!(
                flag.as_str(),
                "--allow" | "--allow-origin" | "--trusted-proxy"
            );
            if !repeatable && !seen.insert(flag.clone()) {
                return Err(format!("{flag} given twice"));
            }
            match flag.as_str() {
                "--any-origin" => {
                    c.any_origin = true;
                    continue;
                }
                "--trace" => {
                    c.trace = true;
                    continue;
                }
                "--help" | "-h" => return Err("help".into()),
                _ => {}
            }
            let value = args.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--listen" => {
                    listen = Some(
                        SocketAddr::from_str(&value)
                            .map_err(|_| format!("--listen {value:?}: expected ADDR:PORT"))?,
                    )
                }
                "--allow" => allow.push(value.parse()?),
                "--allow-file" => {
                    if value.is_empty() {
                        return Err("--allow-file needs a path".into());
                    }
                    c.allow_file = Some(PathBuf::from(value))
                }
                "--udp-bind" => {
                    c.udp_bind = Ipv4Addr::from_str(&value)
                        .map_err(|_| format!("--udp-bind {value:?}: not an IPv4 literal"))?
                }
                "--udp-ports" => {
                    c.udp_ports = Some(
                        value
                            .parse()
                            .map_err(|e| format!("--udp-ports {value:?}: {e}"))?,
                    )
                }
                "--port-quarantine-secs" => c.port_quarantine_secs = num(&flag, &value, 0)?,
                "--max-sessions" => c.max_sessions = num(&flag, &value, 1)? as usize,
                "--max-per-ip" => c.max_per_ip = num(&flag, &value, 1)? as usize,
                "--handshake-secs" => c.handshake_secs = num(&flag, &value, 1)?,
                "--max-pending" => c.max_pending = num(&flag, &value, 1)? as usize,
                "--max-pending-per-ip" => c.max_pending_per_ip = num(&flag, &value, 1)? as usize,
                "--ping-secs" => c.ping_secs = num(&flag, &value, 1)?,
                "--idle-secs" => c.idle_secs = num(&flag, &value, 1)?,
                "--queue" => c.queue = num(&flag, &value, 1)? as usize,
                "--rate-pps" => c.rate_pps = num(&flag, &value, 1)?,
                "--rate-bytes" => c.rate_bytes = num(&flag, &value, MAX_PACT as u64)?,
                "--global-rate-pps" => c.global_rate_pps = num(&flag, &value, 1)?,
                "--global-rate-bytes" => c.global_rate_bytes = num(&flag, &value, MAX_PACT as u64)?,
                "--allow-origin" => {
                    if value.is_empty() || value.contains(char::is_whitespace) {
                        return Err(format!("--allow-origin {value:?}: not an origin"));
                    }
                    c.allow_origin.push(value)
                }
                "--trusted-proxy" => c.trusted_proxy.push(
                    IpAddr::from_str(&value)
                        .map_err(|_| format!("--trusted-proxy {value:?}: not an IP literal"))?
                        .to_canonical(),
                ),
                "--test-drop-every" => c.test_drop_every = Some(num(&flag, &value, 1)?),
                _ => return Err(format!("unknown argument {flag:?}")),
            }
        }
        c.listen = listen.ok_or("--listen is required")?;
        c.allow = allow;
        c.validate()?;
        // Refuse to start on an allow file that cannot be used.
        c.load_allow()?;
        Ok(c)
    }

    /// The start-up refusals for one allowlist entry, without a prefix that
    /// says where the entry came from.
    fn check_allow(&self, a: &Allow) -> Result<(), String> {
        let s = format!("{}:{}-{}", a.ip, a.ports.first, a.ports.last);
        if a.ip.is_unspecified() || a.ip.is_broadcast() || a.ip.is_multicast() {
            return Err(format!("{s}: unspecified, broadcast or multicast target"));
        }
        if ip_overlap(a.ip, self.listen.ip()) && a.ports.contains(self.listen.port()) {
            return Err(format!("{s} overlaps --listen {}", self.listen));
        }
        if let Some(pool) = self.udp_ports {
            if ip_overlap(a.ip, IpAddr::V4(self.udp_bind)) && a.ports.overlaps(&pool) {
                return Err(format!("{s} overlaps --udp-ports"));
            }
        }
        Ok(())
    }

    /// The allowlist in force: the `--allow` entries, then the entries of
    /// `--allow-file` as it reads now. Every file entry passes the same
    /// refusals as an `--allow` entry. Any error (unreadable file, bad line,
    /// refused entry) returns no list at all, so a caller that reloads keeps
    /// the list it had. A file that holds no entries is allowed: the relay
    /// then forwards only to the `--allow` entries, or to nothing.
    pub fn load_allow(&self) -> Result<Vec<Allow>, String> {
        let mut list = self.allow.clone();
        let Some(path) = &self.allow_file else {
            return Ok(list);
        };
        let shown = path.display();
        let meta = std::fs::metadata(path).map_err(|e| format!("--allow-file {shown}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("--allow-file {shown}: not a regular file"));
        }
        if meta.len() > MAX_ALLOW_FILE_BYTES {
            return Err(format!(
                "--allow-file {shown}: larger than {MAX_ALLOW_FILE_BYTES} bytes"
            ));
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("--allow-file {shown}: {e}"))?;
        let entries = parse_allow_file(&text).map_err(|e| format!("--allow-file {shown}: {e}"))?;
        for a in &entries {
            self.check_allow(a)
                .map_err(|e| format!("--allow-file {shown}: {e}"))?;
        }
        list.extend(entries);
        Ok(list)
    }

    /// The start-up refusals of doc/26 §6.1.
    pub fn validate(&self) -> Result<(), String> {
        if self.allow.is_empty() && self.allow_file.is_none() {
            return Err(
                "at least one --allow is required (or an --allow-file); the allowlist is the \
                 security boundary"
                    .into(),
            );
        }
        for a in &self.allow {
            self.check_allow(a).map_err(|e| format!("--allow {e}"))?;
        }
        if self.any_origin && !self.allow_origin.is_empty() {
            return Err("--any-origin and --allow-origin are mutually exclusive".into());
        }
        let public = !self.listen.ip().is_loopback() || !self.trusted_proxy.is_empty();
        if public && self.allow_origin.is_empty() && !self.any_origin {
            return Err(
                "a non-loopback --listen or a --trusted-proxy needs --allow-origin \
                        (or an explicit --any-origin): WebSockets are not bound by CORS"
                    .into(),
            );
        }
        if self.max_pending < self.max_sessions {
            return Err("--max-pending must be at least --max-sessions".into());
        }
        if self.max_sessions == 0 || self.max_per_ip == 0 || self.max_pending_per_ip == 0 {
            return Err("session caps must be positive".into());
        }
        if self.queue == 0 || self.ping_secs == 0 || self.idle_secs == 0 || self.handshake_secs == 0
        {
            return Err(
                "--queue, --ping-secs, --idle-secs and --handshake-secs must be positive".into(),
            );
        }
        if self.rate_pps == 0
            || self.global_rate_pps == 0
            || self.rate_bytes < MAX_PACT as u64
            || self.global_rate_bytes < MAX_PACT as u64
        {
            return Err("rates must be positive and byte rates at least 1472".into());
        }
        if self.test_drop_every == Some(0) {
            return Err("--test-drop-every must be positive".into());
        }
        Ok(())
    }

    /// [`default_target`] over the `--allow` entries alone. The running
    /// relay asks its current list instead, which includes `--allow-file`.
    pub fn default_target(&self) -> Option<SocketAddrV4> {
        default_target(&self.allow)
    }

    /// [`allows`] over the `--allow` entries alone.
    pub fn allows(&self, target: SocketAddrV4) -> bool {
        allows(&self.allow, target)
    }
}

fn num(flag: &str, value: &str, min: u64) -> Result<u64, String> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{flag} {value:?}: expected a non-negative integer"));
    }
    let n: u64 = value
        .parse()
        .map_err(|_| format!("{flag} {value:?}: out of range"))?;
    if n < min {
        return Err(format!("{flag} {value:?}: must be at least {min}"));
    }
    Ok(n)
}

fn ip_overlap(a: Ipv4Addr, b: IpAddr) -> bool {
    match b.to_canonical() {
        IpAddr::V4(b) => a == b || b.is_unspecified(),
        IpAddr::V6(b) => b.is_unspecified(),
    }
}

/// The client address for caps and logs (doc/26 §6.2.2). If the TCP peer is a
/// trusted proxy, it is the right-most `X-Forwarded-For` entry that is not
/// itself a trusted proxy; otherwise `X-Forwarded-For` is ignored. If the
/// proxy sent nothing usable, the proxy's own address is used.
pub fn client_addr(peer: SocketAddr, headers: &HeaderMap, trusted: &[IpAddr]) -> IpAddr {
    let peer_ip = peer.ip().to_canonical();
    if !trusted.contains(&peer_ip) {
        return peer_ip;
    }
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    for entry in entries.iter().rev() {
        let Some(ip) = parse_forwarded_ip(entry) else {
            // The proxy appends the address it saw on the right; anything
            // unparsable there means the proxy is misconfigured. Do not trust
            // entries further left, which the client controls.
            return peer_ip;
        };
        if !trusted.contains(&ip) {
            return ip;
        }
    }
    peer_ip
}

fn parse_forwarded_ip(s: &str) -> Option<IpAddr> {
    if let Ok(ip) = IpAddr::from_str(s) {
        return Some(ip.to_canonical());
    }
    SocketAddr::from_str(s).ok().map(|a| a.ip().to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    const BASE: [&str; 4] = ["--listen", "127.0.0.1:39300", "--allow", "127.0.0.1:39320"];

    fn parse(extra: &[&str]) -> Result<Config, String> {
        Config::parse(BASE.iter().chain(extra.iter()))
    }

    #[test]
    fn defaults() {
        let c = parse(&[]).unwrap();
        assert_eq!(c, {
            let mut d = Config::new(
                "127.0.0.1:39300".parse().unwrap(),
                vec!["127.0.0.1:39320".parse().unwrap()],
            );
            d.udp_bind = Ipv4Addr::UNSPECIFIED;
            d
        });
        assert_eq!(c.port_quarantine_secs, 120);
        assert_eq!(c.max_sessions, 64);
        assert_eq!(c.max_per_ip, 8);
        assert_eq!(c.handshake_secs, 5);
        assert_eq!(c.max_pending, 128);
        assert_eq!(c.max_pending_per_ip, 16);
        assert_eq!(c.ping_secs, 20);
        assert_eq!(c.idle_secs, 21_600);
        assert_eq!(c.queue, 256);
        assert_eq!((c.rate_pps, c.rate_bytes), (200, 262_144));
        assert_eq!((c.global_rate_pps, c.global_rate_bytes), (5_000, 5_000_000));
        assert!(!c.trace && !c.any_origin && c.test_drop_every.is_none());
        assert_eq!(c.default_target(), Some("127.0.0.1:39320".parse().unwrap()));
    }

    #[test]
    fn every_flag() {
        let c = Config::parse([
            "--listen",
            "0.0.0.0:39300",
            "--allow",
            "127.0.0.1:39320",
            "--allow",
            "10.0.0.5:39320-39329",
            "--udp-bind",
            "127.0.0.1",
            "--udp-ports",
            "39310-39319",
            "--port-quarantine-secs",
            "0",
            "--max-sessions",
            "4",
            "--max-per-ip",
            "2",
            "--handshake-secs",
            "3",
            "--max-pending",
            "8",
            "--max-pending-per-ip",
            "3",
            "--ping-secs",
            "1",
            "--idle-secs",
            "3",
            "--queue",
            "1",
            "--rate-pps",
            "1000",
            "--rate-bytes",
            "1472",
            "--global-rate-pps",
            "9",
            "--global-rate-bytes",
            "99999",
            "--allow-origin",
            "http://127.0.0.1:39330",
            "--allow-origin",
            "https://guest.example",
            "--trusted-proxy",
            "127.0.0.1",
            "--trusted-proxy",
            "::ffff:10.0.0.1",
            "--trace",
            "--test-drop-every",
            "2",
        ])
        .unwrap();
        assert_eq!(c.listen, "0.0.0.0:39300".parse().unwrap());
        assert_eq!(c.allow.len(), 2);
        assert_eq!(
            c.allow[1].ports,
            PortRange {
                first: 39320,
                last: 39329
            }
        );
        assert_eq!(c.udp_bind, Ipv4Addr::LOCALHOST);
        assert_eq!(
            c.udp_ports,
            Some(PortRange {
                first: 39310,
                last: 39319
            })
        );
        assert_eq!(c.port_quarantine_secs, 0);
        assert_eq!((c.max_sessions, c.max_per_ip), (4, 2));
        assert_eq!(
            (c.handshake_secs, c.max_pending, c.max_pending_per_ip),
            (3, 8, 3)
        );
        assert_eq!((c.ping_secs, c.idle_secs, c.queue), (1, 3, 1));
        assert_eq!((c.rate_pps, c.rate_bytes), (1000, 1472));
        assert_eq!((c.global_rate_pps, c.global_rate_bytes), (9, 99_999));
        assert_eq!(c.allow_origin.len(), 2);
        assert_eq!(
            c.trusted_proxy,
            vec![IpAddr::from([127, 0, 0, 1]), IpAddr::from([10, 0, 0, 1])]
        );
        assert!(c.trace);
        assert_eq!(c.test_drop_every, Some(2));
        assert_eq!(c.default_target(), None, "two entries: `to` is required");
    }

    #[test]
    fn refusals() {
        let refused = |args: &[&str], needle: &str| {
            let e = Config::parse(args).expect_err(&format!("{args:?} must be refused"));
            assert!(e.contains(needle), "{args:?}: {e:?} lacks {needle:?}");
        };
        // No --allow.
        refused(&["--listen", "127.0.0.1:39300"], "--allow is required");
        // No --listen.
        refused(&["--allow", "127.0.0.1:39320"], "--listen is required");
        // Unspecified, broadcast, multicast targets.
        for bad in ["0.0.0.0:39320", "255.255.255.255:39320", "224.0.0.1:39320"] {
            refused(
                &["--listen", "127.0.0.1:39300", "--allow", bad],
                "unspecified, broadcast or multicast",
            );
        }
        // Overlap with --listen (same IP, or --listen on the unspecified address).
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39290-39310",
            ],
            "overlaps --listen",
        );
        refused(
            &[
                "--listen",
                "0.0.0.0:39300",
                "--any-origin",
                "--allow",
                "10.1.1.1:39300",
            ],
            "overlaps --listen",
        );
        // Overlap with --udp-ports.
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39315",
                "--udp-ports",
                "39310-39319",
            ],
            "overlaps --udp-ports",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39305-39310",
                "--udp-bind",
                "127.0.0.1",
                "--udp-ports",
                "39310-39319",
            ],
            "overlaps --udp-ports",
        );
        // Public listen or trusted proxy without an Origin policy.
        refused(
            &["--listen", "0.0.0.0:39300", "--allow", "127.0.0.1:39320"],
            "--allow-origin",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--trusted-proxy",
                "127.0.0.1",
            ],
            "--allow-origin",
        );
        // --max-pending below --max-sessions.
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--max-pending",
                "10",
            ],
            "--max-pending",
        );
        // Syntax.
        refused(
            &["--listen", "127.0.0.1:39300", "--allow", "localhost:39320"],
            "IPv4",
        );
        refused(
            &["--listen", "127.0.0.1:39300", "--allow", "[::1]:39320"],
            "IPv4",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39329-39320",
            ],
            "empty port range",
        );
        refused(
            &["--listen", "127.0.0.1:39300", "--allow", "127.0.0.1:0"],
            "bad port",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--queue",
                "0",
            ],
            "at least 1",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--rate-bytes",
                "1000",
            ],
            "1472",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--bogus",
                "1",
            ],
            "unknown",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--listen",
                "127.0.0.1:39301",
                "--allow",
                "127.0.0.1:39320",
            ],
            "twice",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--ping-secs",
            ],
            "needs a value",
        );
        refused(
            &[
                "--listen",
                "127.0.0.1:39300",
                "--allow",
                "127.0.0.1:39320",
                "--any-origin",
                "--allow-origin",
                "http://a",
            ],
            "mutually exclusive",
        );
    }

    #[test]
    fn public_listen_accepted_with_origin_policy() {
        assert!(parse(&["--allow-origin", "http://127.0.0.1:39330"]).is_ok());
        assert!(Config::parse([
            "--listen",
            "0.0.0.0:39300",
            "--allow",
            "127.0.0.1:39320",
            "--allow-origin",
            "https://guest.example"
        ])
        .is_ok());
        assert!(Config::parse([
            "--listen",
            "0.0.0.0:39300",
            "--allow",
            "127.0.0.1:39320",
            "--any-origin"
        ])
        .is_ok());
        // Different IP, same port as --listen: no overlap.
        assert!(parse(&["--allow", "10.0.0.1:39300"]).is_ok());
    }

    #[test]
    fn allow_ranges() {
        let a: Allow = "127.0.0.1:39320-39329".parse().unwrap();
        assert!(a.contains("127.0.0.1:39320".parse().unwrap()));
        assert!(a.contains("127.0.0.1:39325".parse().unwrap()));
        assert!(a.contains("127.0.0.1:39329".parse().unwrap()));
        assert!(!a.contains("127.0.0.1:39319".parse().unwrap()));
        assert!(!a.contains("127.0.0.1:39330".parse().unwrap()));
        assert!(!a.contains("127.0.0.2:39320".parse().unwrap()));
        assert_eq!(a.single(), None);
        let s: Allow = "10.0.0.1:5".parse().unwrap();
        assert_eq!(s.single(), Some("10.0.0.1:5".parse().unwrap()));
        assert!("10.0.0.1".parse::<Allow>().is_err());
        assert!("10.0.0.1:+5".parse::<Allow>().is_err());
        assert!("10.0.0.1:5-".parse::<Allow>().is_err());
        assert!("10.0.0.1:70000".parse::<Allow>().is_err());
        assert!(
            "010.0.0.1:5".parse::<Allow>().is_err(),
            "no octal-looking octets"
        );

        let c = parse(&["--allow", "127.0.0.1:39340-39349"]).unwrap();
        assert!(c.allows("127.0.0.1:39320".parse().unwrap()));
        assert!(c.allows("127.0.0.1:39345".parse().unwrap()));
        assert!(!c.allows("127.0.0.1:39321".parse().unwrap()));
        assert_eq!(c.default_target(), None);
    }

    #[test]
    fn allow_file_text() {
        let list = parse_allow_file(
            "# hosts\n\n127.0.0.1:39320\n  10.0.0.5:39320-39329   # a range\r\n\t\n#127.0.0.9:1\n",
        )
        .unwrap();
        assert_eq!(
            list,
            vec![
                "127.0.0.1:39320".parse().unwrap(),
                "10.0.0.5:39320-39329".parse().unwrap()
            ]
        );
        assert_eq!(parse_allow_file("").unwrap(), vec![]);
        assert_eq!(parse_allow_file("# nothing\n\n").unwrap(), vec![]);
        // One bad line refuses the whole file and names the line.
        let e = parse_allow_file("127.0.0.1:39320\nlocalhost:39320\n").unwrap_err();
        assert!(e.contains("line 2") && e.contains("IPv4"), "{e}");
        let e = parse_allow_file("127.0.0.1:39320 127.0.0.1:39321\n").unwrap_err();
        assert!(e.contains("line 1"), "{e}");
        let e = parse_allow_file("127.0.0.1:0\n").unwrap_err();
        assert!(e.contains("line 1") && e.contains("bad port"), "{e}");
        // The entry cap.
        let many = "10.0.0.1:5\n".repeat(MAX_ALLOW_FILE_ENTRIES);
        assert_eq!(
            parse_allow_file(&many).unwrap().len(),
            MAX_ALLOW_FILE_ENTRIES
        );
        let e = parse_allow_file(&format!("{many}10.0.0.1:5\n")).unwrap_err();
        assert!(e.contains("more than"), "{e}");
    }

    /// A file under the system temporary directory, removed on drop.
    struct TempFile(std::path::PathBuf);
    impl TempFile {
        fn new(name: &str, text: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "mesa-ws-relay-config-{}-{name}",
                std::process::id()
            ));
            std::fs::write(&path, text).unwrap();
            Self(path)
        }
        fn arg(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn allow_file_flag() {
        let listen = ["--listen", "127.0.0.1:39300"];
        let with = |extra: &[&str]| Config::parse(listen.iter().chain(extra.iter()));
        // The file alone satisfies "an allowlist is required".
        let one = TempFile::new("one", "127.0.0.1:39320\n");
        let c = with(&["--allow-file", one.arg()]).unwrap();
        assert!(c.allow.is_empty());
        let list = c.load_allow().unwrap();
        assert_eq!(list, vec!["127.0.0.1:39320".parse().unwrap()]);
        assert_eq!(
            default_target(&list),
            Some("127.0.0.1:39320".parse().unwrap())
        );
        assert!(allows(&list, "127.0.0.1:39320".parse().unwrap()));
        assert!(!allows(&list, "127.0.0.1:39321".parse().unwrap()));
        // --allow entries come first and the file adds to them.
        let c = with(&["--allow", "10.0.0.1:7", "--allow-file", one.arg()]).unwrap();
        let list = c.load_allow().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(default_target(&list), None, "two entries: `to` is required");
        // The file is read again on every call.
        std::fs::write(&one.0, "127.0.0.1:39320\n127.0.0.1:39321\n").unwrap();
        assert_eq!(c.load_allow().unwrap().len(), 3);
        // An empty file is an empty list, not an error.
        let empty = TempFile::new("empty", "# no hosts yet\n");
        let c = with(&["--allow-file", empty.arg()]).unwrap();
        assert_eq!(c.load_allow().unwrap(), vec![]);

        let refused = |args: &[&str], needle: &str| {
            let e = with(args).expect_err(&format!("{args:?} must be refused"));
            assert!(e.contains(needle), "{args:?}: {e:?} lacks {needle:?}");
        };
        // Neither --allow nor --allow-file.
        refused(&[], "--allow is required");
        // A missing file, a directory, a bad line.
        refused(&["--allow-file", "/nonexistent/mesa-allow"], "--allow-file");
        refused(
            &["--allow-file", std::env::temp_dir().to_str().unwrap()],
            "not a regular file",
        );
        let bad = TempFile::new("bad", "127.0.0.1:39320\nexample.org:1\n");
        refused(&["--allow-file", bad.arg()], "line 2");
        // File entries pass the same refusals as --allow entries.
        let zero = TempFile::new("zero", "0.0.0.0:39320\n");
        refused(
            &["--allow-file", zero.arg()],
            "unspecified, broadcast or multicast",
        );
        let own = TempFile::new("own", "127.0.0.1:39290-39310\n");
        refused(&["--allow-file", own.arg()], "overlaps --listen");
        let pool = TempFile::new("pool", "127.0.0.1:39315\n");
        refused(
            &[
                "--allow-file",
                pool.arg(),
                "--udp-bind",
                "127.0.0.1",
                "--udp-ports",
                "39310-39319",
            ],
            "overlaps --udp-ports",
        );
        refused(
            &["--allow-file", one.arg(), "--allow-file", one.arg()],
            "twice",
        );
        refused(&["--allow-file", ""], "needs a path");
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn client_addr_trusted_proxy() {
        let proxy: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let trusted = [IpAddr::from([127, 0, 0, 1]), IpAddr::from([10, 0, 0, 2])];
        let a = client_addr(proxy, &xff(&["203.0.113.7"]), &trusted);
        let b = client_addr(proxy, &xff(&["198.51.100.9"]), &trusted);
        assert_eq!(a, IpAddr::from([203, 0, 113, 7]));
        assert_eq!(b, IpAddr::from([198, 51, 100, 9]));
        assert_ne!(a, b);
        // Right-most untrusted entry wins; client-supplied entries to its left are ignored.
        assert_eq!(
            client_addr(proxy, &xff(&["6.6.6.6, 203.0.113.7, 10.0.0.2"]), &trusted),
            IpAddr::from([203, 0, 113, 7])
        );
        // Several header lines are one list, in order.
        assert_eq!(
            client_addr(proxy, &xff(&["6.6.6.6", "203.0.113.8"]), &trusted),
            IpAddr::from([203, 0, 113, 8])
        );
        // Missing, all-trusted or garbage right-most entry: the proxy's own address.
        assert_eq!(client_addr(proxy, &HeaderMap::new(), &trusted), proxy.ip());
        assert_eq!(
            client_addr(proxy, &xff(&["10.0.0.2"]), &trusted),
            proxy.ip()
        );
        assert_eq!(
            client_addr(proxy, &xff(&["6.6.6.6, junk"]), &trusted),
            proxy.ip()
        );
        // IPv4-mapped peers are canonicalised before the trust check.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:50000".parse().unwrap();
        assert_eq!(
            client_addr(mapped, &xff(&["203.0.113.7"]), &trusted),
            IpAddr::from([203, 0, 113, 7])
        );
    }

    #[test]
    fn client_addr_untrusted_ignores_xff() {
        let peer: SocketAddr = "192.0.2.4:50000".parse().unwrap();
        let trusted = [IpAddr::from([127, 0, 0, 1])];
        assert_eq!(
            client_addr(peer, &xff(&["203.0.113.7"]), &trusted),
            peer.ip()
        );
        assert_eq!(client_addr(peer, &xff(&["203.0.113.7"]), &[]), peer.ip());
    }
}
