//! The TLS handshake and every response read are bounded by the
//! per-operation timeout and by the overall deadline, against peers that
//! stall: one that accepts TCP and never speaks TLS, one that answers half a
//! response and stops, and one that trickles a byte at a time. Loopback only.

mod common;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use omdrop_proto::tls::{ClientAuth, client_config, server_config};
use omdrop_send::client::{Client, Outgoing, Sender};
use omdrop_send::error::PyErr;
use omdrop_send::http::{Body, Conn, Endpoint, ExchangePhase};
use omdrop_send::log::Logger;
use rustls::{ServerConnection, StreamOwned};

struct Material {
    _dir: tempfile::TempDir,
    cert: Vec<u8>,
    key: Vec<u8>,
}

fn material() -> Material {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = pair(dir.path(), "peer");
    Material {
        _dir: dir,
        cert,
        key,
    }
}

/// How the fake peer misbehaves.
#[derive(Clone, Copy)]
enum Peer {
    /// Accepts TCP, never answers the Client Hello.
    SilentHandshake,
    /// Completes TLS, reads the request, sends half a response, stalls.
    HalfResponse,
    /// Completes TLS, drains a chunked request, sends a truncated response, and closes.
    TruncatedBody,
    /// Completes TLS, then sends the response one byte every 300 ms.
    Trickle,
}

fn serve(m: &Material, how: Peer) -> u16 {
    let config: Arc<rustls::ServerConfig> =
        server_config(&identity(&m.cert, &m.key, None), ClientAuth::None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let Ok((sock, _)) = listener.accept() else {
            return;
        };
        if let Peer::SilentHandshake = how {
            std::thread::sleep(Duration::from_secs(30));
            drop(sock);
            return;
        }
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), sock);
        let mut buf = [0u8; 4096];
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc";
        match how {
            Peer::HalfResponse => {
                let _ = tls.read(&mut buf);
                let _ = tls.write_all(answer);
                let _ = tls.flush();
                std::thread::sleep(Duration::from_secs(30));
            }
            Peer::TruncatedBody => {
                let mut req = Vec::new();
                while !req.windows(5).any(|w| w == b"0\r\n\r\n") {
                    match tls.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = tls.write_all(answer);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
            Peer::Trickle => {
                let _ = tls.read(&mut buf);
                for b in answer.iter().chain(std::iter::repeat(&b'x')).take(400) {
                    if tls.write_all(&[*b]).and_then(|()| tls.flush()).is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
            Peer::SilentHandshake => {}
        }
    });
    port
}

fn attempt(m: &Material, how: Peer, op: Duration, deadline: Option<Duration>) -> (Duration, PyErr) {
    let port = serve(m, how);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let started = Instant::now();
    let deadline = deadline.map(|d| started + d);
    let result = Conn::open(&ep, &tls, Some(op), deadline)
        .and_then(|mut c| c.post("/Discover", &ep.host_header(), &[], Body::Bytes(b"x")));
    let elapsed = started.elapsed();
    let err = result.expect_err("a stalled peer must fail");
    (elapsed, PyErr::from_io(&err))
}

fn assert_bounded(name: &str, elapsed: Duration, bound: Duration) {
    eprintln!(
        "{name}: failed after {:.3} s (bound {:.3} s)",
        elapsed.as_secs_f64(),
        bound.as_secs_f64()
    );
    assert!(
        elapsed >= bound.mul_f64(0.9),
        "{name}: gave up early at {elapsed:?}"
    );
    assert!(
        elapsed <= bound + Duration::from_millis(500),
        "{name}: took {elapsed:?}, bound {bound:?}"
    );
}

#[test]
fn a_silent_handshake_is_bounded_by_the_op_timeout() {
    let m = material();
    let (elapsed, err) = attempt(&m, Peer::SilentHandshake, Duration::from_secs(1), None);
    assert_eq!(err.repr, "TimeoutError('timed out')");
    assert_bounded("silent handshake, op 1 s", elapsed, Duration::from_secs(1));
}

#[test]
fn a_silent_handshake_is_bounded_by_the_deadline() {
    let m = material();
    let (elapsed, err) = attempt(
        &m,
        Peer::SilentHandshake,
        Duration::from_secs(10),
        Some(Duration::from_millis(700)),
    );
    assert_eq!(err.class, "TimeoutError");
    assert_bounded(
        "silent handshake, op 10 s, deadline 0.7 s",
        elapsed,
        Duration::from_millis(700),
    );
}

#[test]
fn a_half_response_is_bounded_by_the_op_timeout() {
    let m = material();
    let (elapsed, err) = attempt(&m, Peer::HalfResponse, Duration::from_secs(1), None);
    assert_eq!(err.class, "TimeoutError");
    // Handshake and request are instant on loopback; the stalled body read
    // is the one that times out.
    assert_bounded("half response, op 1 s", elapsed, Duration::from_secs(1));
}

#[test]
fn a_trickling_peer_is_bounded_by_the_deadline() {
    let m = material();
    // Each byte arrives inside the 1 s op timeout, so only the deadline
    // can end this exchange.
    let (elapsed, err) = attempt(
        &m,
        Peer::Trickle,
        Duration::from_secs(1),
        Some(Duration::from_secs(2)),
    );
    assert_eq!(err.class, "TimeoutError");
    assert_bounded(
        "trickle, op 1 s, deadline 2 s",
        elapsed,
        Duration::from_secs(2),
    );
}

#[test]
fn failed_post_reports_phase_and_samples_tcp_info_while_open() {
    let m = material();
    let port = serve(&m, Peer::HalfResponse);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let mut conn = Conn::open(&ep, &tls, Some(Duration::from_millis(400)), None).unwrap();
    let (phase, err) = conn
        .post_phased("/Upload", &ep.host_header(), &[], Body::Bytes(b"x"))
        .expect_err("half response must time out");
    assert_eq!(phase, ExchangePhase::ResponseRead);
    assert_eq!(PyErr::from_io(&err).class, "TimeoutError");
    let info = conn.tcp_info().expect("open upload socket yields TCP_INFO");
    assert_eq!(info.state, Some(1));
    assert!(info.snd_mss_bytes.is_some_and(|v| v > 0), "{info:?}");
    assert!(info.rto_us.is_some_and(|v| v > 0), "{info:?}");
}

#[test]
fn failed_stream_producer_reports_request_body_phase() {
    let m = material();
    let port = serve(&m, Peer::HalfResponse);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let mut conn = Conn::open(&ep, &tls, Some(Duration::from_millis(400)), None).unwrap();
    let mut produce = |_w: &mut dyn std::io::Write| -> std::io::Result<()> {
        Err(std::io::Error::from_raw_os_error(libc::EIO))
    };
    let (phase, err) = conn
        .post_phased(
            "/Upload",
            &ep.host_header(),
            &[],
            Body::Stream(&mut produce),
        )
        .expect_err("body producer error must fail post_phased");
    assert_eq!(phase, ExchangePhase::RequestBody);
    assert_eq!(err.raw_os_error(), Some(libc::EIO));
    let info = conn.tcp_info().expect("open upload socket yields TCP_INFO");
    assert_eq!(info.state, Some(1));
}

#[test]
fn upload_failure_preserves_original_error_and_drops_connection() {
    let m = material();
    let port = serve(&m, Peer::HalfResponse);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let sender = Sender {
        tls,
        record: None,
        computer_name: "test".to_owned(),
        computer_model: "Linux".to_owned(),
        service_id: "001122334455".to_owned(),
        iface: "lo".to_owned(),
        verbose: false,
        auth_tag: None,
        should_convert: false,
        op_timeout: Some(Duration::from_millis(400)),
        bound_upload: false,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("payload.bin");
    std::fs::write(&file, b"hello upload diagnostics").unwrap();
    let out = Outgoing::new(&file).unwrap();
    let log = Logger::capture();
    let mut client = Client::new(&sender, ep, &log);
    let err = client
        .upload(&[out])
        .expect_err("stalled response must fail upload");
    assert_eq!(PyErr::from_io(&err).repr, "TimeoutError('timed out')");
    assert!(
        client.conn.is_none(),
        "failed upload drops its connection after sampling diagnostics"
    );
    let warnings: Vec<String> = log
        .captured()
        .into_iter()
        .filter(|line| line.starts_with("WARNING:airdrop:upload failure: "))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "expected exactly one upload failure diagnostic, got {warnings:?}"
    );
    let diag = &warnings[0];
    assert!(diag.contains("phase=response_read"), "{diag}");
    assert!(diag.contains("observed=would_block"), "{diag}");
    assert!(diag.contains(&format!("errno={}", libc::EAGAIN)), "{diag}");
    assert!(diag.contains("state=ESTABLISHED(1)"), "{diag}");
    assert!(diag.contains("snd_mss="), "{diag}");
    assert!(diag.contains("rto="), "{diag}");
}

#[test]
fn upload_early_eof_logs_eof_and_preserves_incomplete_read() {
    let m = material();
    let port = serve(&m, Peer::TruncatedBody);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let sender = Sender {
        tls,
        record: None,
        computer_name: "test".to_owned(),
        computer_model: "Linux".to_owned(),
        service_id: "001122334455".to_owned(),
        iface: "lo".to_owned(),
        verbose: false,
        auth_tag: None,
        should_convert: false,
        op_timeout: Some(Duration::from_secs(2)),
        bound_upload: false,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("payload.bin");
    std::fs::write(&file, b"hello early eof").unwrap();
    let out = Outgoing::new(&file).unwrap();
    let log = Logger::capture();
    let mut client = Client::new(&sender, ep, &log);
    let err = client
        .upload(&[out])
        .expect_err("truncated response must fail upload");
    assert_eq!(
        PyErr::from_io(&err).repr,
        "IncompleteRead('3 bytes read, 97 more expected')"
    );
    assert!(client.conn.is_none());
    let warnings: Vec<String> = log
        .captured()
        .into_iter()
        .filter(|line| line.starts_with("WARNING:airdrop:upload failure: "))
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let diag = &warnings[0];
    assert!(diag.contains("phase=response_read"), "{diag}");
    assert!(diag.contains("observed=eof"), "{diag}");
    assert!(diag.contains("errno=none"), "{diag}");
    assert!(diag.contains("snd_mss="), "{diag}");
    assert!(diag.contains("rto="), "{diag}");
}

fn serve_upload_ok(
    m: &Material,
    close_after_ok: bool,
) -> (u16, std::sync::mpsc::Receiver<(Instant, Duration)>) {
    let config: Arc<rustls::ServerConfig> =
        server_config(&identity(&m.cert, &m.key, None), ClientAuth::None).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let Ok((sock, _)) = listener.accept() else {
            return;
        };
        let mut tls = StreamOwned::new(ServerConnection::new(config).unwrap(), sock);
        let mut buf = [0u8; 4096];
        let mut req = Vec::new();
        loop {
            if let Some(hdr_end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                let body = &req[hdr_end + 4..];
                if body == b"0\r\n\r\n" || body.ends_with(b"\r\n0\r\n\r\n") {
                    break;
                }
            }
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let _ = tls.flush();
        let answered = Instant::now();
        if close_after_ok {
            tls.conn.send_close_notify();
            let _ = tls.flush();
            let _ = tx.send((answered, answered.elapsed()));
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_secs(5)));
        loop {
            match tls.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = tx.send((answered, answered.elapsed()));
    });
    (port, rx)
}

#[test]
fn upload_waits_briefly_for_keepalive_peer_before_closing() {
    let m = material();
    let (port, close_rx) = serve_upload_ok(&m, false);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let sender = Sender {
        tls,
        record: None,
        computer_name: "test".to_owned(),
        computer_model: "Linux".to_owned(),
        service_id: "001122334455".to_owned(),
        iface: "lo".to_owned(),
        verbose: false,
        auth_tag: None,
        should_convert: false,
        op_timeout: Some(Duration::from_secs(2)),
        bound_upload: false,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("payload.bin");
    std::fs::write(&file, b"hello keepalive post-ok wait").unwrap();
    let out = Outgoing::new(&file).unwrap();
    let log = Logger::capture();
    let start = Instant::now();
    let mut client = Client::new(&sender, ep, &log);
    assert!(client.upload(&[out]).expect("upload must succeed"));
    drop(client);
    let total = start.elapsed();
    let (_, fin_delay) = close_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("server must observe client close");
    assert!(
        fin_delay >= Duration::from_millis(180),
        "client closed too soon after 200 OK: {fin_delay:?}"
    );
    assert!(
        total < Duration::from_millis(1500),
        "post-OK close wait must stay bounded: {total:?}"
    );
}

#[test]
fn upload_returns_immediately_when_peer_closes_after_ok() {
    let m = material();
    let (port, close_rx) = serve_upload_ok(&m, true);
    let tls = client_config(&identity(&m.cert, &m.key, None)).unwrap();
    let ep = Endpoint::resolve("127.0.0.1", port, "lo").unwrap();
    let sender = Sender {
        tls,
        record: None,
        computer_name: "test".to_owned(),
        computer_model: "Linux".to_owned(),
        service_id: "001122334455".to_owned(),
        iface: "lo".to_owned(),
        verbose: false,
        auth_tag: None,
        should_convert: false,
        op_timeout: Some(Duration::from_secs(2)),
        bound_upload: false,
    };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("payload.bin");
    std::fs::write(&file, b"hello immediate peer close").unwrap();
    let out = Outgoing::new(&file).unwrap();
    let log = Logger::capture();
    let mut client = Client::new(&sender, ep, &log);
    assert!(client.upload(&[out]).expect("upload must succeed"));
    let done = Instant::now();
    let (answered, _) = close_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("server must send 200 OK");
    let after_ok = done.saturating_duration_since(answered);
    assert!(
        after_ok < Duration::from_millis(180),
        "peer closed immediately, wait after 200 OK should not block: {after_ok:?}"
    );
    assert!(
        client.conn.as_ref().is_some_and(|c| c.closed),
        "peer close marks connection closed"
    );
}
