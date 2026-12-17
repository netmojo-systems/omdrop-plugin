//! Bounded desktop consent. Peer text is never evaluated as a command.
use crate::log::{info, warning};
use futures_lite::{StreamExt, future};
use omdrop_proto::{archive::is_unsafe_char, receive_answer};
use plist::{Dictionary, Value};
use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub fn required(path: &Path) -> bool {
    match std::fs::read_to_string(path) {
        Ok(value) => value.trim() != "auto",
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}
/// Sender text without the characters that could reorder or hide what is shown.
fn clean(value: &str) -> String {
    value
        .chars()
        .take(160)
        .filter(|&c| !is_unsafe_char(c) || c == '/' || c == '\\')
        .collect()
}
fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
/// `text` cut to `max` characters, ending in an ellipsis when cut.
fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut cut: String = text.chars().take(max.saturating_sub(1)).collect();
    cut.push('…');
    cut
}
fn plural(n: usize, one: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {one}s")
    }
}
/// Characters a body line surely holds, and the lines the shell shows before
/// opening the rest on hover, which would push the buttons down under the pointer.
const LINE_CHARS: usize = 44;
const BODY_LINES: usize = 2;
const SENDER_CHARS: usize = 32;
/// Characters one of several names keeps, so a few fit the body.
const NAME_CHARS: usize = 20;
/// `name` cut to `max` characters in its stem, keeping a short extension.
fn clip_name(name: &str, max: usize) -> String {
    let (stem, ext) = omdrop_proto::archive::split_ext(name);
    let ext_len = ext.chars().count();
    if name.chars().count() <= max || ext_len > 6 || ext_len + 2 > max {
        return clip(name, max);
    }
    clip(stem, max - ext_len) + ext
}
/// Lines `text` takes when wrapped at spaces to `LINE_CHARS`, as the shell wraps it.
fn wrapped_lines(text: &str) -> usize {
    let (mut lines, mut col) = (1, 0);
    for word in text.split(' ') {
        let w = word.chars().count();
        if col > 0 && col + 1 + w <= LINE_CHARS {
            col += 1 + w;
            continue;
        }
        if col > 0 {
            lines += 1;
        }
        lines += w.saturating_sub(1) / LINE_CHARS;
        col = if w == 0 { 0 } else { (w - 1) % LINE_CHARS + 1 };
    }
    lines
}
/// The names, comma-separated, as many as fit the body, then how many more there are.
fn names_line(names: &[String]) -> String {
    let more = |rest: usize| {
        if rest > 0 {
            format!(" (+{rest} more)")
        } else {
            String::new()
        }
    };
    let mut shown = String::new();
    let mut count = 0;
    for (i, name) in names.iter().enumerate() {
        let name = clip_name(
            name,
            if names.len() == 1 {
                LINE_CHARS
            } else {
                NAME_CHARS
            },
        );
        let next = if count == 0 {
            name
        } else {
            format!("{shown}, {name}")
        };
        if wrapped_lines(&(next.clone() + &more(names.len() - i - 1))) > BODY_LINES {
            break;
        }
        shown = next;
        count += 1;
    }
    shown + &more(names.len() - count)
}
fn links(ask: &Dictionary) -> bool {
    match ask.get("TransferType") {
        Some(Value::Dictionary(types)) => types.contains_key("links"),
        Some(Value::Array(types)) => types.iter().any(|v| v.as_string() == Some("links")),
        _ => false,
    }
}
/// The card's headline, naming the sender and what is offered, and its body:
/// the names, short enough that the shell never opens more of it on hover.
fn description(ask: &Dictionary) -> (String, String) {
    let sender = clean(
        ask.get("SenderComputerName")
            .and_then(Value::as_string)
            .unwrap_or("Unknown device"),
    );
    let empty = Vec::new();
    let (summary, names) = if links(ask) {
        let urls: Vec<&str> = ask
            .get("Items")
            .and_then(Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .filter_map(Value::as_string)
            .filter(|url| {
                (url.starts_with("https://") || url.starts_with("http://"))
                    && url.len() <= crate::server::MAX_LINK_URL_BYTES
                    && !url
                        .chars()
                        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
            })
            .collect();
        let names: Vec<String> = urls
            .iter()
            .map(|url| {
                // Show the actual destinations, never unrelated Files metadata.
                let authority = url
                    .split_once("://")
                    .unwrap()
                    .1
                    .split(['/', '?', '#'])
                    .next()
                    .unwrap_or("");
                clean(authority.rsplit('@').next().unwrap_or(""))
            })
            .collect();
        (plural(urls.len(), "link"), names)
    } else {
        let files = ask.get("Files").and_then(Value::as_array).unwrap_or(&empty);
        let size = files.iter().try_fold(0u64, |sum, f| {
            sum.checked_add(f.as_dictionary()?.get("FileSize")?.as_unsigned_integer()?)
        });
        let size = match size {
            Some(n) if n >= 1_048_576 => format!(", {:.1} MiB", n as f64 / 1_048_576.0),
            Some(n) if n >= 1024 => format!(", {:.1} KiB", n as f64 / 1024.0),
            Some(n) => format!(", {n} bytes"),
            None => ", size unknown".to_string(),
        };
        let names = files
            .iter()
            .map(|f| {
                clean(
                    f.as_dictionary()
                        .and_then(|d| d.get("FileName"))
                        .and_then(Value::as_string)
                        .unwrap_or(""),
                )
            })
            .collect::<Vec<_>>();
        (plural(files.len(), "file") + &size, names)
    };
    let headline = format!("AirDrop from {}: {summary}", clip(&sender, SENDER_CHARS));
    (headline, escape(&names_line(&names)))
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|p| p.join(name))
        .find(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0))
}
enum Backend {
    /// Omarchy's shell, reached with `busctl` the way `omarchy-notification-send` reaches it.
    Omarchy {
        program: PathBuf,
        answer_command: PathBuf,
    },
    Standard {
        program: PathBuf,
    },
}

const ACTION_REPLY_GRACE: Duration = Duration::from_millis(500);
/// How long a prompt waits for an answer: just under an iPhone's own limit,
/// about 46 s, so the receiver answers first and the phone shows "Declined".
const PROMPT_TIMEOUT: Duration = Duration::from_secs(45);

/// How a receive request ended. Only `Accepted` lets the transfer through.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Accepted,
    Declined,
    Dismissed,
    TimedOut,
    SenderGone,
    Failed(String),
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Accepted => f.write_str("accepted"),
            Outcome::Declined => f.write_str("declined"),
            Outcome::Dismissed => f.write_str("dismissed without an answer"),
            Outcome::TimedOut => f.write_str("not answered in time"),
            Outcome::SenderGone => f.write_str("abandoned: the sender left"),
            Outcome::Failed(why) => write!(f, "refused: the notification failed: {why}"),
        }
    }
}

/// Subscribe before displaying the toast, so closing it immediately cannot
/// race subscription setup. Only the notification daemon's signals count.
struct ClosedSignals {
    _connection: zbus::blocking::Connection,
    stream: zbus::proxy::SignalStream<'static>,
    early: VecDeque<u32>,
}
impl ClosedSignals {
    fn new(connection: zbus::blocking::Connection) -> zbus::Result<Self> {
        let proxy = zbus::blocking::Proxy::new(
            &connection,
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
        )?;
        let stream = future::block_on(proxy.inner().receive_signal("NotificationClosed"))?;
        Ok(Self {
            _connection: connection,
            stream,
            early: VecDeque::new(),
        })
    }
    /// Whether the daemon closed notification `id`; an error once its signals stop.
    fn closed(&mut self, id: Option<u32>) -> Result<bool, String> {
        // Bound unrelated desktop traffic and retain early signals while the
        // notification helper is still printing its id.
        for _ in 0..64 {
            match future::block_on(future::poll_once(self.stream.next())) {
                Some(Some(message)) => {
                    if let Ok((id, _reason)) = message.body().deserialize::<(u32, u32)>() {
                        if self.early.len() == 64 {
                            self.early.pop_front();
                        }
                        self.early.push_back(id);
                    }
                }
                Some(None) => return Err("the notification daemon's signals stopped".into()),
                None => break,
            }
        }
        Ok(id.is_some_and(|id| self.early.contains(&id)))
    }
}

pub fn request(ask: &Dictionary, cancelled: &dyn Fn() -> bool) -> bool {
    let outcome = ask_desktop(ask, cancelled);
    match outcome {
        Outcome::Failed(_) => warning!("receive request {outcome}"),
        _ => info!("receive request {outcome}"),
    }
    outcome == Outcome::Accepted
}

/// The package splits the CLI from its helpers. A development build keeps
/// them together. Never let PATH select the recipient of a reply token.
fn answer_command(receiver: &Path) -> Option<PathBuf> {
    let dir = receiver.parent()?;
    Some(if dir == Path::new("/usr/lib/omdrop-core") {
        PathBuf::from("/usr/bin/omdrop")
    } else {
        dir.join("omdrop")
    })
}

fn ask_desktop(ask: &Dictionary, cancelled: &dyn Fn() -> bool) -> Outcome {
    let backend = if which("omarchy-notification-send").is_some() {
        let Some(answer_command) = std::env::current_exe()
            .ok()
            .as_deref()
            .and_then(answer_command)
        else {
            return Outcome::Failed("cannot locate the omdrop command for the buttons".into());
        };
        Backend::Omarchy {
            program: PathBuf::from("busctl"),
            answer_command,
        }
    } else {
        Backend::Standard {
            program: PathBuf::from("notify-send"),
        }
    };
    if matches!(backend, Backend::Omarchy { .. }) {
        let mut closed = match zbus::blocking::Connection::session().and_then(ClosedSignals::new) {
            Ok(closed) => closed,
            Err(e) => return Outcome::Failed(format!("D-Bus session: {e}")),
        };
        chime();
        let (headline, body) = description(ask);
        prompt_watching(
            &backend,
            &headline,
            &body,
            PROMPT_TIMEOUT,
            cancelled,
            &receive_answer::directory(),
            &mut |id| closed.closed(id),
        )
    } else {
        chime();
        let (headline, body) = description(ask);
        prompt(
            &backend,
            &headline,
            &body,
            PROMPT_TIMEOUT,
            cancelled,
            &receive_answer::directory(),
        )
    }
}

/// The receiver's unit runs in the plugin's directory, which ships this sound.
const CHIME: &str = "share/sounds/request.wav";

/// Sound a request, or an arrival nobody was asked about, as a Mac does. A
/// missing player or sound loses only the chime.
pub fn chime() {
    static PLAYING: std::sync::Mutex<Option<Child>> = std::sync::Mutex::new(None);
    let mut playing = PLAYING.lock().unwrap_or_else(|e| e.into_inner());
    // One player at a time: a wedged sound server must not let senders pile up processes.
    if let Some(child) = playing.as_mut()
        && matches!(child.try_wait(), Ok(None))
    {
        return;
    }
    let Ok(sound) = std::env::current_dir().map(|dir| dir.join(CHIME)) else {
        return;
    };
    if !sound.is_file() {
        return;
    }
    for player in ["pw-play", "paplay"] {
        match Command::new(player)
            .arg(&sound)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => {
                *playing = Some(child);
                return;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                warning!("request sound: {player}: {e}");
                return;
            }
        }
    }
}

struct Reply {
    socket: UnixDatagram,
    path: PathBuf,
    token: String,
}
impl Reply {
    fn new(directory: &Path) -> io::Result<Self> {
        receive_answer::private_directory(directory, true)?;
        let mut random = [0u8; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
        let token: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = receive_answer::socket_path(directory, &token)?;
        let socket = UnixDatagram::bind(&path)?;
        let reply = Self {
            socket,
            path,
            token,
        };
        std::fs::set_permissions(&reply.path, std::fs::Permissions::from_mode(0o600))?;
        reply.socket.set_nonblocking(true)?;
        Ok(reply)
    }
    /// What arrived on the reply socket, `None` while nothing has.
    fn answer(&self) -> Option<Answer> {
        let mut bytes = [0u8; 16];
        loop {
            return match self.socket.recv(&mut bytes) {
                Ok(n) => Some(match &bytes[..n] {
                    b"accept" => Answer::Done(Outcome::Accepted),
                    b"decline" => Answer::Done(Outcome::Declined),
                    b"click" => Answer::CardClicked,
                    _ => Answer::Done(Outcome::Failed(
                        "malformed answer on the reply socket".into(),
                    )),
                }),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => Some(Answer::Done(Outcome::Failed(format!("reply socket: {e}")))),
            };
        }
    }
}

enum Answer {
    Done(Outcome),
    /// The card's body was clicked; the shell closes the card right after.
    CardClicked,
}
impl Drop for Reply {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn drain(child: &mut Child, output: &mut Vec<u8>) -> io::Result<()> {
    if let Some(stdout) = &mut child.stdout {
        let mut buf = [0u8; 128];
        loop {
            match stdout.read(&mut buf) {
                Ok(0) => break,
                Ok(n) if output.len() + n <= 128 => output.extend_from_slice(&buf[..n]),
                Ok(_) => return Err(io::Error::other("notification helper output too long")),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}
fn prompt(
    backend: &Backend,
    headline: &str,
    description: &str,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
    directory: &Path,
) -> Outcome {
    prompt_watching(
        backend,
        headline,
        description,
        timeout,
        cancelled,
        directory,
        &mut |_| Ok(false),
    )
}

fn prompt_watching(
    backend: &Backend,
    headline: &str,
    description: &str,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
    directory: &Path,
    closed: &mut dyn FnMut(Option<u32>) -> Result<bool, String>,
) -> Outcome {
    if cancelled() {
        return Outcome::SenderGone;
    }
    let native = matches!(backend, Backend::Omarchy { .. });
    let reply = if native {
        match Reply::new(directory) {
            Ok(reply) => Some(reply),
            Err(e) => return Outcome::Failed(format!("reply socket: {e}")),
        }
    } else {
        None
    };
    let native_card = match (backend, &reply) {
        (Backend::Omarchy { answer_command, .. }, Some(reply)) => {
            let argv = |answer: &str| {
                serde_json::json!([
                    answer_command.to_string_lossy(),
                    "receive-answer",
                    reply.token,
                    answer
                ])
            };
            Some(Card {
                buttons: serde_json::json!([
                    {"label": "Accept", "argv": argv("accept")},
                    {"label": "Decline", "argv": argv("decline")},
                ])
                .to_string(),
                click: argv("click").to_string(),
            })
        }
        _ => None,
    };
    let mut command = match backend {
        Backend::Omarchy { program, .. } => {
            omarchy_notify(program, 0, headline, description, native_card.as_ref())
        }
        Backend::Standard { program } => {
            let mut command = Command::new(program);
            command.args([
                "--wait",
                "--print-id",
                "--urgency=critical",
                "--expire-time=45000",
                "--app-name=Omdrop",
                "--action=reject=Decline",
                "--action=accept=Accept",
                "--",
                headline,
                description,
            ]);
            command
        }
    };
    let program = PathBuf::from(command.get_program());
    let mut child = match command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return Outcome::Failed(format!("{}: {e}", program.display())),
    };
    let stdout = child.stdout.as_ref().unwrap();
    // SAFETY: stdout owns this valid fd. Nonblocking reads bound both native
    // helpers (which return immediately) and standard helpers (which wait).
    let flags = unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_GETFL) };
    let nonblocking = flags >= 0
        && unsafe { libc::fcntl(stdout.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0;
    let deadline = Instant::now() + timeout;
    let mut output = Vec::new();
    let mut closed_deadline = None;
    let mut current_id = None;
    let mut clicked_at: Option<Instant> = None;
    let outcome = loop {
        if !nonblocking {
            break Outcome::Failed("cannot read the notification helper without blocking".into());
        }
        if cancelled() {
            break Outcome::SenderGone;
        }
        if Instant::now() >= deadline {
            break Outcome::TimedOut;
        }
        if let Err(e) = drain(&mut child, &mut output) {
            break Outcome::Failed(format!("notification helper output: {e}"));
        }
        match reply.as_ref().and_then(Reply::answer) {
            Some(Answer::Done(outcome)) => break outcome,
            Some(Answer::CardClicked) => clicked_at = Some(Instant::now()),
            None => {}
        }
        if current_id.is_none() {
            current_id = notification_id(&output);
        }
        if native && closed_deadline.is_none() {
            match closed(current_id) {
                // Omarchy also closes the toast when launching an action command.
                // Give that in-flight one-use reply a short grace period; closing
                // without a button never becomes an implicit acceptance.
                Ok(true) => closed_deadline = Some(Instant::now() + ACTION_REPLY_GRACE),
                Ok(false) => {}
                Err(why) => break Outcome::Failed(why),
            }
        }
        // A card click closes the card in the shell; only × or a button may end
        // the request, so the same card is shown again.
        if closed_deadline.is_some()
            && clicked_at.is_some_and(|at| at.elapsed() < 4 * ACTION_REPLY_GRACE)
            && let (Backend::Omarchy { program, .. }, Some(card)) = (backend, &native_card)
        {
            let mut again = omarchy_notify(program, 0, headline, description, Some(card));
            match again.stderr(Stdio::null()).output() {
                Ok(out) if out.status.success() && notification_id(&out.stdout).is_some() => {
                    current_id = notification_id(&out.stdout);
                    closed_deadline = None;
                    clicked_at = None;
                    continue;
                }
                Ok(out) => {
                    break Outcome::Failed(format!("showing the card again: {}", out.status));
                }
                Err(e) => break Outcome::Failed(format!("showing the card again: {e}")),
            }
        }
        if closed_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            break Outcome::Dismissed;
        }
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                break Outcome::Failed(format!("notification helper exited with {status}"));
            }
            Ok(Some(_)) if !native => {
                if let Err(e) = drain(&mut child, &mut output) {
                    break Outcome::Failed(format!("notification helper output: {e}"));
                }
                let text = String::from_utf8_lossy(&output);
                let mut lines = text.lines();
                if lines.next().is_none_or(str::is_empty) {
                    break Outcome::Failed("notification helper printed no notification id".into());
                }
                // An id alone, or an empty action, is the notification closing unanswered.
                break match (lines.next(), lines.next()) {
                    (Some("accept"), None) => Outcome::Accepted,
                    (None | Some(""), None) => Outcome::Dismissed,
                    _ => Outcome::Declined,
                };
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => break Outcome::Failed(format!("notification helper: {e}")),
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = drain(&mut child, &mut output);
    // Native actions use one-use socket tokens, removed on every exit. A late
    // click cannot approve another transfer.
    if let Some(id) = current_id.or_else(|| notification_id(&output)) {
        match backend {
            // The shell keeps a withdrawn card on screen, so an unanswered one is
            // rewritten in place without its buttons.
            Backend::Omarchy { program, .. } => {
                let ended = match outcome {
                    Outcome::TimedOut => Some("timed out"),
                    Outcome::SenderGone => Some("cancelled by the sender"),
                    Outcome::Failed(_) => Some("failed"),
                    _ => None,
                };
                if let Some(ended) = ended {
                    let summary = format!("{headline} — {ended}");
                    quietly(omarchy_notify(program, id, &summary, description, None));
                }
            }
            Backend::Standard { .. } => {
                let mut close = Command::new("busctl");
                close.args([
                    "--user",
                    "--timeout=2s",
                    "call",
                    "org.freedesktop.Notifications",
                    "/org/freedesktop/Notifications",
                    "org.freedesktop.Notifications",
                    "CloseNotification",
                    "u",
                    &id.to_string(),
                ]);
                quietly(close);
            }
        }
    }
    outcome
}

/// The id a notification helper printed first: `42` from notify-send, `u 42` from busctl.
fn notification_id(output: &[u8]) -> Option<u32> {
    let text = String::from_utf8_lossy(output);
    let first = text.lines().next()?;
    first.strip_prefix("u ").unwrap_or(first).parse().ok()
}

fn quietly(mut command: Command) {
    let _ = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// What a prompt card offers: its buttons, and the command a click on its body runs.
struct Card {
    buttons: String,
    click: String,
}

/// A critical `omarchy-action` card, as `omarchy-notification-send` builds it,
/// except that a click on the card's body runs the card's own command instead
/// of its first button. Without a card it is an ended request: no buttons, and
/// a click that runs only `true`. `replaces` rewrites an earlier card in place.
fn omarchy_notify(
    program: &Path,
    replaces: u32,
    summary: &str,
    body: &str,
    card: Option<&Card>,
) -> Command {
    let mut command = Command::new(program);
    command
        .args([
            "--user",
            "--timeout=2s",
            "--",
            "call",
            "org.freedesktop.Notifications",
            "/org/freedesktop/Notifications",
            "org.freedesktop.Notifications",
            "Notify",
            "susssasa{sv}i",
            "omarchy-action",
        ])
        .arg(replaces.to_string())
        .args(["", summary, body, "0"])
        .arg(if card.is_some() { "3" } else { "2" })
        .args(["urgency", "y", "2", "omarchy-exec-argv", "s"])
        .arg(card.map_or(r#"["true"]"#, |c| c.click.as_str()));
    if let Some(card) = card {
        command.args(["omarchy-actions", "s", &card.buttons]);
    }
    command.arg("-1");
    command
}

#[cfg(test)]
mod tests {
    use super::*;
    fn helper(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    #[test]
    fn mode_is_opt_in_and_invalid_settings_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("receive-mode");
        assert!(!required(&path));
        for value in ["ask", "broken", ""] {
            std::fs::write(&path, value).unwrap();
            assert!(required(&path));
        }
        std::fs::write(&path, "auto\n").unwrap();
        assert!(!required(&path));
    }
    #[test]
    fn markup_and_control_characters_are_neutralised() {
        let shown = escape(&clean("<img src='x'>\u{202e}\n"));
        assert!(!shown.contains("<img"));
        assert!(shown.contains("&lt;img"));
        assert!(!shown.contains('\u{202e}'));
    }
    #[test]
    fn prompt_discloses_counts_reported_size_and_actual_link_hosts() {
        let mut ask = Dictionary::new();
        ask.insert(
            "Files".into(),
            Value::Array(
                (0..12)
                    .map(|_| {
                        Value::Dictionary(Dictionary::from_iter([
                            ("FileName".to_string(), Value::String("holiday.jpg".into())),
                            ("FileSize".to_string(), Value::Integer(4_194_304.into())),
                        ]))
                    })
                    .collect(),
            ),
        );
        let (headline, body) = description(&ask);
        assert_eq!(headline, "AirDrop from Unknown device: 12 files, 48.0 MiB");
        assert_eq!(body, format!("{} (+7 more)", ["holiday.jpg"; 5].join(", ")));
        assert!(wrapped_lines(&body) <= BODY_LINES);
        ask.insert(
            "TransferType".into(),
            Value::Dictionary(Dictionary::from_iter([(
                "links".to_string(),
                Value::Boolean(true),
            )])),
        );
        ask.insert(
            "Items".into(),
            Value::Array(vec![Value::String("https://unseen.example/x".into())]),
        );
        let (headline, body) = description(&ask);
        assert!(headline.ends_with(": 1 link"), "{headline}");
        assert_eq!(body, "unseen.example");
    }
    #[test]
    fn the_card_body_lists_names_in_two_lines() {
        let uuid = |c: char| {
            format!(
                "{}-0E54-4B5A-A2D8-D45970C25F15.JPG",
                c.to_string().repeat(8)
            )
        };
        let names: Vec<String> = "ABC".chars().map(uuid).collect();
        let ask = Dictionary::from_iter([
            (
                "SenderComputerName".to_string(),
                Value::String("A very long device name & more, longer still".into()),
            ),
            (
                "Files".to_string(),
                Value::Array(
                    names
                        .iter()
                        .map(|n| {
                            Value::Dictionary(Dictionary::from_iter([
                                ("FileName".to_string(), Value::String(n.clone())),
                                ("FileSize".to_string(), Value::Integer(1.into())),
                            ]))
                        })
                        .collect(),
                ),
            ),
        ]);
        let (headline, body) = description(&ask);
        assert_eq!(
            headline,
            "AirDrop from A very long device name & more,…: 3 files, 3 bytes"
        );
        assert_eq!(
            body,
            "AAAAAAAA-0E54-4….JPG, BBBBBBBB-0E54-4….JPG, CCCCCCCC-0E54-4….JPG"
        );
        assert!(wrapped_lines(&body) <= BODY_LINES);
        assert_eq!(names_line(&[uuid('A')]), uuid('A'));
        assert_eq!(names_line(&["a & b.jpg".into()]), "a & b.jpg");
        assert_eq!(wrapped_lines(&"x".repeat(LINE_CHARS + 1)), 2);
        assert_eq!(wrapped_lines(&format!("{} y", "x".repeat(LINE_CHARS))), 2);
    }
    #[test]
    fn standard_backend_only_accepts_explicit_accept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let backend = Backend::Standard {
            program: path.clone(),
        };
        for (output, outcome) in [
            ("not-an-id\\naccept\\n", Outcome::Accepted),
            ("not-an-id\\nreject\\n", Outcome::Declined),
            ("not-an-id\\ndefault\\n", Outcome::Declined),
            ("not-an-id\\n\\n", Outcome::Dismissed),
            ("not-an-id\\n", Outcome::Dismissed),
        ] {
            helper(&path, &format!("printf '{output}'"));
            assert_eq!(
                prompt(
                    &backend,
                    "AirDrop request",
                    "test",
                    Duration::from_secs(1),
                    &|| false,
                    dir.path()
                ),
                outcome
            );
        }
        helper(&path, "printf 'not-an-id\\naccept\\n'; exit 1");
        assert!(matches!(
            prompt(
                &backend,
                "AirDrop request",
                "test",
                Duration::from_secs(1),
                &|| false,
                dir.path()
            ),
            Outcome::Failed(_)
        ));
        helper(&path, "true");
        let outcome = prompt(
            &backend,
            "AirDrop request",
            "test",
            Duration::from_secs(1),
            &|| false,
            dir.path(),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
    }
    #[test]
    fn a_helper_that_cannot_start_is_a_failure_naming_it() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-notifier");
        let backend = Backend::Standard {
            program: missing.clone(),
        };
        let outcome = prompt(
            &backend,
            "AirDrop request",
            "test",
            Duration::from_secs(1),
            &|| false,
            dir.path(),
        );
        let Outcome::Failed(why) = &outcome else {
            panic!("{outcome:?}");
        };
        assert!(why.contains(missing.to_str().unwrap()), "{why}");
    }
    #[test]
    fn timeout_and_cancellation_kill_and_reap_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        helper(&path, "exec sleep 30");
        let backend = Backend::Standard { program: path };
        for (cancelled, outcome) in [(false, Outcome::TimedOut), (true, Outcome::SenderGone)] {
            let before = Instant::now();
            assert_eq!(
                prompt(
                    &backend,
                    "AirDrop request",
                    "test",
                    Duration::from_millis(50),
                    &|| cancelled,
                    dir.path()
                ),
                outcome
            );
            assert!(before.elapsed() < Duration::from_secs(2));
        }
    }
    #[test]
    fn closing_without_a_button_declines_promptly_and_revokes_the_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        helper(&path, "printf 'not-an-id\\n'");
        let backend = Backend::Omarchy {
            program: path,
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        let before = Instant::now();
        assert_eq!(
            prompt_watching(
                &backend,
                "AirDrop request",
                "test",
                Duration::from_secs(30),
                &|| false,
                &requests,
                &mut |_| Ok(true)
            ),
            Outcome::Dismissed
        );
        assert!(before.elapsed() < Duration::from_secs(2));
        assert_eq!(std::fs::read_dir(&requests).unwrap().count(), 0);
    }

    #[test]
    fn losing_the_close_watcher_is_a_failure_not_a_dismissal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        helper(&path, "printf 'not-an-id\\n'");
        let backend = Backend::Omarchy {
            program: path,
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        let outcome = prompt_watching(
            &backend,
            "AirDrop request",
            "test",
            Duration::from_secs(30),
            &|| false,
            &requests,
            &mut |_| Err("signals stopped".into()),
        );
        assert_eq!(outcome, Outcome::Failed("signals stopped".into()));
        assert_eq!(std::fs::read_dir(&requests).unwrap().count(), 0);
    }

    #[test]
    fn a_malformed_native_answer_is_a_failure_not_a_decline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        helper(&path, "printf 'not-an-id\\n'");
        let backend = Backend::Omarchy {
            program: path,
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        std::thread::scope(|scope| {
            let request = scope.spawn(|| {
                prompt(
                    &backend,
                    "AirDrop request",
                    "test",
                    Duration::from_secs(5),
                    &|| false,
                    &requests,
                )
            });
            let deadline = Instant::now() + Duration::from_secs(1);
            let socket = loop {
                if let Ok(entries) = std::fs::read_dir(&requests)
                    && let Some(entry) = entries.flatten().next()
                {
                    break entry.path();
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            };
            UnixDatagram::unbound()
                .unwrap()
                .send_to(b"maybe", &socket)
                .unwrap();
            let outcome = request.join().unwrap();
            assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}");
        });
    }

    #[test]
    fn an_accept_action_can_finish_after_the_toast_closed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        helper(&path, "printf 'not-an-id\\n'");
        let backend = Backend::Omarchy {
            program: path,
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        std::thread::scope(|scope| {
            let request = scope.spawn(|| {
                prompt_watching(
                    &backend,
                    "AirDrop request",
                    "test",
                    Duration::from_secs(30),
                    &|| false,
                    &requests,
                    &mut |_| Ok(true),
                )
            });
            let deadline = Instant::now() + Duration::from_secs(1);
            let token = loop {
                if let Ok(entries) = std::fs::read_dir(&requests)
                    && let Some(entry) = entries.flatten().next()
                {
                    break entry
                        .path()
                        .file_stem()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string();
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            };
            std::thread::sleep(Duration::from_millis(100));
            receive_answer::send(&requests, &token, "accept").unwrap();
            assert_eq!(request.join().unwrap(), Outcome::Accepted);
        });
        assert_eq!(std::fs::read_dir(&requests).unwrap().count(), 0);
    }

    #[test]
    fn close_signals_are_scoped_to_the_notification_daemon_and_request_id() {
        use std::io::BufRead;
        struct Bus(std::process::Child);
        impl Drop for Bus {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut bus = Bus(Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap());
        let mut address = String::new();
        std::io::BufReader::new(bus.0.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let daemon = zbus::blocking::connection::Builder::address(address.trim())
            .unwrap()
            .name("org.freedesktop.Notifications")
            .unwrap()
            .build()
            .unwrap();
        let listener = zbus::blocking::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .unwrap();
        let mut watcher = ClosedSignals::new(listener).unwrap();
        // A different sender cannot forge a closure of the active request.
        let other = zbus::blocking::connection::Builder::address(address.trim())
            .unwrap()
            .build()
            .unwrap();
        other
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
                "NotificationClosed",
                &(42u32, 2u32),
            )
            .unwrap();
        daemon
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
                "NotificationClosed",
                &(7u32, 2u32),
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(watcher.closed(Some(42)), Ok(false));
        daemon
            .emit_signal(
                None::<&str>,
                "/org/freedesktop/Notifications",
                "org.freedesktop.Notifications",
                "NotificationClosed",
                &(42u32, 2u32),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(1);
        while watcher.closed(None) == Ok(false) && !watcher.early.contains(&42) {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(watcher.closed(Some(42)), Ok(true));
    }

    #[test]
    fn native_timeout_and_helper_failure_remove_the_pending_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let backend = Backend::Omarchy {
            program: path.clone(),
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        for (body, timeout) in [
            ("printf 'not-an-id\\n'", Duration::from_millis(50)),
            ("exit 1", Duration::from_secs(5)),
        ] {
            helper(&path, body);
            let outcome = prompt(
                &backend,
                "AirDrop request",
                "test",
                timeout,
                &|| false,
                &requests,
            );
            match body {
                "exit 1" => assert!(matches!(outcome, Outcome::Failed(_)), "{outcome:?}"),
                _ => assert_eq!(outcome, Outcome::TimedOut),
            }
            assert_eq!(std::fs::read_dir(&requests).unwrap().count(), 0);
        }
    }

    #[test]
    fn native_backend_uses_private_one_use_replies_and_default_omarchy_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let args = dir.path().join("args");
        helper(
            &path,
            &format!(
                "printf '%s\\n' \"$@\" > '{}'; printf 'not-an-id\\n'",
                args.display()
            ),
        );
        let backend = Backend::Omarchy {
            program: path,
            answer_command: answer_command(Path::new("/usr/lib/omdrop-core/omdrop-receiver"))
                .unwrap(),
        };
        let requests = dir.path().join("requests");
        for (answer, expected) in [
            ("accept", Outcome::Accepted),
            ("decline", Outcome::Declined),
        ] {
            let token = std::thread::scope(|scope| {
                let request = scope.spawn(|| {
                    prompt(
                        &backend,
                        "AirDrop request",
                        "test",
                        Duration::from_secs(2),
                        &|| false,
                        &requests,
                    )
                });
                let deadline = Instant::now() + Duration::from_secs(1);
                let token = loop {
                    if let Ok(entries) = std::fs::read_dir(&requests)
                        && let Some(entry) = entries.flatten().next()
                    {
                        break entry
                            .path()
                            .file_stem()
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string();
                    }
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                };
                // Wait until the notification helper has actually run.
                while !args.exists() {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(10));
                }
                receive_answer::send(&requests, &token, answer).unwrap();
                assert_eq!(request.join().unwrap(), expected);
                assert!(receive_answer::send(&requests, &token, "accept").is_err());
                token
            });
            let wire = std::fs::read_to_string(&args).unwrap();
            let sent = wire
                .split_once("\nomarchy-actions\ns\n")
                .and_then(|(_, rest)| rest.lines().next())
                .expect("buttons on the wire");
            let button = |label: &str, answer: &str| serde_json::json!({"label": label, "argv": ["/usr/bin/omdrop", "receive-answer", token, answer]});
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(sent).unwrap(),
                serde_json::json!([button("Accept", "accept"), button("Decline", "decline")]),
                "Accept first, so it is drawn on the left"
            );
            assert!(wire.contains("\nomarchy-action\n0\n"), "{wire}"); // passes DND
            // A card click must not answer: it reports the click, which only brings the card back.
            let click = wire
                .split_once("\nomarchy-exec-argv\ns\n")
                .and_then(|(_, rest)| rest.lines().next())
                .expect("card click on the wire");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(click).unwrap(),
                serde_json::json!(["/usr/bin/omdrop", "receive-answer", token, "click"])
            );
            assert_eq!(std::fs::read_dir(&requests).unwrap().count(), 0);
            std::fs::remove_file(&args).unwrap();
        }
    }

    #[test]
    fn a_card_click_brings_the_card_back_and_a_button_still_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let args = dir.path().join("args");
        let count = dir.path().join("count");
        // Each card gets the next id: 7, then 8.
        helper(
            &path,
            &format!(
                "n=$(cat '{c}' 2>/dev/null || echo 6); n=$((n+1)); echo $n > '{c}'; printf 'u %s\\n' $n; printf '%s\\n' \"$@\" END >> '{a}'",
                c = count.display(),
                a = args.display()
            ),
        );
        let backend = Backend::Omarchy {
            program: path,
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        let clicked = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let request =
                scope.spawn(|| {
                    prompt_watching(
                        &backend,
                        "AirDrop request",
                        "test",
                        Duration::from_secs(5),
                        &|| false,
                        &requests,
                        // The shell closes card 7 once its body is clicked; card 8 stays.
                        &mut |id| {
                            Ok(id == Some(7) && clicked.load(std::sync::atomic::Ordering::SeqCst))
                        },
                    )
                });
            let deadline = Instant::now() + Duration::from_secs(2);
            let token = loop {
                if args.exists()
                    && let Ok(entries) = std::fs::read_dir(&requests)
                    && let Some(entry) = entries.flatten().next()
                {
                    break entry
                        .path()
                        .file_stem()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string();
                }
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            };
            receive_answer::send(&requests, &token, "click").unwrap();
            clicked.store(true, std::sync::atomic::Ordering::SeqCst);
            while std::fs::read_to_string(&args)
                .unwrap()
                .matches("\nEND\n")
                .count()
                < 2
            {
                assert!(Instant::now() < deadline, "the card was not shown again");
                std::thread::sleep(Duration::from_millis(10));
            }
            receive_answer::send(&requests, &token, "accept").unwrap();
            assert_eq!(request.join().unwrap(), Outcome::Accepted);
        });
        let wire = std::fs::read_to_string(&args).unwrap();
        let calls: Vec<&str> = wire.split("\nEND\n").filter(|c| !c.is_empty()).collect();
        assert_eq!(calls.len(), 2, "{wire}");
        assert!(
            calls[1].contains("\nomarchy-action\n0\n\nAirDrop request\ntest\n"),
            "{}",
            calls[1]
        );
        assert!(calls[1].contains("omarchy-actions"), "{}", calls[1]);
    }

    #[test]
    fn an_unanswered_card_is_rewritten_as_ended_without_buttons() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let args = dir.path().join("args");
        // The id goes out before the arguments are logged, so a logged call has printed its id.
        helper(
            &path,
            &format!(
                "printf 'u 7\\n'; printf '%s\\n' \"$@\" END >> '{}'",
                args.display()
            ),
        );
        let backend = Backend::Omarchy {
            program: path,
            answer_command: PathBuf::from("/installed/omdrop"),
        };
        let requests = dir.path().join("requests");
        for (cancelled, outcome, summary) in [
            (false, Outcome::TimedOut, "AirDrop request — timed out"),
            (
                true,
                Outcome::SenderGone,
                "AirDrop request — cancelled by the sender",
            ),
        ] {
            // The sender leaves only once the card is up.
            let watched = || cancelled && args.exists();
            assert_eq!(
                prompt(
                    &backend,
                    "AirDrop request",
                    "From test",
                    Duration::from_millis(300),
                    &watched,
                    &requests
                ),
                outcome
            );
            let wire = std::fs::read_to_string(&args).unwrap();
            let calls: Vec<&str> = wire.split("\nEND\n").filter(|c| !c.is_empty()).collect();
            assert_eq!(calls.len(), 2, "{wire}");
            let rewrite = calls[1];
            assert!(
                rewrite.contains(&format!("\nomarchy-action\n7\n\n{summary}\nFrom test\n")),
                "{rewrite}"
            );
            assert!(!rewrite.contains("omarchy-actions"), "{rewrite}");
            std::fs::remove_file(&args).unwrap();
        }
    }
}
