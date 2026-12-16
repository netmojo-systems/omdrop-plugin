//! The plugin tests that sliced functions out of the bash and ran them in a
//! harness (test_window_arming, test_start_cleanup, test_off_during_send,
//! test_once_shutdown) cannot run against a binary. These are the same
//! checks against `omdrop` itself, with systemd, pkexec, the radio helper
//! and the identity commands stubbed on PATH. Nothing here touches the real
//! session: HOME, XDG_* and the runtime directory are temporary, and every
//! program that could reach the desktop is a stub that only logs.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    capture: PathBuf,
    helper: PathBuf,
    omdrop: PathBuf,
}

const TEMPLATE: &str = "[Service]\nWorkingDirectory=@PLUGIN_DIR@\nExecStart=/usr/bin/python3 @PLUGIN_DIR@/bin/airdrop-serve.py --iface awdl0 --port 8771\n";

/// Stands in for identity.py under OMDROP_IMPLEMENTATION=python, as the bash harness's
/// `id_py` did: `window` answers with $IDENTITY.
const FAKE_IDENTITY: &str = r#"import os, sys
cmd = sys.argv[1]
if cmd == "begin":
    print("seq=0")
elif cmd == "window":
    print(os.environ.get("IDENTITY", "source=self-signed"))
elif cmd.startswith("stop-"):
    with open(os.environ["CAPTURE"], "a") as f:
        f.write(f"identity {cmd}\n")
elif cmd == "ensure-self-signed":
    sys.exit(1)
"#;

/// Write an executable without this test process ever holding it open for
/// writing. Tests run in parallel and fork; a fork made while we held the
/// file open inherits the descriptor until it execs, and running the file in
/// that moment fails with ETXTBSY ("Text file busy"): `omdrop` then took its
/// fallback at once and a timing test saw 0 s. A child that writes it and
/// exits holds the only write descriptor, and it never forks.
fn write_exec(path: &Path, body: &str) {
    use std::io::Write;
    let mut child = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "writing {}",
        path.display()
    );
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let bin = root.join("bin");
        let plugin = root.join("plugins/netmojo.omdrop");
        for d in [
            bin.clone(),
            plugin.join("bin"),
            plugin.join("share"),
            plugin.join("skills/omdrop"),
            root.join("home"),
            root.join("run"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(plugin.join("manifest.json"), r#"{"version": "9.9.9"}"#).unwrap();
        std::fs::write(plugin.join("share/airdrop-receiver.service"), TEMPLATE).unwrap();
        std::fs::write(plugin.join("bin/airdrop-serve.py"), "").unwrap();
        std::fs::write(plugin.join("bin/identity.py"), FAKE_IDENTITY).unwrap();
        std::fs::write(plugin.join("skills/omdrop/SKILL.md"), "skill\n").unwrap();
        let omdrop = plugin.join("bin/omdrop");
        std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_omdrop"), &omdrop).unwrap();

        let log = r#"printf '%s\n' "$(basename "$0") $*" >> "$CAPTURE""#;
        // Every unit answers is-active with $ACTIVE, except the watcher
        // ($WATCHING, or while the file $WATCH_FLAG exists, which stopping
        // the watcher removes; its text is the watcher's InvocationID) and the
        // services of a window's two deadlines ($CLOSING). The watcher runs
        // `watch $WATCH_ARGS`, or `watch` and the text of $WATCH_FLAG.args;
        // $WINDOW_LEFT is the seconds left on the window's timer.
        write_exec(
            &bin.join("systemctl"),
            &format!(
                "#!/bin/sh\n{log}\ncase \"$*\" in\n  *\" is-active \"*omdrop-watch.service*) s=${{WATCHING:-inactive}}; [ -n \"$WATCH_FLAG\" ] && {{ [ -e \"$WATCH_FLAG\" ] && s=active || s=inactive; }} ;;\n  *\" is-active \"*omdrop-window.service*|*\" is-active \"*omdrop-identity-expiry.service*) s=${{CLOSING:-inactive}} ;;\n  *\" is-active \"*) s=${{ACTIVE:-inactive}} ;;\n  *\" stop omdrop-watch.service\"*) [ -n \"$WATCH_FLAG\" ] && rm -f \"$WATCH_FLAG\"; exit 0 ;;\n  *\" show omdrop-watch.service -p InvocationID \"*) [ -n \"$WATCH_FLAG\" ] && cat \"$WATCH_FLAG\" 2>/dev/null; exit 0 ;;\n  *\" show omdrop-watch.service \"*) a=$WATCH_ARGS; [ -n \"$WATCH_FLAG\" ] && [ -e \"$WATCH_FLAG.args\" ] && a=$(cat \"$WATCH_FLAG.args\"); {{ [ -n \"$WATCHING\" ] || [ -e \"$WATCH_FLAG\" ]; }} && echo \"{{ argv[]=/x/omdrop watch $a ; }}\"; exit 0 ;;\n  *\" show omdrop-window.timer \"*) [ -n \"$WINDOW_LEFT\" ] && python3 -c \"import time; print(int(time.monotonic()) + $WINDOW_LEFT)\"; exit 0 ;;\n  *\" start \"*) exit \"${{START_RC:-0}}\" ;;\n  *\" restart \"*) exit \"${{RESTART_RC:-0}}\" ;;\n  *) exit 0 ;;\nesac\necho \"$s\"\n[ \"$s\" = active ]\n"
            ),
        );
        write_exec(
            &bin.join("systemd-run"),
            &format!(
                "#!/bin/sh\n{log}\ncase \"$*\" in *omdrop-identity-expiry*) exit \"${{ARM_RC:-0}}\" ;; *unit=omdrop-window\\ *) [ -n \"$WINDOW_ARM_SLEEP\" ] && sleep \"$WINDOW_ARM_SLEEP\" >/dev/null 2>&1 ;; esac\nexit 0\n"
            ),
        );
        write_exec(
            &bin.join("pkexec"),
            &format!(
                "#!/bin/sh\n{log}\nprintf 'pkexec-ulimit %s\\n' \"$(ulimit -Hc)\" >> \"$CAPTURE\"\n[ \"$1\" = --disable-internal-agent ] && exit 1\n[ \"$2\" = stop ] && [ -n \"$RADIO_STOP_SLEEP\" ] && sleep \"$RADIO_STOP_SLEEP\"\n[ \"$2\" = start ] || exit 0\n[ -n \"$RADIO_SLEEP\" ] && sleep \"$RADIO_SLEEP\"\n[ \"${{RADIO_RC:-0}}\" = 0 ] && exit 0\necho '12:00:08Z supervisor did not start' >&2\nexit \"$RADIO_RC\"\n"
            ),
        );
        write_exec(
            &bin.join("ip"),
            "#!/bin/sh\n[ -n \"$LINK_LOCAL\" ] && echo '    inet6 fe80::1/64 scope link'\nexit 0\n",
        );
        write_exec(
            &bin.join("journalctl"),
            "#!/bin/sh\nprintf '%s\\n' \"$JOURNAL\"\n",
        );
        for quiet in [
            "uwsm-app",
            "wl-copy",
            "omarchy-notification-send",
            "update-desktop-database",
            "update-mime-database",
            "xdg-mime",
        ] {
            write_exec(&bin.join(quiet), &format!("#!/bin/sh\n{log}\n"));
        }
        // `gio trash` moves its argument into the user's trash. With $GIO_RC
        // set it fails and leaves it, as gio does without a trash it can use;
        // with $GIO_MOVED_RC it moves it and still exits with that status.
        write_exec(
            &bin.join("gio"),
            &format!(
                "#!/bin/sh\n{log}\n[ \"$1\" = trash ] && [ \"${{GIO_RC:-0}}\" = 0 ] || exit \"${{GIO_RC:-1}}\"\nmkdir -p \"$HOME/.local/share/Trash/files\" && mv \"$2\" \"$HOME/.local/share/Trash/files/\" && exit \"${{GIO_MOVED_RC:-0}}\"\n"
            ),
        );
        let helper = root.join("omdrop-discoverable");
        write_exec(
            &helper,
            "#!/bin/sh\nif [ -n \"$VISIBLE\" ]; then echo '{\"visible\":true}'; else echo '{\"visible\":false}'; fi\n",
        );
        // send-to-peer: its help, one peer, and a send that says it is asking.
        // HOLD_STDERR leaves a process of another session holding its stderr;
        // UPLOADING stops partway through an upload.
        write_exec(
            &root.join("sender"),
            "#!/bin/sh\ncase \"$1\" in\n  --help) echo '  [file ...] --url --names --stream'; exit 0 ;;\n  --list) echo 'e2:9d:03:6c:58:23   -47 dBm  [fe80::1%awdl0]:8770  Studio Mac'; exit 0 ;;\nesac\nprintf 'sender-helper %s\\n' \"$OMDROP_DISCOVERABLE\" >> \"$CAPTURE\"\necho '+0.41s FOUND x at y; asking'\n[ -n \"$HOLD_STDERR\" ] && (setsid sleep 8 >/dev/null &)\n[ -n \"$UPLOADING\" ] && { echo '+0.50s UPLOAD progress 65536/52428800'; exec sleep 8; }\nexit 0\n",
        );
        let capture = root.join("events");
        std::fs::write(&capture, "").unwrap();
        Self {
            _tmp: tmp,
            root,
            capture,
            helper,
            omdrop,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        self.command_as(&self.omdrop, args)
    }

    fn command_as(&self, program: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.root.join("bin").display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("home/.config"))
            .env("XDG_DATA_HOME", self.root.join("home/.local/share"))
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("OMDROP_DISCOVERABLE", &self.helper)
            .env("OMDROP_SENDER", self.root.join("no-sender"))
            .env("OMDROP_IMPLEMENTATION", "python")
            .env("CAPTURE", &self.capture);
        cmd
    }

    fn run(&self, args: &[&str], env: &[(&str, &str)]) -> (Output, String) {
        let mut cmd = self.command(args);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let out = cmd.output().unwrap();
        let events = std::fs::read_to_string(&self.capture).unwrap();
        (out, events)
    }
}

fn first(events: &str, needle: &str) -> usize {
    events
        .find(needle)
        .unwrap_or_else(|| panic!("{needle:?} not in:\n{events}"))
}

fn last(events: &str, needle: &str) -> usize {
    events
        .rfind(needle)
        .unwrap_or_else(|| panic!("{needle:?} not in:\n{events}"))
}

#[test]
fn an_unknown_implementation_is_refused_before_anything_runs() {
    let f = Fixture::new();
    let (out, ev) = f.run(&["on", "10m"], &[("OMDROP_IMPLEMENTATION", "pyhton")]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "omdrop: OMDROP_IMPLEMENTATION must be python or rust, not \"pyhton\"\n"
    );
    assert!(!ev.contains("pkexec"), "{ev}");
}

#[test]
fn the_window_is_named_before_the_radio_comes_up() {
    let f = Fixture::new();
    let (out, ev) = f.run(&["on", "10m"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        first(&ev, "watch --window 10m") < first(&ev, "pkexec"),
        "{ev}"
    );
}

#[test]
fn the_clock_starts_only_once_receiving_works() {
    let f = Fixture::new();
    let (_, ev) = f.run(&["on", "10m"], &[]);
    let armed = first(&ev, "on-active=10m");
    assert!(armed > first(&ev, "pkexec"), "{ev}");
    assert!(
        armed > first(&ev, "--user start airdrop-receiver.service"),
        "{ev}"
    );
}

#[test]
fn the_radio_is_asked_for_the_window_again_from_that_moment() {
    let f = Fixture::new();
    let (_, ev) = f.run(&["on", "10m"], &[]);
    assert_eq!(
        ev.lines().filter(|l| l.contains("start 600")).count(),
        2,
        "{ev}"
    );
    assert!(last(&ev, "start 600") > first(&ev, "on-active=10m"), "{ev}");
}

#[test]
fn a_one_file_window_declares_itself_before_the_radio() {
    let f = Fixture::new();
    let (_, ev) = f.run(&["on", "once"], &[]);
    assert!(first(&ev, "watch --once") < first(&ev, "pkexec"), "{ev}");
    assert!(!ev.contains("on-active"), "{ev}");
}

#[test]
fn an_unbounded_window_arms_no_timer_and_names_no_span() {
    let f = Fixture::new();
    let (_, ev) = f.run(&["on", "forever"], &[]);
    assert!(!ev.contains("on-active"), "{ev}");
    assert!(ev.contains(" watch"), "{ev}");
    assert!(!ev.contains("--once") && !ev.contains("--window"), "{ev}");
}

#[test]
fn a_radio_that_will_not_start_leaves_no_window_behind() {
    let f = Fixture::new();
    let (out, ev) = f.run(&["on", "10m"], &[("RADIO_RC", "1")]);
    assert_eq!(out.status.code(), Some(1), "{ev}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        "supervisor did not start"
    );
    assert_eq!(ev.matches("stop omdrop-window.timer").count(), 2, "{ev}");
    assert!(ev.contains("identity stop-end"), "{ev}");
    assert!(!ev.contains("on-active"), "{ev}");
}

#[test]
fn a_1password_window_arms_its_hard_expiry_before_anything_starts() {
    let f = Fixture::new();
    let (_, ev) = f.run(
        &["on", "10m"],
        &[("IDENTITY", "source=1password\nexpiry_in=3600")],
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(ev.contains("--on-active=3600s "), "{ev}");
    // And on the wall clock, which keeps counting while the computer sleeps.
    let at: u64 = ev
        .split("--on-calendar=@")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no calendar time in:\n{ev}"));
    assert!(
        (now + 3595..=now + 3600).contains(&at),
        "{at} vs {now}\n{ev}"
    );
    assert!(ev.contains(" --unit=omdrop-identity-expiry "), "{ev}");
    assert!(
        first(&ev, "omdrop-identity-expiry") < first(&ev, "pkexec"),
        "{ev}"
    );
}

#[test]
fn a_window_whose_hard_expiry_cannot_be_armed_never_starts() {
    let f = Fixture::new();
    let (out, ev) = f.run(
        &["on", "10m"],
        &[
            ("IDENTITY", "source=1password\nexpiry_in=3600"),
            ("ARM_RC", "1"),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(ev.contains("identity stop-end"), "{ev}");
    assert!(!ev.contains("pkexec"), "{ev}");
    assert!(!ev.contains("--user start"), "{ev}");
}

/// `resume` with the receiver up and the watcher running `watch ARGS`.
fn resume(f: &Fixture, watch_args: &str, env: &[(&str, &str)]) -> (Output, String) {
    let mut all = vec![
        ("ACTIVE", "active"),
        ("WATCHING", "active"),
        ("WATCH_ARGS", watch_args),
    ];
    all.extend_from_slice(env);
    f.run(&["resume"], &all)
}

/// The seconds the radio was asked for, in order.
fn radio_starts(ev: &str) -> Vec<String> {
    ev.lines()
        .filter_map(|l| l.strip_prefix("pkexec "))
        .filter_map(|l| l.split_once(" start "))
        .map(|(_, secs)| secs.to_string())
        .collect()
}

#[test]
fn a_window_the_sleep_ended_comes_back_radio_first() {
    let f = Fixture::new();
    let (out, ev) = resume(&f, "", &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(radio_starts(&ev), ["0"], "{ev}");
    // The old receiver listened on the awdl0 the sleep removed.
    assert!(
        first(&ev, " start 0") < first(&ev, "--user restart airdrop-receiver.service"),
        "{ev}"
    );
    // The window keeps its watcher, its deadlines and its identity.
    assert!(!ev.contains(" stop "), "{ev}");
    assert!(!ev.contains("identity stop-"), "{ev}");
    assert!(!ev.contains("systemd-run"), "{ev}");
}

#[test]
fn a_timed_window_comes_back_for_what_is_left_of_it() {
    let f = Fixture::new();
    let (_, ev) = resume(&f, "--window 10m", &[("WINDOW_LEFT", "300")]);
    let starts = radio_starts(&ev);
    assert!(!starts.is_empty(), "{ev}");
    for secs in &starts {
        let secs: i64 = secs.parse().unwrap();
        assert!((295..=300).contains(&secs), "{ev}");
    }
}

#[test]
fn a_timed_window_with_nothing_left_is_turned_off_not_reopened() {
    let f = Fixture::new();
    let (_, ev) = resume(&f, "--window 10m", &[]);
    assert!(radio_starts(&ev).is_empty(), "{ev}");
    assert!(ev.contains("identity stop-end"), "{ev}");
    assert!(ev.contains("--user stop airdrop-receiver.service"), "{ev}");
}

#[test]
fn a_window_turned_off_before_its_resume_ran_stays_off() {
    let f = Fixture::new();
    let (out, ev) = resume(&f, "", &[("WATCHING", "")]);
    assert_eq!(out.status.code(), Some(0), "{ev}");
    assert!(radio_starts(&ev).is_empty(), "{ev}");
    assert!(!ev.contains("restart"), "{ev}");
}

#[test]
fn a_deadline_that_passed_in_sleep_closes_the_window_instead() {
    let f = Fixture::new();
    let (out, ev) = resume(&f, "", &[("CLOSING", "active")]);
    assert_eq!(out.status.code(), Some(0), "{ev}");
    assert!(radio_starts(&ev).is_empty(), "{ev}");
    assert!(!ev.contains("restart"), "{ev}");
}

#[test]
fn a_window_the_backend_kept_through_sleep_is_left_alone() {
    let f = Fixture::new();
    let (out, ev) = resume(&f, "", &[("VISIBLE", "1")]);
    assert_eq!(out.status.code(), Some(0), "{ev}");
    assert!(radio_starts(&ev).is_empty(), "{ev}");
    assert!(!ev.contains("restart"), "{ev}");
}

#[test]
fn a_window_that_cannot_come_back_is_turned_off() {
    let f = Fixture::new();
    let (out, ev) = resume(&f, "", &[("RADIO_RC", "1")]);
    assert_eq!(out.status.code(), Some(1), "{ev}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("supervisor did not start"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!ev.contains("restart"), "{ev}");
    assert!(ev.contains("--user stop airdrop-receiver.service"), "{ev}");
    assert!(ev.contains("stop omdrop-watch.service"), "{ev}");
    assert!(ev.contains("identity stop-end"), "{ev}");
}

#[test]
fn a_receiver_that_will_not_restart_ends_the_window() {
    let f = Fixture::new();
    let (out, ev) = resume(&f, "", &[("RESTART_RC", "1")]);
    assert_eq!(out.status.code(), Some(1), "{ev}");
    let restart = first(&ev, "--user restart airdrop-receiver.service");
    assert!(
        last(&ev, "--user stop airdrop-receiver.service") > restart,
        "{ev}"
    );
    assert!(ev.contains("stop omdrop-watch.service"), "{ev}");
    assert!(last(&ev, " stop\n") > restart, "{ev}");
    assert!(ev.contains("identity stop-end"), "{ev}");
}

#[test]
fn an_off_during_a_resume_does_not_wait_for_the_radio() {
    // A hard expiry that comes due while the radio is coming back must
    // stop the receiver, which still holds the key, at once.
    let f = Fixture::new();
    let flag = f.root.join("watching");
    std::fs::write(&flag, "").unwrap();
    let mut resuming = f.command(&["resume"]);
    resuming
        .env("ACTIVE", "active")
        .env("WATCH_FLAG", &flag)
        .env("WATCH_ARGS", "")
        .env("RADIO_SLEEP", "3");
    let resuming = resuming.spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    let t0 = std::time::Instant::now();
    let (off, _) = f.run(
        &["off", "--force"],
        &[("ACTIVE", "active"), ("WATCH_FLAG", flag.to_str().unwrap())],
    );
    let took = t0.elapsed();
    assert!(off.status.success());
    let out = resuming.wait_with_output().unwrap();
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert!(took < std::time::Duration::from_secs(2), "{took:?}\n{ev}");
    assert_eq!(out.status.code(), Some(0), "{ev}");
    // The off may have stopped the radio before the resume's start ended.
    assert!(last(&ev, " stop\n") > first(&ev, " start 0"), "{ev}");
    assert!(!ev.contains("restart"), "{ev}");
}

#[test]
fn a_window_opened_again_during_a_resume_gets_its_own_span() {
    // A timed window's resume is in the radio's gate when `off` and then
    // `on forever` run. That `on`'s start found the gate busy (5) and left
    // the radio on the timed span, or down if the old start failed; resume
    // brings it up with the new window's span. A replacement whose radio
    // still will not come up is turned off rather than left on unseen.
    for radio_rc in ["0", "1"] {
        let f = Fixture::new();
        let flag = f.root.join("watching");
        let args = f.root.join("watching.args");
        std::fs::write(&flag, "first").unwrap();
        std::fs::write(&args, "--window 10m").unwrap();
        let mut resuming = f.command(&["resume"]);
        resuming
            .env("ACTIVE", "active")
            .env("WATCH_FLAG", &flag)
            .env("WINDOW_LEFT", "9")
            .env("RADIO_RC", radio_rc)
            .env("RADIO_SLEEP", "2");
        let resuming = resuming.spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(700));
        std::fs::write(&flag, "second").unwrap();
        std::fs::write(&args, "").unwrap();
        let out = resuming.wait_with_output().unwrap();
        let ev = std::fs::read_to_string(&f.capture).unwrap();
        let starts = radio_starts(&ev);
        assert_eq!(starts.len(), 2, "{ev}");
        assert_ne!(starts[0], "0", "{ev}");
        assert_eq!(starts[1], "0", "{ev}");
        // The replacement started its own receiver.
        assert!(!ev.contains("restart"), "{ev}");
        if radio_rc == "0" {
            assert_eq!(out.status.code(), Some(0), "{ev}");
            assert!(!ev.contains(" stop"), "{ev}");
        } else {
            assert_eq!(out.status.code(), Some(1), "{ev}");
            assert!(ev.contains("identity stop-end"), "{ev}");
        }
    }
}

#[test]
fn an_off_during_a_replacements_radio_wait_does_not_wait_for_it() {
    // The replacement's span is applied without the identity lock too, so
    // that window's hard expiry can still stop its receiver at once.
    let f = Fixture::new();
    let flag = f.root.join("watching");
    std::fs::write(&flag, "first").unwrap();
    let mut resuming = f.command(&["resume"]);
    resuming
        .env("ACTIVE", "active")
        .env("WATCH_FLAG", &flag)
        .env("RADIO_SLEEP", "3");
    let t_spawn = std::time::Instant::now();
    let resuming = resuming.spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    std::fs::write(&flag, "second").unwrap();
    // Into the second start's sleep.
    std::thread::sleep(std::time::Duration::from_millis(3800).saturating_sub(t_spawn.elapsed()));
    let t0 = std::time::Instant::now();
    let (off, _) = f.run(
        &["off", "--force"],
        &[("ACTIVE", "active"), ("WATCH_FLAG", flag.to_str().unwrap())],
    );
    let took = t0.elapsed();
    let out = resuming.wait_with_output().unwrap();
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert!(off.status.success());
    assert_eq!(radio_starts(&ev).len(), 2, "{ev}");
    assert!(
        took < std::time::Duration::from_millis(1500),
        "{took:?}\n{ev}"
    );
    assert_eq!(out.status.code(), Some(0), "{ev}");
    assert!(last(&ev, " stop\n") > last(&ev, " start 0"), "{ev}");
}

#[test]
fn a_window_turned_off_while_starting_exits_quietly() {
    let f = Fixture::new();
    // identity.py's `window` exits 3 when an `off` ran during the fetch.
    let plugin = f.root.join("plugins/netmojo.omdrop/bin/identity.py");
    let body = FAKE_IDENTITY.replace(
        "print(os.environ.get(\"IDENTITY\", \"source=self-signed\"))",
        "sys.exit(3)",
    );
    std::fs::write(plugin, body).unwrap();
    let (out, ev) = f.run(&["on"], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "Omdrop was turned off while it was starting.\n"
    );
    assert!(!ev.contains("pkexec"), "{ev}");
}

#[test]
fn receiver_first_failure_stops_a_partially_started_radio() {
    let f = Fixture::new();
    let (out, ev) = f.run(&["on", "10m"], &[("LINK_LOCAL", "1"), ("RADIO_RC", "1")]);
    assert_eq!(out.status.code(), Some(1));
    let stop = format!("pkexec {} stop", f.helper.display());
    assert!(
        first(&ev, "--user start airdrop-receiver.service") < first(&ev, &stop),
        "{ev}"
    );
    assert!(ev.contains("--user stop airdrop-receiver.service"), "{ev}");
}

#[test]
fn off_refuses_while_a_send_is_running_and_force_overrides() {
    let f = Fixture::new();
    let sends = f.root.join("run/omdrop/sends");
    std::fs::create_dir_all(&sends).unwrap();
    let mut live = Command::new("sleep").arg("30").spawn().unwrap();
    std::fs::write(sends.join(live.id().to_string()), "hume\n").unwrap();

    let (out, ev) = f.run(&["off"], &[]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(0));
    assert!(
        err.contains("Still sending to hume") && err.contains("omdrop off --force"),
        "{err}"
    );
    assert!(!ev.contains(" stop "), "{ev}");

    let (out, ev) = f.run(&["off", "--force"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        ev.contains("systemctl --user stop airdrop-receiver.service"),
        "{ev}"
    );
    assert!(
        first(&ev, "identity stop-begin") < first(&ev, "--user stop airdrop-receiver.service"),
        "{ev}"
    );
    assert!(
        first(&ev, "--user stop airdrop-receiver.service") < first(&ev, "identity stop-end"),
        "{ev}"
    );
    live.kill().unwrap();
    live.wait().unwrap();
}

fn arrival(f: &Fixture, name: &str) -> PathBuf {
    let downloads = f.root.join("home/Downloads");
    std::fs::create_dir_all(&downloads).unwrap();
    let file = downloads.join(name);
    std::fs::write(&file, "x").unwrap();
    file
}

const TS: &str = "2026-10-10 16:14:20,098 INFO root: ";

/// The receiver's records for one upload of `names`, as it writes them: the
/// one name plain, else one `(K/N)` record per name.
fn stored_records(tid: &str, names: &[String]) -> Vec<String> {
    let n = names.len();
    if n == 1 {
        return vec![format!("{TS}upload {tid}: stored {}", names[0])];
    }
    names
        .iter()
        .enumerate()
        .map(|(k, name)| format!("{TS}upload {tid} ({}/{n}): stored {name}", k + 1))
        .collect()
}

/// `watch --once` over `records`: (stdout, events).
fn watch_once(f: &Fixture, records: &[String]) -> (String, String) {
    let (out, ev) = f.run(&["watch", "--once"], &[("JOURNAL", &records.join("\n"))]);
    assert!(out.status.success());
    (String::from_utf8_lossy(&out.stdout).into_owned(), ev)
}

/// Every name of a 2-file and a 200-file upload is announced, and a
/// one-file window closes once, only after the last record.
#[test]
fn every_file_of_a_transfer_is_announced_before_the_window_closes() {
    for count in [2, 200] {
        let f = Fixture::new();
        let names: Vec<String> = (0..count)
            .map(|i| format!("{i:03}, {}.jpg", "n".repeat(192)))
            .collect();
        let files: Vec<PathBuf> = names.iter().map(|n| arrival(&f, n)).collect();
        let late = arrival(&f, "late.jpg");
        let mut records = stored_records("T-1", &names);
        assert_eq!(records.len(), count);
        records.push(format!("{TS}upload T-2: stored late.jpg"));
        let (stdout, ev) = watch_once(&f, &records);
        for file in &files {
            assert!(
                stdout.contains(&format!("omdrop watch: announcing {}\n", file.display())),
                "{} not announced",
                file.display()
            );
        }
        assert!(!stdout.contains(&late.display().to_string()), "{stdout}");
        assert_eq!(ev.lines().filter(|l| l.contains(" handle ")).count(), count);
        assert!(last(&ev, " handle ") < last(&ev, " off --force"));
        assert_eq!(ev.matches(" off --force").count(), 1, "{ev}");

        // Without the last record, the window stays open.
        let f = Fixture::new();
        for name in &names {
            arrival(&f, name);
        }
        let mut records = stored_records("T-1", &names);
        records.pop();
        let (_, ev) = watch_once(&f, &records);
        assert!(ev.contains(" handle "), "{ev}");
        assert!(!ev.contains(" off --force"), "{ev}");
    }
}

/// A record's whole remainder is one name: a file named like the first
/// piece of a name holding ", " is not announced (hume, on plugin #106).
#[test]
fn a_name_holding_a_comma_announces_that_file_and_nothing_else() {
    let f = Fixture::new();
    let real = arrival(&f, "private.png, sent.txt");
    let decoy = arrival(&f, "private.png");
    let (stdout, ev) = watch_once(&f, &[format!("{TS}upload T: stored private.png, sent.txt")]);
    assert!(
        stdout.contains(&format!("omdrop watch: announcing {}\n", real.display())),
        "{stdout}"
    );
    assert!(
        !stdout.contains(&format!("announcing {}\n", decoy.display())),
        "{stdout}"
    );
    assert_eq!(ev.lines().filter(|l| l.contains(" handle ")).count(), 1);
}

fn unix_millis() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    u64::try_from(now.as_millis()).unwrap()
}

/// A file's start time is when the receiver began its upload, not when it was
/// stored, and a file whose start the watcher never saw gets none.
#[test]
fn a_file_is_handled_with_the_time_its_upload_began() {
    let f = Fixture::new();
    let photo = arrival(&f, "photo.jpg");
    let other = arrival(&f, "other.jpg");
    let journal = [
        format!("{TS}upload T-1: 50% of 4000 free bytes allows 2000 bytes"),
        format!("{TS}upload T-1: stored photo.jpg"),
        format!("{TS}upload T-2: stored other.jpg"),
    ]
    .join("\n");
    let before = unix_millis();
    let (out, ev) = f.run(&["watch", "--window", "10m"], &[("JOURNAL", &journal)]);
    let after = unix_millis();
    assert!(out.status.success());
    let handle = format!("{} handle ", f.omdrop.display());
    let started = ev
        .lines()
        .find_map(|l| {
            l.split_once(&handle)?
                .1
                .strip_prefix("--started ")?
                .strip_suffix(&format!(" {}", photo.display()))
        })
        .unwrap_or_else(|| panic!("photo.jpg not handled with a start time:\n{ev}"));
    let started: u64 = started.parse().unwrap();
    assert!(
        (before..=after).contains(&started),
        "{started} not in {before}..={after}"
    );
    assert!(
        ev.lines()
            .any(|l| l.ends_with(&format!("{handle}{}", other.display()))),
        "{ev}"
    );
}

#[test]
fn received_reports_the_start_time_handle_was_given() {
    let f = Fixture::new();
    let photo = arrival(&f, "photo.jpg");
    let (out, _) = f.run(
        &[
            "handle",
            "--started",
            "1700000000123",
            photo.to_str().unwrap(),
        ],
        &[],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (out, _) = f.run(&["received", "--json"], &[]);
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(listed[0]["path"], photo.to_str().unwrap());
    assert_eq!(listed[0]["started"], 1_700_000_000_123_u64);
    assert!(listed[0]["time"].as_u64().unwrap() > 1_700_000_000_123);
}

#[test]
fn a_one_file_window_closes_in_a_unit_of_its_own() {
    let f = Fixture::new();
    arrival(&f, "arrived.jpg");
    let journal = format!("{TS}upload ABC: stored arrived.jpg");
    let (out, ev) = f.run(&["watch", "--once"], &[("JOURNAL", &journal)]);
    assert!(out.status.success());
    assert!(
        ev.lines()
            .any(|l| l.starts_with("systemd-run --user --quiet --collect ")
                && l.ends_with(" off --force")),
        "{ev}"
    );

    let f = Fixture::new();
    let file = arrival(&f, "arrived.jpg");
    let journal = format!("{TS}upload ABC: stored arrived.jpg");
    let (out, ev) = f.run(&["watch", "--window", "10m"], &[("JOURNAL", &journal)]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout)
            .contains(&format!("omdrop watch: announcing {}", file.display()))
    );
    assert!(!ev.lines().any(|l| l.ends_with(" off --force")), "{ev}");
}

#[test]
fn a_forged_record_naming_a_file_outside_the_download_folder_is_ignored() {
    let f = Fixture::new();
    arrival(&f, "unrelated.jpg");
    let secret = f.root.join("secret.png");
    std::fs::write(&secret, "x").unwrap();
    // Neither the receiver's own format, nor a name inside the folder: no
    // announcement, and a one-file window stays open.
    let journal = format!(
        "upload X: stored {s}\n{TS}upload X: stored {s}\n{TS}GET from Mac upload X: stored unrelated.jpg",
        s = secret.display()
    );
    let (out, ev) = f.run(&["watch", "--once"], &[("JOURNAL", &journal)]);
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("announcing"),
        "{ev}"
    );
    assert!(!ev.lines().any(|l| l.ends_with(" off --force")), "{ev}");
    assert!(!ev.contains("secret.png"), "{ev}");
}

#[test]
fn version_names_the_plugin_and_this_program() {
    let f = Fixture::new();
    let (out, _) = f.run(&["version"], &[]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("omdrop 9.9.9\nomdrop-core {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(out.stderr.is_empty());
}

/// The plugin's bin/omdrop asks core its version before handing a command to
/// it, running it directly, where it finds no plugin. It reads the
/// `omdrop-core <version>` line on stdout, so that line must not depend on
/// finding one, and must carry the workspace version the plugin's CORE_MIN is
/// compared against.
#[test]
fn version_reports_this_program_without_a_plugin() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_omdrop"))
        .arg("version")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout),
        format!("omdrop-core {}\n", env!("CARGO_PKG_VERSION"))
    );
}

fn spawn_with(f: &Fixture, args: &[&str], env: &[(&str, &str)]) -> std::process::Child {
    let mut cmd = f.command(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap()
}

fn signal(child: &std::process::Child, sig: i32) {
    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY (test): signalling our own child.
    assert_eq!(unsafe { libc_kill(pid, sig) }, 0);
}

unsafe extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
}

/// Waits at most `limit` for the child; panics if it is still running.
fn finish_within(child: std::process::Child, limit: std::time::Duration) -> Output {
    let start = std::time::Instant::now();
    let mut child = child;
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > limit {
            let _ = child.kill();
            panic!("still running after {limit:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn a_send_cancelled_mid_upload_says_cancelled_on_its_own_line() {
    let f = Fixture::new();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let child = spawn_with(
        &f,
        &["send", "--to", "e2:9d:03:6c:58:23", file.to_str().unwrap()],
        &[
            ("OMDROP_SENDER", sender.to_str().unwrap()),
            ("LINK_LOCAL", "1"),
            ("VISIBLE", "1"),
            ("UPLOADING", "1"),
        ],
    );
    std::thread::sleep(std::time::Duration::from_millis(1500));
    signal(&child, 2);
    let out = finish_within(child, std::time::Duration::from_secs(3));
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(130), "{err}");
    assert!(
        err.contains("\r65536 / 52428800 bytes\nCancelled.\n"),
        "{err:?}"
    );
}

#[test]
fn a_send_cancelled_while_its_stderr_is_held_elsewhere_still_ends() {
    let f = Fixture::new();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let child = spawn_with(
        &f,
        &["send", "--to", "e2:9d:03:6c:58:23", file.to_str().unwrap()],
        &[
            ("OMDROP_SENDER", sender.to_str().unwrap()),
            ("LINK_LOCAL", "1"),
            ("VISIBLE", "1"),
            ("HOLD_STDERR", "1"),
        ],
    );
    std::thread::sleep(std::time::Duration::from_millis(1500));
    signal(&child, 2);
    let out = finish_within(child, std::time::Duration::from_secs(3));
    assert_eq!(
        out.status.code(),
        Some(130),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("Cancelled."));
    // The sender was told which root helper `on` uses.
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert!(
        ev.contains(&format!("sender-helper {}", f.helper.display())),
        "{ev}"
    );
    assert!(
        std::fs::read_dir(f.root.join("run/omdrop/sends"))
            .unwrap()
            .next()
            .is_none()
    );
}

/// send-to-peer for `peers`: a table of two devices, and a named lookup that
/// logs `lookup` with its arguments and names the first device at once and
/// the second once the file $GATE exists, if $GATE is set (20 s at most).
/// With $LIST_HANG set, the table read logs `list-hang PID` and hangs.
const PEERS_SENDER: &str = r#"#!/bin/sh
case "$*" in
  --help) echo '  [file ...] --url --names --stream'; exit 0 ;;
  *--names*)
    printf 'lookup %s\n' "$*" >> "$CAPTURE"
    echo 'e2:9d:03:6c:58:23   -47 dBm  [fe80::1%awdl0]:8770  Studio Mac'
    n=0
    while [ -n "$GATE" ] && [ ! -e "$GATE" ] && [ $n -lt 400 ]; do sleep 0.05; n=$((n + 1)); done
    echo '22:8b:38:31:89:4e   -34 dBm  [fe80::2%awdl0]:8770  hume'
    echo 'lookup-end' >> "$CAPTURE"
    exit 0 ;;
  --list)
    if [ -n "$LIST_HANG" ]; then echo "list-hang $$" >> "$CAPTURE"; exec sleep 30; fi
    if [ -n "$TABLE_GATE" ] && [ ! -e "$TABLE_GATE" ]; then echo 'table-empty' >> "$CAPTURE"; exit 1; fi
    echo 'e2:9d:03:6c:58:23   -47 dBm  [fe80::1%awdl0]:8770'
    echo '22:8b:38:31:89:4e   -34 dBm  [fe80::2%awdl0]:8770'
    if [ -n "$STALE_ROW" ]; then echo 'b2:c4:98:5e:e6:be     ? dBm  [fe80::4%awdl0]:8770'; fi
    exit 0 ;;
esac
printf 'sent %s\n' "$*" >> "$CAPTURE"
echo '+0.41s FOUND x at y; asking'
exit 0
"#;
const STUDIO: &str = r#"{"mac": "e2:9d:03:6c:58:23", "rssi": -47, "name": "Studio Mac"}"#;
const HUME: &str = r#"{"mac": "22:8b:38:31:89:4e", "rssi": -34, "name": "hume"}"#;
const UNNAMED_HUME: &str = r#"{"mac": "22:8b:38:31:89:4e", "rssi": -34, "name": null}"#;
const STREAM: [&str; 4] = ["peers", "-n", "--json", "--stream"];

/// The fixture with PEERS_SENDER, and where its gate goes.
fn peers_fixture() -> (Fixture, String, PathBuf) {
    let f = Fixture::new();
    let sender = f.root.join("peers-sender");
    write_exec(&sender, PEERS_SENDER);
    let gate = f.root.join("gate");
    (f, sender.display().to_string(), gate)
}

fn lookups(f: &Fixture) -> usize {
    std::fs::read_to_string(&f.capture)
        .unwrap()
        .matches("lookup ")
        .count()
}

/// The child's stdout, a line at a time, read on a thread of its own to the
/// end, whether or not anyone still takes the lines.
fn stdout_lines(child: &mut std::process::Child) -> std::sync::mpsc::Receiver<String> {
    use std::io::BufRead;
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            let _ = tx.send(line);
        }
    });
    rx
}

fn next_line(lines: &std::sync::mpsc::Receiver<String>) -> String {
    lines
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("no line within 10 s")
}

/// A streamed named lookup that holds the lookup lock: it has named Studio
/// Mac, and names hume once the gate opens. Its stdout is read to the end.
fn running_lookup(f: &Fixture, env: &[(&str, &str)]) -> std::process::Child {
    let mut child = spawn_with(f, &STREAM, env);
    let lines = stdout_lines(&mut child);
    assert_eq!(next_line(&lines), STUDIO);
    child
}

#[test]
fn a_name_one_lookup_learned_is_in_every_later_passive_listing() {
    use std::os::unix::fs::PermissionsExt;
    let (f, sender, _) = peers_fixture();
    let env = [("OMDROP_SENDER", sender.as_str()), ("LINK_LOCAL", "1")];
    let unnamed = r#"{"mac": "e2:9d:03:6c:58:23", "rssi": -47, "name": null}"#;
    let (out, _) = f.run(&["peers", "--json"], &env);
    assert_eq!(text(&out.stdout), format!("[{unnamed}, {UNNAMED_HUME}]\n"));
    let (out, _) = f.run(&["peers", "-n", "--json"], &env);
    assert_eq!(text(&out.stdout), format!("[{STUDIO}, {HUME}]\n"));
    let (out, _) = f.run(&["peers", "--json"], &env);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), format!("[{STUDIO}, {HUME}]\n"));
    assert_eq!(lookups(&f), 1, "a passive listing transmits nothing");
    // The plain listing has no name column, and keeps none.
    let (out, _) = f.run(&["peers"], &env);
    assert!(
        !text(&out.stdout).contains("Studio Mac"),
        "{}",
        text(&out.stdout)
    );
    let mode = |p: &str| {
        std::fs::metadata(f.root.join(p))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(
        (mode("run/omdrop"), mode("run/omdrop/peer-names.json")),
        (0o700, 0o600)
    );
}

#[test]
fn a_second_named_lookup_follows_the_running_one_instead_of_starting_its_own() {
    let (f, sender, gate) = peers_fixture();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
    ];
    let first = running_lookup(&f, &env);
    let mut second = spawn_with(&f, &STREAM, &env);
    let lines = stdout_lines(&mut second);
    // What the running lookup has learned so far, at once...
    assert_eq!(next_line(&lines), STUDIO);
    std::fs::write(&gate, "").unwrap();
    // ...then what it learns, as it learns it, until it ends.
    assert_eq!(next_line(&lines), HUME);
    let out = finish_within(second, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        lines.recv_timeout(std::time::Duration::from_secs(1)).ok(),
        None
    );
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(lookups(&f), 1);
}

#[test]
fn a_following_stream_still_ends_on_a_cancel_and_when_nobody_reads_it() {
    use std::io::BufRead;
    let (f, sender, gate) = peers_fixture();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
    ];
    let first = running_lookup(&f, &env);

    let mut cancelled = spawn_with(&f, &STREAM, &env);
    let lines = stdout_lines(&mut cancelled);
    assert_eq!(next_line(&lines), STUDIO);
    signal(&cancelled, 15);
    let out = finish_within(cancelled, std::time::Duration::from_secs(5));
    assert_eq!(out.status.code(), Some(130));
    assert!(
        text(&out.stderr).contains("Cancelled."),
        "{}",
        text(&out.stderr)
    );

    // Its reader takes one line and goes away; the next row has nowhere to go.
    let mut unread = spawn_with(&f, &STREAM, &env);
    let stdout = unread.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        drop(reader);
        let _ = tx.send(line);
    });
    let line = rx
        .recv_timeout(std::time::Duration::from_secs(10))
        .expect("no line within 10 s");
    assert_eq!(line.trim_end(), STUDIO);
    std::fs::write(&gate, "").unwrap();
    let out = finish_within(unread, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(141), "{}", text(&out.stderr));

    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(lookups(&f), 1);
}

#[test]
fn a_named_listing_while_a_lookup_runs_answers_from_its_names_alone() {
    let (f, sender, gate) = peers_fixture();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
        // The running lookup outlasts this wait, which bounds the answer.
        ("OMDROP_NAME_WAIT", "1"),
    ];
    let first = running_lookup(&f, &env);
    let (out, _) = f.run(&["peers", "-n", "--json"], &env);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), format!("[{STUDIO}, {UNNAMED_HUME}]\n"));
    let (out, _) = f.run(&["peers", "-n"], &env);
    assert_eq!(
        text(&out.stdout),
        "e2:9d:03:6c:58:23   -47 dBm  [fe80::1%awdl0]:8770  Studio Mac\n\
         22:8b:38:31:89:4e   -34 dBm  [fe80::2%awdl0]:8770\n"
    );
    assert_eq!(lookups(&f), 1);
    std::fs::write(&gate, "").unwrap();
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

/// How many times `line` is in the capture past its first `from` bytes.
fn captured_since(f: &Fixture, from: usize, line: &str) -> usize {
    std::fs::read_to_string(&f.capture).unwrap()[from..]
        .lines()
        .filter(|l| *l == line)
        .count()
}

fn wait_for_captured(f: &Fixture, from: usize, line: &str, times: usize) {
    let start = std::time::Instant::now();
    while captured_since(f, from, line) < times {
        assert!(
            start.elapsed().as_secs() < 10,
            "{line:?} not captured {times} times:\n{}",
            std::fs::read_to_string(&f.capture).unwrap()
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn a_named_send_while_a_lookup_runs_waits_for_it_then_runs_its_own() {
    let (f, sender, gate) = peers_fixture();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
        ("ACTIVE", "active"),
        ("VISIBLE", "1"),
    ];
    let first = running_lookup(&f, &env);
    let mut send = spawn_with(&f, &["send", "hume", file.to_str().unwrap()], &env);
    let lines = stdout_lines(&mut send);
    loop {
        match lines.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(l) if l == "Waiting for the name lookup already running..." => break,
            Ok(_) => {}
            Err(_) => {
                let out = finish_within(send, std::time::Duration::from_secs(10));
                panic!("the send never waited: {}", text(&out.stderr));
            }
        }
    }
    std::fs::write(&gate, "").unwrap();
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out = finish_within(send, std::time::Duration::from_secs(20));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}{ev}", text(&out.stderr));
    // One lookup at a time: the send's own whole pass starts after the first ends.
    let turns: Vec<&str> = ev
        .lines()
        .filter_map(|l| match l {
            "lookup-end" => Some("end"),
            l if l.starts_with("lookup ") => Some("start"),
            _ => None,
        })
        .collect();
    assert_eq!(turns, ["start", "end", "start", "end"], "{ev}");
    assert_eq!(
        ev.lines().filter(|l| l.starts_with("sent ")).count(),
        1,
        "{ev}"
    );
}

/// send-to-peer for a named send: the lookup logs `lookup PID`, starts a pending peer that
/// holds it for $PENDING_SECS (default 30) in a child logged as `pending PID`, and only then
/// prints $FIRST_ROWS (default Studio Mac, then hume); once the child ends it prints
/// $LATE_ROW if set and logs `lookup-end`. A send logs `pending-at-send alive|zombie|gone`,
/// then `sent ARGS`. `zombie` is that child dead but not reaped: `kill -0` still finds one,
/// and where init reaps nothing an orphan stays one. Its state comes from /proc; a child
/// that can be signalled but not read counts as alive.
const FIRST_SENDER: &str = r#"#!/bin/sh
case "$*" in
  --help) echo '  [file ...] --url --names --stream'; exit 0 ;;
  *--names*)
    printf 'lookup %s\n' "$$" >> "$CAPTURE"
    sleep "${PENDING_SECS:-30}" &
    printf 'pending %s\n' "$!" >> "$CAPTURE"
    printf '%s\n' "${FIRST_ROWS:-e2:9d:03:6c:58:23   -47 dBm  [fe80::1%awdl0]:8770  Studio Mac
22:8b:38:31:89:4e   -34 dBm  [fe80::2%awdl0]:8770  hume}"
    wait
    [ -n "$LATE_ROW" ] && printf '%s\n' "$LATE_ROW"
    echo 'lookup-end' >> "$CAPTURE"
    exit 0 ;;
esac
p=$(sed -n 's/^pending //p' "$CAPTURE" | tail -n 1)
s=$(sed 's/^.*) //; s/ .*//' "/proc/$p/stat" 2>/dev/null)
case "$s" in
  Z|X) s=zombie ;;
  '') if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then s=alive; else s=gone; fi ;;
  *) s=alive ;;
esac
printf 'pending-at-send %s\n' "$s" >> "$CAPTURE"
printf 'sent %s\n' "$*" >> "$CAPTURE"
echo '+0.41s FOUND x at y; asking'
exit 0
"#;

/// A radio helper that is visible and probes as omdrop-awdl at `version`.
fn awdl_helper(version: &str) -> String {
    format!(
        "#!/bin/sh\nif [ \"$1\" = probe ]; then echo '{{\"backend\":\"awdl\",\"version\":\"{version}\",\"contract\":\"0.7.0\"}}'; exit 0; fi\necho '{{\"visible\":true}}'\n"
    )
}

/// `omdrop send NAME photo.jpg` against FIRST_SENDER, with `helper` as the radio helper:
/// its output and the events.
fn first_send(name: &str, helper: Option<String>, env: &[(&str, &str)]) -> (Output, String) {
    first_send_as(false, name, helper, env)
}

/// As first_send; with `dispatcher`, through the plugin's own `bin/omdrop`, which must hand
/// the command to this core (OMDROP_IMPLEMENTATION=rust refuses to fall back to the bash).
fn first_send_as(
    dispatcher: bool,
    name: &str,
    helper: Option<String>,
    env: &[(&str, &str)],
) -> (Output, String) {
    let f = Fixture::new();
    let sender = f.root.join("first-sender");
    write_exec(&sender, FIRST_SENDER);
    if let Some(h) = helper {
        write_exec(&f.helper, &h);
    }
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let base = [
        ("OMDROP_SENDER", sender.to_str().unwrap()),
        ("LINK_LOCAL", "1"),
        ("ACTIVE", "active"),
        ("VISIBLE", "1"),
    ];
    let args = ["send", name, file.to_str().unwrap()];
    let mut cmd = if dispatcher {
        let hooks = f.root.join("hooks");
        std::fs::create_dir_all(&hooks).unwrap();
        write_exec(&hooks.join("probe"), "#!/bin/sh\nexit 0\n");
        let plugin_omdrop = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bin/omdrop");
        let mut cmd = f.command_as(&plugin_omdrop, &args);
        cmd.env("OMDROP_CORE", env!("CARGO_BIN_EXE_omdrop"))
            .env("OMDROP_HOOKS", &hooks)
            .env("OMDROP_IMPLEMENTATION", "rust");
        cmd
    } else {
        f.command(&args)
    };
    for (k, v) in [&base[..], env].concat() {
        cmd.env(k, v);
    }
    let child = cmd
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = finish_within(child, std::time::Duration::from_secs(60));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    (out, ev)
}

fn pending_at_send(ev: &str) -> &str {
    ev.lines()
        .find_map(|l| l.strip_prefix("pending-at-send "))
        .unwrap_or_else(|| panic!("no pending-at-send in:\n{ev}"))
}

/// The lookup's pending child could not run when the send began: gone, or dead and unreaped.
fn assert_pending_stopped(ev: &str) {
    assert!(matches!(pending_at_send(ev), "gone" | "zombie"), "{ev}");
}

#[test]
fn a_clean_sender_sends_to_the_first_exact_name_without_waiting_for_the_rest() {
    let (out, ev) = first_send("Hume", Some(awdl_helper("0.10.8")), &[]);
    assert_eq!(out.status.code(), Some(0), "{}{ev}", text(&out.stderr));
    let sent: Vec<&str> = ev.lines().filter(|l| l.starts_with("sent ")).collect();
    assert_eq!(sent.len(), 1, "{ev}");
    assert!(sent[0].contains("22:8b:38:31:89:4e"), "{ev}");
    // The pending peer would have held the lookup for 30 s, to its end.
    assert!(
        !ev.contains("lookup-end"),
        "the lookup ran to its end:\n{ev}"
    );
    // The lookup's session was stopped before the send began.
    assert_pending_stopped(&ev);
}

#[test]
fn a_sender_older_than_clean_names_still_finishes_the_whole_lookup() {
    let (out, ev) = first_send(
        "hume",
        Some(awdl_helper("0.10.0")),
        &[("PENDING_SECS", "2")],
    );
    assert_eq!(out.status.code(), Some(0), "{}{ev}", text(&out.stderr));
    assert!(first(&ev, "lookup-end") < first(&ev, "sent "), "{ev}");
    assert!(
        ev.contains("sent ") && ev.contains("22:8b:38:31:89:4e"),
        "{ev}"
    );
}

#[test]
fn a_partial_name_still_finishes_the_lookup_and_refuses_two_matches() {
    let late = "f2:f2:ee:c4:5a:f7   -60 dBm  [fe80::3%awdl0]:8770  Humvee";
    let (out, ev) = first_send(
        "hum",
        Some(awdl_helper("0.10.8")),
        &[("PENDING_SECS", "1"), ("LATE_ROW", late)],
    );
    assert_ne!(out.status.code(), Some(0), "{ev}");
    assert!(
        text(&out.stderr).contains("Several devices match \"hum\""),
        "{}",
        text(&out.stderr)
    );
    assert!(ev.contains("lookup-end"), "{ev}");
    assert!(!ev.contains("sent "), "{ev}");
}

#[test]
fn a_forged_exact_row_from_an_untrusted_sender_is_not_sent_to() {
    // No probe answers, so the rows are not known to be clean: a forged "hume" row ahead
    // of the real one must not become the recipient.
    let rows = "aa:aa:aa:aa:aa:aa   -20 dBm  [fe80::9%awdl0]:8770  hume\n\
                22:8b:38:31:89:4e   -34 dBm  [fe80::2%awdl0]:8770  hume";
    let (out, ev) = first_send("hume", None, &[("PENDING_SECS", "1"), ("FIRST_ROWS", rows)]);
    assert_ne!(out.status.code(), Some(0), "{ev}");
    assert!(
        text(&out.stderr).contains("Several devices match \"hume\""),
        "{}",
        text(&out.stderr)
    );
    assert!(ev.contains("lookup-end"), "{ev}");
    assert!(!ev.contains("sent "), "{ev}");
}

#[test]
fn the_plugin_dispatcher_hands_a_named_send_to_core_which_takes_the_first_exact_name() {
    // Only core stops a lookup early: the bash would wait out the pending peer's 30 s.
    let (out, ev) = first_send_as(true, "hume", Some(awdl_helper("0.10.8")), &[]);
    assert_eq!(out.status.code(), Some(0), "{}{ev}", text(&out.stderr));
    let sent: Vec<&str> = ev.lines().filter(|l| l.starts_with("sent ")).collect();
    assert_eq!(sent.len(), 1, "{ev}");
    assert!(sent[0].contains("22:8b:38:31:89:4e"), "{ev}");
    assert!(!ev.contains("lookup-end"), "{ev}");
    assert_pending_stopped(&ev);
}

#[test]
fn a_follower_shows_a_name_once_the_table_has_its_device_even_after_the_lookup_ended() {
    let (f, sender, gate) = peers_fixture();
    let table_gate = f.root.join("table-gate");
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
        ("TABLE_GATE", table_gate.to_str().unwrap()),
    ];
    let first = running_lookup(&f, &env);
    let mut follower = spawn_with(&f, &STREAM, &env);
    let lines = stdout_lines(&mut follower);
    // The lookup's table and then the follower's were read, and were empty.
    wait_for_captured(&f, 0, "table-empty", 2);
    std::fs::write(&gate, "").unwrap();
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // The follower is still after a row for hume, with the lookup gone.
    let ended = std::fs::read_to_string(&f.capture).unwrap().len();
    wait_for_captured(&f, ended, "table-empty", 2);
    std::fs::write(&table_gate, "").unwrap();
    let mut got = vec![next_line(&lines), next_line(&lines)];
    got.sort();
    let mut want = vec![HUME.to_string(), STUDIO.to_string()];
    want.sort();
    assert_eq!(got, want);
    let out = finish_within(follower, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        lines.recv_timeout(std::time::Duration::from_secs(1)).ok(),
        None
    );
    assert_eq!(lookups(&f), 1);
}

#[test]
fn a_follower_shows_a_name_its_lookup_learned_before_it_started_following() {
    let (f, sender, gate) = peers_fixture();
    let table_gate = f.root.join("table-gate");
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
        ("TABLE_GATE", table_gate.to_str().unwrap()),
    ];
    let first = running_lookup(&f, &env);
    // Follow from a later second than the one Studio Mac's name is dated in.
    let names = std::fs::read_to_string(f.root.join("run/omdrop/peer-names.json")).unwrap();
    let names: serde_json::Value = serde_json::from_str(&names).unwrap();
    let learned = names["e2:9d:03:6c:58:23"]["at"].as_u64().unwrap();
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    while now() <= learned {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut follower = spawn_with(&f, &STREAM, &env);
    let lines = stdout_lines(&mut follower);
    // The lookup's table and then the follower's were read, and were empty.
    wait_for_captured(&f, 0, "table-empty", 2);
    // The lookup ends with nothing newer learned, its device still not in the table.
    signal(&first, 15);
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(130), "{}", text(&out.stderr));
    let ended = std::fs::read_to_string(&f.capture).unwrap().len();
    wait_for_captured(&f, ended, "table-empty", 2);
    std::fs::write(&table_gate, "").unwrap();
    assert_eq!(next_line(&lines), STUDIO);
    let out = finish_within(follower, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        lines.recv_timeout(std::time::Duration::from_secs(1)).ok(),
        None
    );
    assert_eq!(lookups(&f), 1);
}

#[test]
fn a_follower_gets_each_name_of_a_plain_named_listing_as_it_arrives() {
    let (f, sender, gate) = peers_fixture();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
    ];
    let mut first = spawn_with(&f, &["peers", "-n"], &env);
    let start = std::time::Instant::now();
    while lookups(&f) == 0 {
        assert!(start.elapsed().as_secs() < 10, "the lookup never started");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut follower = spawn_with(&f, &STREAM, &env);
    let lines = stdout_lines(&mut follower);
    // Studio Mac answered; hume waits on the gate, and so does the lookup.
    assert_eq!(next_line(&lines), STUDIO);
    assert!(first.try_wait().unwrap().is_none(), "the lookup ended");
    std::fs::write(&gate, "").unwrap();
    assert_eq!(next_line(&lines), HUME);
    let out = finish_within(follower, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    // The listing it prints is the one the sender prints without --stream.
    assert_eq!(
        text(&out.stdout),
        "e2:9d:03:6c:58:23   -47 dBm  [fe80::1%awdl0]:8770  Studio Mac\n\
         22:8b:38:31:89:4e   -34 dBm  [fe80::2%awdl0]:8770  hume\n"
    );
    assert_eq!(lookups(&f), 1);
}

#[test]
fn a_follower_names_only_devices_the_radio_hears_now() {
    let (f, sender, gate) = peers_fixture();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
        ("STALE_ROW", "1"),
    ];
    // A Mac's old AWDL address: still pinned, no signal, its name still kept.
    let (out, _) = f.run(&["peers", "-n", "--json"], &env[..2]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let file = f.root.join("run/omdrop/peer-names.json");
    let mut names: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let learned = names["22:8b:38:31:89:4e"]["at"].as_u64().unwrap();
    // Learned a minute before this lookup: only the known-names pass can show it.
    names["b2:c4:98:5e:e6:be"] = serde_json::json!({"name": "Office Mac", "at": learned - 60});
    std::fs::write(&file, names.to_string()).unwrap();
    let first = running_lookup(&f, &env);
    let mut follower = spawn_with(&f, &STREAM, &env);
    let lines = stdout_lines(&mut follower);
    // Following: it shows what the table holds before the lookup may end.
    let mut shown = vec![next_line(&lines)];
    std::fs::write(&gate, "").unwrap();
    let out = finish_within(follower, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    shown.extend(std::iter::from_fn(|| {
        lines.recv_timeout(std::time::Duration::from_secs(5)).ok()
    }));
    assert_eq!(lookups(&f), 2, "the follower ran a lookup of its own");
    // The live device, heard at -34 dBm, is still named.
    assert!(
        shown
            .iter()
            .any(|l| l.contains("22:8b:38:31:89:4e") && !l.contains("null")),
        "{shown:?}"
    );
    assert!(
        !shown.iter().any(|l| l.contains("b2:c4:98:5e:e6:be")),
        "{shown:?}"
    );
    finish_within(first, std::time::Duration::from_secs(10));
}

#[test]
fn followers_whose_table_read_hangs_end_by_their_wait_and_leave_nothing_running() {
    let (f, sender, gate) = peers_fixture();
    let env = [
        ("OMDROP_SENDER", sender.as_str()),
        ("LINK_LOCAL", "1"),
        ("GATE", gate.to_str().unwrap()),
    ];
    let first = running_lookup(&f, &env);
    let hung = [&env[..], &[("LIST_HANG", "1"), ("OMDROP_NAME_WAIT", "1")]].concat();
    let start = std::time::Instant::now();
    let plain = spawn_with(&f, &["peers", "-n"], &hung);
    let stream = spawn_with(&f, &STREAM, &hung);
    // OMDROP_NAME_WAIT, the two seconds a stop may take, and a second to start and exit.
    let limit = std::time::Duration::from_secs(1 + 2 + 1);
    let left = || limit.saturating_sub(start.elapsed());
    let plain = finish_within(plain, left());
    let stream = finish_within(stream, left());
    // No table read in time is an empty table.
    assert_eq!(plain.status.code(), Some(1), "{}", text(&plain.stderr));
    assert_eq!(text(&plain.stdout), "");
    assert_eq!(stream.status.code(), Some(1), "{}", text(&stream.stderr));
    assert_eq!(text(&stream.stdout), "");
    // One read each, and every one stopped.
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    let readers: Vec<i32> = ev
        .lines()
        .filter_map(|l| l.strip_prefix("list-hang "))
        .map(|pid| pid.parse().unwrap())
        .collect();
    assert_eq!(readers.len(), 2, "{ev}");
    for pid in readers {
        // SAFETY (test): signal 0 only asks whether the process exists.
        assert_ne!(unsafe { libc_kill(pid, 0) }, 0, "{pid} still runs");
    }
    std::fs::write(&gate, "").unwrap();
    let out = finish_within(first, std::time::Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(lookups(&f), 1);
}

#[test]
fn the_identity_step_leaves_the_root_helper_its_core_dumps() {
    let f = Fixture::new();
    let expected = Command::new("sh")
        .args(["-c", "ulimit -Hc"])
        .output()
        .unwrap();
    let expected = String::from_utf8_lossy(&expected.stdout).trim().to_string();
    // The real identity code, not identity.py.
    let (out, ev) = f.run(&["on", "once"], &[("OMDROP_IMPLEMENTATION", "")]);
    assert!(
        out.status.success(),
        "{}{ev}",
        String::from_utf8_lossy(&out.stderr)
    );
    let seen: Vec<&str> = ev
        .lines()
        .filter_map(|l| l.strip_prefix("pkexec-ulimit "))
        .collect();
    assert!(!seen.is_empty(), "{ev}");
    assert!(
        seen.iter().all(|s| *s == expected),
        "{seen:?} != {expected}"
    );
}

#[test]
fn a_start_cancelled_while_the_radio_comes_up_is_undone() {
    let f = Fixture::new();
    let child = spawn_with(&f, &["on", "10m"], &[("RADIO_SLEEP", "5")]);
    // Wait for the radio start to be under way.
    let start = std::time::Instant::now();
    while !std::fs::read_to_string(&f.capture)
        .unwrap()
        .contains(" start 600")
    {
        assert!(start.elapsed().as_secs() < 10, "the radio never started");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    signal(&child, 15);
    let out = finish_within(child, std::time::Duration::from_secs(5));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert_eq!(out.status.code(), Some(130), "{ev}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Cancelled."));
    let stop = format!("pkexec {} stop", f.helper.display());
    assert!(first(&ev, " start 600") < first(&ev, &stop), "{ev}");
    assert!(ev.contains("identity stop-end"), "{ev}");
    assert_eq!(ev.matches("stop omdrop-window.timer").count(), 2, "{ev}");
    assert!(!ev.contains("on-active"), "{ev}");
}

#[test]
fn a_send_cancelled_while_it_turns_omdrop_on_undoes_that_start() {
    let f = Fixture::new();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let child = spawn_with(
        &f,
        &["send", "Studio Mac", file.to_str().unwrap()],
        &[
            ("OMDROP_SENDER", sender.to_str().unwrap()),
            ("RADIO_SLEEP", "5"),
        ],
    );
    let start = std::time::Instant::now();
    while !std::fs::read_to_string(&f.capture)
        .unwrap()
        .contains(" start 600")
    {
        assert!(
            start.elapsed().as_secs() < 10,
            "the automatic on never started the radio"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // TERM to `omdrop send` alone, as a file manager's Cancel sends it.
    signal(&child, 15);
    let out = finish_within(child, std::time::Duration::from_secs(10));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert_eq!(out.status.code(), Some(130), "{ev}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Cancelled."));
    let stop = format!("pkexec {} stop", f.helper.display());
    assert!(
        first(&ev, " start 600") < first(&ev, &stop),
        "the start was undone:\n{ev}"
    );
    assert!(ev.contains("identity stop-end"), "{ev}");
    assert!(!ev.contains("sender-helper"), "nothing was sent:\n{ev}");
}

#[test]
fn a_send_cancelled_after_the_radio_came_up_turns_off_what_its_start_left() {
    let f = Fixture::new();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let child = spawn_with(
        &f,
        &["send", "Studio Mac", file.to_str().unwrap()],
        &[
            ("OMDROP_SENDER", sender.to_str().unwrap()),
            ("WINDOW_ARM_SLEEP", "5"),
        ],
    );
    // `on` is past its radio, arming the window, where it has no undo of its own.
    let start = std::time::Instant::now();
    while !std::fs::read_to_string(&f.capture)
        .unwrap()
        .contains("--unit=omdrop-window ")
    {
        assert!(
            start.elapsed().as_secs() < 10,
            "the automatic on never armed its window"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    signal(&child, 15);
    let out = finish_within(child, std::time::Duration::from_secs(10));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert_eq!(out.status.code(), Some(130), "{ev}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Cancelled."));
    let armed = first(&ev, "--unit=omdrop-window ");
    let stop = format!("pkexec {} stop", f.helper.display());
    assert!(
        armed < first(&ev, "--user stop airdrop-receiver.service"),
        "the receiver was stopped:\n{ev}"
    );
    assert!(armed < first(&ev, &stop), "the radio was stopped:\n{ev}");
    assert!(ev.contains("identity stop-end"), "{ev}");
    assert!(!ev.contains("sender-helper"), "nothing was sent:\n{ev}");
}

#[test]
fn a_repeated_on_cancelled_finishes_the_window_it_found_instead_of_undoing_it() {
    let f = Fixture::new();
    std::fs::create_dir_all(f.root.join("run/omdrop")).unwrap();
    std::fs::write(f.root.join("run/omdrop/window"), "source=self-signed\n").unwrap();
    let child = spawn_with(
        &f,
        &["on", "10m"],
        &[("ACTIVE", "active"), ("RADIO_SLEEP", "5")],
    );
    let start = std::time::Instant::now();
    while !std::fs::read_to_string(&f.capture)
        .unwrap()
        .contains(" start 600")
    {
        assert!(start.elapsed().as_secs() < 10, "the radio never started");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    signal(&child, 15);
    let out = finish_within(child, std::time::Duration::from_secs(10));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert_eq!(out.status.code(), Some(130), "{ev}");
    assert!(
        !ev.contains("identity stop-begin"),
        "the open window kept its identity:\n{ev}"
    );
    assert!(
        !ev.contains("--user stop airdrop-receiver.service"),
        "its receiver kept running:\n{ev}"
    );
    assert!(
        first(&ev, " start 600") < first(&ev, "--unit=omdrop-window "),
        "its deadline was armed again:\n{ev}"
    );
}

/// `omdrop send "Studio Mac"` with Omdrop off, cancelled with TERM once
/// `needle` shows the automatic `on` reached that step.
fn cancel_send_at(f: &Fixture, needle: &str, env: &[(&str, &str)]) -> (Output, String) {
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let mut all = vec![("OMDROP_SENDER", sender.to_str().unwrap())];
    all.extend_from_slice(env);
    let child = spawn_with(f, &["send", "Studio Mac", file.to_str().unwrap()], &all);
    let start = std::time::Instant::now();
    while !std::fs::read_to_string(&f.capture)
        .unwrap()
        .contains(needle)
    {
        assert!(
            start.elapsed().as_secs() < 10,
            "the automatic on never reached {needle:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    signal(&child, 15);
    let out = finish_within(child, std::time::Duration::from_secs(10));
    (out, std::fs::read_to_string(&f.capture).unwrap())
}

#[test]
fn a_cancel_during_a_step_that_never_returns_still_undoes_at_once() {
    let f = Fixture::new();
    // Window arming would block for a minute; the cancel must not wait for it.
    let started = std::time::Instant::now();
    let (out, ev) = cancel_send_at(&f, "--unit=omdrop-window ", &[("WINDOW_ARM_SLEEP", "60")]);
    assert!(
        started.elapsed().as_secs() < 20,
        "the undo waited for the step"
    );
    assert_eq!(out.status.code(), Some(130), "{ev}");
    let armed = first(&ev, "--unit=omdrop-window ");
    let stop = format!("pkexec {} stop", f.helper.display());
    for undone in [
        "--user stop airdrop-receiver.service",
        &stop,
        "stop omdrop-window.timer",
        "identity stop-end",
    ] {
        assert!(
            armed < ev.rfind(undone).unwrap_or(0),
            "{undone:?} not after the arm:\n{ev}"
        );
    }
}

#[test]
fn a_slow_radio_stop_during_the_undo_is_waited_for_to_the_end() {
    let f = Fixture::new();
    let (out, ev) = cancel_send_at(
        &f,
        " start 600",
        &[("RADIO_SLEEP", "5"), ("RADIO_STOP_SLEEP", "3")],
    );
    assert_eq!(out.status.code(), Some(130), "{ev}");
    let stop = format!("pkexec {} stop", f.helper.display());
    assert!(
        first(&ev, &stop) < first(&ev, "identity stop-end"),
        "identity cleanup ran after the slow stop:\n{ev}"
    );
}

#[test]
fn a_plugin_outside_the_default_directory_is_found_again_by_what_omdrop_starts() {
    // The fixture's plugin is under the test root, not ~/.config/omarchy/plugins.
    let f = Fixture::new();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let (out, ev) = f.run(
        &["send", "Studio Mac", file.to_str().unwrap()],
        &[("OMDROP_SENDER", sender.to_str().unwrap())],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(String::from_utf8_lossy(&out.stdout).contains("Turning it on"));
    assert!(!err.contains("cannot tell where it is installed"), "{err}");
    // The automatic `on` got as far as the receiver, and its units re-run
    // omdrop through the plugin's own command.
    assert!(ev.contains("--user start airdrop-receiver.service"), "{ev}");
    let watch = format!(
        "--unit=omdrop-watch {} watch --window 10m",
        f.omdrop.display()
    );
    assert!(ev.contains(&watch), "{ev}");
}

#[test]
fn core_run_directly_still_starts_everything_through_the_plugins_command() {
    // Core's own omdrop, run by its path rather than through the plugin's
    // bin/omdrop: the units still go through the plugin, the one entry point.
    let f = Fixture::new();
    let plugins = f.root.join("home/.config/omarchy/plugins");
    std::fs::create_dir_all(&plugins).unwrap();
    std::os::unix::fs::symlink(
        f.root.join("plugins/netmojo.omdrop"),
        plugins.join("netmojo.omdrop"),
    )
    .unwrap();
    let file = f.root.join("photo.jpg");
    std::fs::write(&file, "x").unwrap();
    let sender = f.root.join("sender");
    let out = f
        .command_as(
            Path::new(env!("CARGO_BIN_EXE_omdrop")),
            &["send", "Studio Mac", file.to_str().unwrap()],
        )
        .env("OMDROP_SENDER", &sender)
        .output()
        .unwrap();
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Turning it on"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let watch = format!(
        "--unit=omdrop-watch {} watch --window 10m",
        plugins.join("netmojo.omdrop/bin/omdrop").display()
    );
    assert!(ev.contains(&watch), "{ev}");
    assert!(!ev.contains(env!("CARGO_BIN_EXE_omdrop")), "{ev}");
}

/// `handle` with a uwsm-app that keeps what it was given on stdin, the way
/// the real wl-copy behind it would read it.
fn handle_capturing_stdin(f: &Fixture, file: &Path, env: &[(&str, &str)]) -> (String, Vec<u8>) {
    let stdin = f.root.join("clipboard");
    write_exec(
        &f.root.join("bin/uwsm-app"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"uwsm-app $*\" >> \"$CAPTURE\"\ncat > '{}'\n",
            stdin.display()
        ),
    );
    let (out, ev) = f.run(&["handle", file.to_str().unwrap()], env);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    (ev, std::fs::read(&stdin).unwrap_or_default())
}

/// What the clipboard's decode left in the runtime dir. The toast's previews
/// have a directory of their own there, and their tests below; the decode
/// lock stays, as flock(1)'s does.
fn clip_dirs_left(f: &Fixture) -> Vec<PathBuf> {
    std::fs::read_dir(f.root.join("run/omdrop"))
        .map(|d| {
            d.map(|e| e.unwrap().path())
                .filter(|p| {
                    !p.ends_with("previews")
                        && !p.ends_with("decode.lock")
                        && !p.ends_with("received")
                })
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn a_heic_arrival_goes_on_the_clipboard_as_a_jpeg_and_leaves_nothing_behind() {
    // #62: since the receiver asks for original-format photos, iPhone photos
    // arrive as HEIC, which few applications can paste.
    if Command::new("heif-convert")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("heif-convert is not installed; the fallback test covers this host");
        return;
    }
    let f = Fixture::new();
    let photo = f.root.join("IMG_0001.HEIC");
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/gradient.heic"),
        &photo,
    )
    .unwrap();
    let original = std::fs::read(&photo).unwrap();
    let (ev, clip) = handle_capturing_stdin(&f, &photo, &[]);
    assert!(ev.contains("uwsm-app -- wl-copy --type image/jpeg"), "{ev}");
    assert_eq!(
        &clip[..2],
        &[0xff, 0xd8],
        "not a JPEG: {:?}",
        &clip[..clip.len().min(8)]
    );
    assert_eq!(
        std::fs::read(&photo).unwrap(),
        original,
        "the arrival itself changed"
    );
    assert_eq!(clip_dirs_left(&f), Vec::<PathBuf>::new());
}

#[test]
fn a_heic_that_will_not_decode_goes_on_the_clipboard_as_its_path() {
    let f = Fixture::new();
    write_exec(&f.root.join("bin/heif-convert"), "#!/bin/sh\nexit 1\n");
    let photo = f.root.join("IMG_0002.heic");
    std::fs::write(&photo, "not really a heic").unwrap();
    let (ev, clip) = handle_capturing_stdin(&f, &photo, &[]);
    assert!(ev.contains("uwsm-app -- wl-copy\n"), "{ev}");
    assert_eq!(clip, photo.as_os_str().as_encoded_bytes());
    assert_eq!(clip_dirs_left(&f), Vec::<PathBuf>::new());
}

#[test]
fn a_heic_decode_that_hangs_is_cut_off_and_the_path_is_copied() {
    let f = Fixture::new();
    // Only the clipboard's decode hangs; the toast's preview has its own
    // limit, tested below, and fails at once here.
    write_exec(
        &f.root.join("bin/heif-convert"),
        "#!/bin/sh\ncase \"$4\" in */omdrop/previews/*) exit 1 ;; esac\nexec sleep 60\n",
    );
    let photo = f.root.join("IMG_0003.heic");
    std::fs::write(&photo, "slow").unwrap();
    let start = std::time::Instant::now();
    let (ev, clip) = handle_capturing_stdin(&f, &photo, &[]);
    let took = start.elapsed().as_secs();
    assert!((9..=20).contains(&took), "took {took} s");
    assert!(ev.contains("uwsm-app -- wl-copy\n"), "{ev}");
    assert_eq!(clip, photo.as_os_str().as_encoded_bytes());
    assert_eq!(clip_dirs_left(&f), Vec::<PathBuf>::new());
}

// ------------------------------------------------------- the toast (#57)
//
// The plugin's tests/test_notification.py and test_once_shutdown.py: an
// iPhone sends photos as HEIC, which the notification daemon cannot decode,
// so the toast gets a small JPEG preview, kept in the runtime dir and pruned.
// A click opens the file with its app, and shows it in the file manager only
// when no app is registered for its type -- otherwise xdg-open picks the
// browser.

/// heif-convert SRC DEST and magick SRC ... DEST: write something to DEST,
/// and log the call. magick's DEST carries a jpg: prefix.
const HEIF_CONVERT: &str = "printf 'heif-convert %s\\n' \"$*\" >> \"$CAPTURE\"\nfor a; do d=$a; done\nprintf jpeg > \"$d\"\n";
const MAGICK: &str = "printf 'magick %s\\n' \"$*\" >> \"$CAPTURE\"\nfor a; do d=$a; done\nprintf small > \"${d#jpg:}\"\n";

/// The click's world: only the stubs on PATH, so the host's own nautilus or
/// xdg-mime never answers. xdg-mime takes the type from the extension, and
/// only the types in MIME_DEFAULTS have an app; uwsm-app, the launch wrapper,
/// logs what it was asked to start.
fn click(f: &Fixture, file: &Path, nautilus: bool, xdg_mime: bool, defaults: &str) -> String {
    let bin = f.root.join("bin");
    write_exec(
        &bin.join("uwsm-app"),
        "#!/bin/sh\nprintf 'uwsm-app %s\\n' \"$*\" >> \"$CAPTURE\"\n",
    );
    if xdg_mime {
        write_exec(
            &bin.join("xdg-mime"),
            "#!/bin/sh\ncase \"$2\" in\n  filetype) case \"$3\" in *.heic) echo image/heic ;; *.jpg) echo image/jpeg ;; esac ;;\n  default) case \" $MIME_DEFAULTS \" in *\" $3 \"*) echo app.desktop ;; esac ;;\nesac\n",
        );
    } else {
        std::fs::remove_file(bin.join("xdg-mime")).unwrap();
    }
    if nautilus {
        write_exec(&bin.join("nautilus"), "#!/bin/sh\nexit 0\n");
    }
    std::fs::write(file, "photo").unwrap();
    let out = f
        .command(&["act", "open", file.to_str().unwrap()])
        .env("PATH", &bin)
        .env("MIME_DEFAULTS", defaults)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::read_to_string(&f.capture).unwrap()
}

#[test]
fn a_click_opens_a_file_that_has_an_app() {
    let f = Fixture::new();
    let photo = f.root.join("photo.jpg");
    let ev = click(&f, &photo, true, true, "image/jpeg");
    assert_eq!(ev, format!("uwsm-app -- xdg-open {}\n", photo.display()));
}

#[test]
fn a_click_shows_a_file_without_an_app_in_the_file_manager() {
    let f = Fixture::new();
    let photo = f.root.join("IMG_1.heic");
    let ev = click(&f, &photo, true, true, "image/jpeg");
    assert_eq!(
        ev,
        format!("uwsm-app -- nautilus --select {}\n", photo.display())
    );
}

#[test]
fn without_nautilus_a_click_opens_the_folder_instead() {
    let f = Fixture::new();
    let photo = f.root.join("IMG_1.heic");
    let ev = click(&f, &photo, false, true, "image/jpeg");
    assert_eq!(ev, format!("uwsm-app -- xdg-open {}\n", f.root.display()));
}

#[test]
fn a_click_opens_a_heic_once_an_app_is_registered_for_it() {
    let f = Fixture::new();
    let photo = f.root.join("IMG_1.heic");
    let ev = click(&f, &photo, true, true, "image/jpeg image/heic");
    assert_eq!(ev, format!("uwsm-app -- xdg-open {}\n", photo.display()));
}

#[test]
fn without_xdg_mime_a_click_opens_the_file_as_before() {
    let f = Fixture::new();
    let photo = f.root.join("IMG_1.heic");
    let ev = click(&f, &photo, true, false, "");
    assert_eq!(ev, format!("uwsm-app -- xdg-open {}\n", photo.display()));
}

/// A Fixture whose heif-convert and magick write stand-in images.
fn preview_fixture() -> Fixture {
    let f = Fixture::new();
    write_exec(
        &f.root.join("bin/heif-convert"),
        &format!("#!/bin/sh\n{HEIF_CONVERT}"),
    );
    write_exec(&f.root.join("bin/magick"), &format!("#!/bin/sh\n{MAGICK}"));
    f
}

fn previews(f: &Fixture) -> PathBuf {
    f.root.join("run/omdrop/previews")
}

fn previews_left(f: &Fixture) -> Vec<PathBuf> {
    let mut left: Vec<PathBuf> = std::fs::read_dir(previews(f))
        .map(|d| d.map(|e| e.unwrap().path()).collect())
        .unwrap_or_default();
    left.sort();
    left
}

/// `handle` a new arrival named NAME.
fn arrive(f: &Fixture, name: &str, env: &[(&str, &str)]) -> PathBuf {
    let photo = f.root.join(name);
    std::fs::write(&photo, "photo").unwrap();
    let (out, _) = f.run(&["handle", photo.to_str().unwrap()], env);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    photo
}

/// The toasts sent so far: each one's title and its --image, if any.
fn toasts(f: &Fixture) -> Vec<(String, Option<PathBuf>)> {
    std::fs::read_to_string(&f.capture)
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("omarchy-notification-send "))
        .map(|l| {
            let words: Vec<&str> = l.split(' ').collect();
            let image = words
                .iter()
                .position(|w| *w == "--image")
                .map(|i| PathBuf::from(words[i + 1]));
            (words[2].to_string(), image)
        })
        .collect()
}

fn last_image(f: &Fixture) -> Option<PathBuf> {
    toasts(f).pop().expect("no toast").1
}

#[test]
fn received_names_the_image_each_toast_showed() {
    let f = preview_fixture();
    let mut shown = Vec::new();
    for name in ["IMG_1.heic", "photo.png", "notes.pdf"] {
        let file = arrive(&f, name, &[]);
        shown.push((file, last_image(&f)));
    }
    let (out, _) = f.run(&["received", "--json"], &[]);
    let listed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let listed: Vec<(PathBuf, Option<PathBuf>)> = listed
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|a| {
            (
                PathBuf::from(a["path"].as_str().unwrap()),
                a["preview"].as_str().map(PathBuf::from),
            )
        })
        .collect();
    assert_eq!(listed, shown);
    assert_eq!(shown[1].1.as_ref(), Some(&shown[1].0));
    assert_eq!(shown[2].1, None);
}

#[test]
fn a_heic_toast_carries_a_small_preview_in_the_runtime_dir() {
    use std::os::unix::fs::PermissionsExt;
    let f = preview_fixture();
    let photo = arrive(&f, "IMG_1.heic", &[]);
    let preview = last_image(&f).expect("no preview");
    assert_eq!(preview.parent(), Some(previews(&f).as_path()));
    let name = preview.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("preview.") && name.ends_with(".jpg"),
        "{name}"
    );
    assert_eq!(std::fs::read(&preview).unwrap(), b"small");
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    let decode = format!(
        "heif-convert -q 80 {} {}/working.",
        photo.display(),
        previews(&f).display()
    );
    assert!(ev.contains(&decode), "{ev}");
    assert!(ev.contains(" -thumbnail 512x512> -quality 80 jpg:"), "{ev}");
    let mode = std::fs::metadata(previews(&f))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
    assert_eq!(previews_left(&f), vec![preview]);
}

#[test]
fn the_preview_stays_full_size_without_imagemagick() {
    let f = preview_fixture();
    write_exec(&f.root.join("bin/magick"), "#!/bin/sh\nexit 127\n");
    arrive(&f, "IMG_1.heic", &[]);
    let preview = last_image(&f).expect("no preview");
    assert_eq!(std::fs::read(&preview).unwrap(), b"jpeg");
    assert_eq!(previews_left(&f), vec![preview]);
}

#[test]
fn previews_of_the_same_name_do_not_overwrite_each_other() {
    let f = preview_fixture();
    arrive(&f, "IMG_1.heic", &[]);
    let first = last_image(&f).expect("no preview");
    arrive(&f, "IMG_1.avif", &[]);
    let second = last_image(&f).expect("no preview");
    assert_ne!(first, second);
    assert!(first.exists() && second.exists());
    assert_eq!(previews_left(&f).len(), 2);
}

#[test]
fn only_the_newest_previews_are_kept_and_nothing_else_is_touched() {
    let f = preview_fixture();
    std::fs::create_dir_all(previews(&f)).unwrap();
    let other = previews(&f).join("other.jpg");
    std::fs::write(&other, "mine").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&other)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
    for n in 0..12 {
        arrive(&f, &format!("IMG_{n}.heic"), &[]);
        // Distinct mtimes, so the newest are unambiguous.
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let kept: Vec<PathBuf> = previews_left(&f)
        .into_iter()
        .filter(|p| *p != other)
        .collect();
    assert_eq!(kept.len(), 10, "{kept:?}");
    let images: Vec<PathBuf> = toasts(&f).into_iter().filter_map(|t| t.1).collect();
    assert_eq!(images.len(), 12);
    for (n, image) in images.iter().enumerate() {
        assert_eq!(kept.contains(image), n >= 2, "toast {n}: {image:?}");
    }
    assert!(other.exists());
}

/// heif-convert and magick stand-ins that log when each run starts and ends,
/// sleeping 2 s in the preview decode of a file named SLOW.
const LOGGED_HEIF_CONVERT: &str = "#!/bin/sh\nprintf 'decode-start heif-convert %s\\n' \"$*\" >> \"$CAPTURE\"\ncase \"$*\" in *SLOW*/omdrop/previews/*) sleep 2 ;; esac\nfor a; do d=$a; done\nprintf jpeg > \"$d\"\nprintf 'decode-end\\n' >> \"$CAPTURE\"\n";
const LOGGED_MAGICK: &str = "#!/bin/sh\nprintf 'decode-start magick\\n' >> \"$CAPTURE\"\nfor a; do d=$a; done\nprintf small > \"${d#jpg:}\"\nprintf 'decode-end\\n' >> \"$CAPTURE\"\n";

#[test]
fn arrivals_decode_one_at_a_time() {
    // Arrivals are handled in parallel, each in its own unit, and a sender
    // in Everyone mode chooses how many arrive and how large each decodes.
    // Decodes (the clipboard's, the preview's and its shrink) queue on one
    // lock, the bash `omdrop`'s too.
    use std::os::unix::fs::PermissionsExt;
    let f = preview_fixture();
    write_exec(&f.root.join("bin/heif-convert"), LOGGED_HEIF_CONVERT);
    write_exec(&f.root.join("bin/magick"), LOGGED_MAGICK);
    let slow = f.root.join("SLOW.heic");
    std::fs::write(&slow, "photo").unwrap();
    let decoding = spawn_with(&f, &["handle", slow.to_str().unwrap()], &[]);
    std::thread::sleep(std::time::Duration::from_millis(500));
    let others: Vec<_> = (0..3)
        .map(|n| {
            let photo = f.root.join(format!("IMG_{n}.heic"));
            std::fs::write(&photo, "photo").unwrap();
            spawn_with(&f, &["handle", photo.to_str().unwrap()], &[])
        })
        .collect();
    for child in std::iter::once(decoding).chain(others) {
        let out = finish_within(child, std::time::Duration::from_secs(30));
        assert!(out.status.success());
    }
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    let mut running = 0;
    for line in ev.lines() {
        if line.starts_with("decode-start ") {
            running += 1;
            assert_eq!(running, 1, "two decodes at once:\n{ev}");
        } else if line == "decode-end" {
            running -= 1;
        }
    }
    // 4 clipboard decodes, 4 preview decodes and 4 shrinks.
    assert_eq!(ev.matches("decode-end").count(), 12, "{ev}");
    let lock = f.root.join("run/omdrop/decode.lock");
    let mode = std::fs::metadata(&lock).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let (_, image) = toasts(&f)
        .into_iter()
        .find(|t| t.0 == "SLOW.heic")
        .expect("no toast for the slow photo");
    assert!(image.expect("the slow photo lost its preview").exists());
}

#[test]
fn a_preview_whose_shrink_timed_out_is_dated_when_it_finished() {
    // A shrink that times out leaves the decode's older time on the preview.
    // Pruning keeps the newest previews, so a preview dated by its decode
    // could be pruned by previews finished after its decode but before its
    // toast showed it.
    let f = preview_fixture();
    write_exec(
        &f.root.join("bin/heif-convert"),
        "#!/bin/sh\nfor a; do d=$a; done\ncase \"$*\" in *SLOW*) printf slow > \"$d\" ;; *) printf jpeg > \"$d\" ;; esac\n",
    );
    write_exec(
        &f.root.join("bin/magick"),
        &format!("#!/bin/sh\ncase \"$(cat \"$1\")\" in slow) exec sleep 30 ;; esac\n{MAGICK}"),
    );
    let slow = f.root.join("SLOW.heic");
    std::fs::write(&slow, "photo").unwrap();
    let started = std::time::SystemTime::now();
    let decoding = spawn_with(
        &f,
        &["handle", slow.to_str().unwrap()],
        &[("OMDROP_PREVIEW_TIMEOUT", "2")],
    );
    let out = finish_within(decoding, std::time::Duration::from_secs(30));
    assert!(out.status.success());
    let (_, image) = toasts(&f)
        .into_iter()
        .find(|t| t.0 == "SLOW.heic")
        .expect("no toast for the slow photo");
    let image = image.expect("the slow photo's toast lost its preview");
    assert_eq!(std::fs::read(&image).unwrap(), b"slow");
    let dated = std::fs::metadata(&image).unwrap().modified().unwrap();
    assert!(
        dated.duration_since(started).unwrap() >= std::time::Duration::from_secs(2),
        "dated by its decode, not by its timed-out shrink"
    );
}

#[test]
fn a_name_that_looks_like_an_option_is_not_one_to_the_notification() {
    // omarchy-notification-send has no `--`; the sender chose this name.
    let f = preview_fixture();
    arrive(&f, "--app-name=X.jpg", &[]);
    arrive(&f, "-t.jpg", &[]);
    arrive(&f, "a-b.jpg", &[]);
    let titles: Vec<String> = toasts(&f).into_iter().map(|t| t.0).collect();
    assert_eq!(titles, ["./--app-name=X.jpg", "./-t.jpg", "a-b.jpg"]);
}

#[test]
fn a_preview_left_behind_by_a_killed_decode_is_cleaned_up() {
    let f = preview_fixture();
    std::fs::create_dir_all(previews(&f)).unwrap();
    let stale = previews(&f).join("working.Old456.jpg");
    let fresh = previews(&f).join("working.New789.jpg");
    std::fs::write(&stale, "half").unwrap();
    std::fs::write(&fresh, "half").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(600))
        .unwrap();
    arrive(&f, "IMG_9.heic", &[]);
    assert!(!stale.exists());
    assert!(fresh.exists(), "a decode still in progress lost its file");
}

#[test]
fn a_heic_toast_still_appears_when_the_conversion_fails() {
    let f = preview_fixture();
    // A multi-image file's outputs beside the target, then a failure.
    write_exec(
        &f.root.join("bin/heif-convert"),
        "#!/bin/sh\nprintf x > \"${4%.jpg}-1.jpg\"\nexit 1\n",
    );
    arrive(&f, "IMG_2.heic", &[]);
    let toasts = toasts(&f);
    assert_eq!(toasts.len(), 1);
    assert_eq!(toasts[0].1, None);
    assert_eq!(previews_left(&f), Vec::<PathBuf>::new());
}

#[test]
fn a_conversion_that_hangs_is_cut_off_with_everything_it_started() {
    // Only the preview's decode hangs. The clipboard's own HEIC-to-JPEG
    // decode (#62) has a fixed 10 s limit of its own, which this test does
    // not measure, so it fails at once.
    let f = preview_fixture();
    let pid_file = f.root.join("sleeper");
    write_exec(
        &f.root.join("bin/heif-convert"),
        &format!(
            "#!/bin/sh\ncase \"$4\" in */omdrop/previews/*) sleep 30 & echo $! > '{}'; wait ;; esac\nexit 1\n",
            pid_file.display()
        ),
    );
    let start = std::time::Instant::now();
    arrive(&f, "IMG_3.heic", &[("OMDROP_PREVIEW_TIMEOUT", "1")]);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
    let toasts = toasts(&f);
    assert_eq!(toasts.len(), 1);
    assert_eq!(toasts[0].1, None);
    assert_eq!(previews_left(&f), Vec::<PathBuf>::new());
    // The decoder's own child went with it.
    let pid = std::fs::read_to_string(&pid_file).unwrap();
    let stat = format!("/proc/{}/stat", pid.trim());
    let gone = (0..20).any(|_| {
        let state = std::fs::read_to_string(&stat).unwrap_or_default();
        let dead = state
            .rsplit_once(") ")
            .is_none_or(|(_, rest)| rest.starts_with('Z'));
        if !dead {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        dead
    });
    assert!(gone, "the decoder's child outlived the cut-off");
}

#[test]
fn a_jpeg_toast_uses_the_file_itself() {
    let f = preview_fixture();
    let photo = arrive(&f, "photo.jpg", &[]);
    assert_eq!(last_image(&f), Some(photo));
    let ev = std::fs::read_to_string(&f.capture).unwrap();
    assert!(!ev.contains("heif-convert"), "{ev}");
}

#[test]
fn the_notification_outlives_the_watcher_too() {
    // `handle` decodes a HEIC preview before it notifies. Inside the
    // watcher's cgroup, the close that follows a one-file window killed it,
    // and the photo arrived with no notification at all.
    let f = Fixture::new();
    let file = arrival(&f, "arrived.jpg");
    let journal = format!("{TS}upload ABC: stored arrived.jpg");
    let (out, ev) = f.run(&["watch", "--once"], &[("JOURNAL", &journal)]);
    assert!(out.status.success());
    let unit = format!(
        "systemd-run --user --quiet --collect -p MemoryMax=512M {} handle {}",
        f.omdrop.display(),
        file.display()
    );
    assert!(ev.lines().any(|l| l == unit), "{ev}");
    assert!(!ev.contains("omarchy-notification-send"), "{ev}");
}

#[test]
fn without_systemd_run_the_close_waits_for_the_notification() {
    // handle then runs inside the watcher, and the close would kill it.
    let f = Fixture::new();
    write_exec(
        &f.root.join("bin/systemd-run"),
        "#!/bin/sh\nprintf 'systemd-run %s\\n' \"$*\" >> \"$CAPTURE\"\ncase \"$*\" in *\" handle \"*) exit 1 ;; esac\nexit 0\n",
    );
    // The toast takes a moment, so a close that does not wait for it is
    // logged first.
    write_exec(
        &f.root.join("bin/omarchy-notification-send"),
        "#!/bin/sh\nsleep 1\nprintf 'omarchy-notification-send %s\\n' \"$*\" >> \"$CAPTURE\"\n",
    );
    arrival(&f, "arrived.jpg");
    let journal = format!("{TS}upload ABC: stored arrived.jpg");
    let (out, ev) = f.run(&["watch", "--once"], &[("JOURNAL", &journal)]);
    assert!(out.status.success());
    assert!(
        first(&ev, "omarchy-notification-send") < first(&ev, " off --force"),
        "{ev}"
    );
}

// ------------------------------------------------------------ radio backends
//
// The plugin's tests/test_radio_backend.py: a helper may answer `probe
// --json` (docs/radio-backend.md); when it does, the hardware and install
// checks are the backend's, so a machine without Apple's Broadcom Wi-Fi is
// not refused out of hand. A helper that does not answer gets the Broadcom
// checks exactly as before.

const BROADCOM_SAYS: &str = "no Apple Broadcom Wi-Fi";

/// The plugin tests' `helper()`: an omdrop-discoverable that answers probe
/// with PROBE, or, given `None`, behaves like omdrop-awdl's: usage and exit
/// 2 for a subcommand it does not know.
fn backend_helper(probe: Option<serde_json::Value>) -> String {
    match probe {
        None => "#!/bin/sh\necho \"usage: omdrop-discoverable start|stop|status\" >&2\nexit 2\n"
            .to_string(),
        Some(p) => format!("#!/bin/sh\n[ \"$1\" = probe ] || exit 2\ncat <<'EOF'\n{p}\nEOF\n"),
    }
}

/// A helper whose probe never answers. The child sleep keeps stdout open
/// after the shell is killed, which is what a hung helper usually looks like.
const HUNG: &str = "#!/bin/sh\n[ \"$1\" = probe ] || exit 2\nsleep 30\necho \"{}\"\n";

fn owl(missing: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "backend": "owl", "version": "0.1.0", "hardware": true, "contract": "0.7.0",
        "missing": missing,
    })
}

struct Radio {
    f: Fixture,
    env: Vec<(String, String)>,
}

impl Radio {
    /// A machine with no PCI network hardware at all: not a Mac. The
    /// receiver's service is installed, nothing is active (ufw included),
    /// no driver package is installed, and the install terminal only shows
    /// what it was given.
    fn new() -> Self {
        let f = Fixture::new();
        let sys = f.root.join("sys");
        std::fs::create_dir_all(sys.join("bus/pci/devices")).unwrap();
        write_exec(
            &f.root.join("bin/systemctl"),
            "#!/bin/sh\ncase \"$*\" in *is-active*) exit 3 ;; esac\nexit 0\n",
        );
        write_exec(&f.root.join("bin/pacman"), "#!/bin/sh\nexit 1\n");
        write_exec(
            &f.root
                .join("bin/omarchy-launch-floating-terminal-with-presentation"),
            "#!/bin/sh\nprintf '%s\\n' \"$1\"\n",
        );
        // UFW's own files are the test's: enforcing, dropping incoming
        // traffic by default, and no rules file, so whether the rule is there
        // can't be told until a test writes one.
        let etc = f.root.join("etc");
        std::fs::create_dir_all(etc.join("ufw")).unwrap();
        std::fs::create_dir_all(etc.join("default")).unwrap();
        std::fs::write(etc.join("ufw/ufw.conf"), "ENABLED=yes\nLOGLEVEL=low\n").unwrap();
        std::fs::write(
            etc.join("default/ufw"),
            "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n",
        )
        .unwrap();
        let env = vec![
            ("OMDROP_SYSFS".to_string(), sys.display().to_string()),
            ("OMDROP_UFW_ETC".to_string(), etc.display().to_string()),
        ];
        Self { f, env }
    }

    fn helper(&self, body: &str) {
        write_exec(&self.f.helper, body);
    }

    fn set(&mut self, k: &str, v: &str) {
        self.env.push((k.to_string(), v.to_string()));
    }

    /// A libarchive without the API the receiver calls, ahead of the real
    /// one, is what "not installed" looks like to the Python receiver's check.
    fn without_receiver_library(&mut self) {
        let fake = self.f.root.join("py/libarchive");
        std::fs::create_dir_all(&fake).unwrap();
        std::fs::write(fake.join("__init__.py"), "").unwrap();
        let py = self.f.root.join("py").display().to_string();
        self.set("PYTHONPATH", &py);
    }

    fn run(&self, args: &[&str]) -> Output {
        let env: Vec<(&str, &str)> = self
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        self.f.run(args, &env).0
    }

    fn doctor(&self) -> serde_json::Value {
        let out = self.run(&["doctor", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn ids(&self) -> Vec<String> {
        self.doctor()["missing"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap().to_string())
            .collect()
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// What the Python receiver's library check sees on this machine.
fn receiver_libs_here() -> bool {
    Command::new("/usr/bin/python3")
        .args([
            "-c",
            "from libarchive import stream_reader; import ctypes; ctypes.CDLL(\"libkeyutils.so.1\")",
        ])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[test]
fn a_probing_backend_owns_the_hardware_check() {
    let r = Radio::new();
    r.helper(&backend_helper(Some(owl(serde_json::json!([
        {"id": "radio", "say": "Wi-Fi is not connected."}
    ])))));
    let missing = r.doctor()["missing"].clone();
    assert_eq!(
        missing[0],
        serde_json::json!({"id": "radio", "say": "Wi-Fi is not connected."})
    );
    assert!(!missing.to_string().contains(BROADCOM_SAYS), "{missing}");
}

#[test]
fn a_ready_backend_leaves_only_the_plugins_own_findings() {
    let r = Radio::new();
    r.helper(&backend_helper(Some(owl(serde_json::json!([])))));
    let doctor = r.doctor();
    let ids: Vec<&str> = doctor["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(ids.iter().all(|i| *i == "library"), "{doctor}");
    if receiver_libs_here() {
        assert_eq!(
            doctor,
            serde_json::json!({"ready": true, "missing": [], "offers": []})
        );
        let out = r.run(&["doctor"]);
        assert!(
            text(&out.stdout).starts_with("Ready to receive.\n"),
            "{}",
            text(&out.stdout)
        );
    }
}

/// The plugin carries omdrop-core 0.2.0-1; pacman reports `installed`.
fn with_core(r: &Radio, installed: &str) {
    let core = r.f.root.join("plugins/netmojo.omdrop/core");
    std::fs::create_dir_all(&core).unwrap();
    std::fs::write(
        core.join("PKGBUILD"),
        "pkgname=omdrop-core\npkgver=0.2.0\npkgrel=1\n",
    )
    .unwrap();
    write_exec(
        &r.f.root.join("bin/pacman"),
        &format!(
            "#!/bin/sh\n[ \"$1 $2\" = '-Q omdrop-core' ] || exit 1\necho 'omdrop-core {installed}'\n"
        ),
    );
}

fn awdl() -> serde_json::Value {
    serde_json::json!({
        "backend": "awdl", "version": "0.10.0", "hardware": true, "contract": "0.7.0",
        "missing": [],
    })
}

#[test]
fn an_installed_core_older_than_the_plugins_is_offered_an_update() {
    let mut owl_hooks = owl(serde_json::json!([]));
    owl_hooks["hooks"] = serde_json::json!(1);
    let kait2en = serde_json::json!({
        "backend": "kait2en", "version": "0.1.0", "hooks": 1, "hardware": true, "missing": [],
    });
    for backend in [awdl(), owl_hooks, kait2en] {
        let r = Radio::new();
        r.helper(&backend_helper(Some(backend.clone())));
        with_core(&r, "0.1.0-1");
        let doctor = r.doctor();
        let offers = doctor["offers"].as_array().unwrap();
        assert_eq!(offers.len(), 1, "{backend} {doctor}");
        assert_eq!(offers[0]["id"], "core");
        let say = offers[0]["say"].as_str().unwrap();
        assert!(
            say.contains("0.1.0-1")
                && say.contains("0.2.0-1")
                && say.contains("omdrop install-core"),
            "{say}"
        );
        assert!(!r.ids().contains(&"core".to_string()), "{doctor}");
        let out = text(&r.run(&["doctor"]).stdout);
        assert!(out.contains("\nTo do:\n  - omdrop-core 0.1.0-1"), "{out}");
    }
}

#[test]
fn a_current_core_or_hardware_the_backend_cannot_drive_is_offered_nothing() {
    let mut awdl_no_hardware = awdl();
    awdl_no_hardware["hardware"] = serde_json::json!(false);
    let mut owl_no_hardware = owl(serde_json::json!([]));
    owl_no_hardware["hardware"] = serde_json::json!(false);
    let mut other = awdl();
    other["backend"] = serde_json::json!("bcm4360");
    for (backend, installed) in [
        (awdl(), "0.2.0-1"),
        (owl(serde_json::json!([])), "0.2.0-1"),
        (awdl_no_hardware, "0.1.0-1"),
        (owl_no_hardware, "0.1.0-1"),
        (other, "0.1.0-1"),
    ] {
        let r = Radio::new();
        r.helper(&backend_helper(Some(backend.clone())));
        with_core(&r, installed);
        assert_eq!(
            r.doctor()["offers"],
            serde_json::json!([]),
            "{backend} {installed}"
        );
    }
}

/// One installer: core hands `install-core` to the plugin's own bin/omdrop,
/// run as the Python version so it does not hand straight back.
#[test]
fn install_core_runs_the_plugins_installer() {
    let tmp = tempfile::tempdir().unwrap();
    let plugin = tmp.path().join("config/omarchy/plugins/netmojo.omdrop");
    std::fs::create_dir_all(plugin.join("bin")).unwrap();
    std::fs::write(plugin.join("manifest.json"), r#"{"version": "9.9.9"}"#).unwrap();
    let record = tmp.path().join("ran");
    write_exec(
        &plugin.join("bin/omdrop"),
        &format!(
            "#!/bin/sh\necho \"$* $OMDROP_IMPLEMENTATION\" > '{}'\nexit 7\n",
            record.display()
        ),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_omdrop"))
        .arg("install-core")
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(&record).unwrap(),
        "install-core python\n"
    );

    let out = Command::new(env!("CARGO_BIN_EXE_omdrop"))
        .args(["install", "--local-build"])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", tmp.path())
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(&record).unwrap(),
        "install-core --local-build python\n"
    );
}

#[test]
fn hardware_the_backend_cannot_drive_is_reported_alone() {
    let mut r = Radio::new();
    r.helper(&backend_helper(Some(serde_json::json!({
        "backend": "owl", "version": "0.1.0", "hardware": false,
        "missing": [{"id": "hardware", "say": "No supported Wi-Fi card."},
                    {"id": "radio", "say": "never shown"}]
    }))));
    r.without_receiver_library();
    assert_eq!(
        r.doctor()["missing"],
        serde_json::json!([{"id": "hardware", "say": "No supported Wi-Fi card."}])
    );
    // One that names no hardware item gets the plugin's sentence for it.
    r.helper(&backend_helper(Some(
        serde_json::json!({"backend": "owl", "hardware": false}),
    )));
    assert_eq!(
        r.doctor()["missing"],
        serde_json::json!([{"id": "hardware", "say": "This computer's Wi-Fi is not one the installed radio backend (owl) can drive."}])
    );
}

#[test]
fn a_helper_without_probe_gets_the_broadcom_checks() {
    let r = Radio::new();
    r.helper(&backend_helper(None));
    let doctor = r.doctor();
    assert_eq!(r.ids(), ["hardware"]);
    assert_eq!(
        doctor["missing"][0]["say"],
        "This computer has no Apple Broadcom Wi-Fi, which Omdrop's own driver needs: it runs only on Apple Silicon Macs, not in a virtual machine. Other Wi-Fi cards need a different radio backend (docs/radio-backend.md)."
    );
    // On a Mac the hardware item goes and the driver's own checks remain.
    on_a_mac(&r);
    let ids = r.ids();
    assert!(
        ids.iter()
            .all(|i| ["library", "radio", "service"].contains(&i.as_str())),
        "{ids:?}"
    );
}

#[test]
fn an_answer_without_a_backend_name_is_not_a_probe() {
    let r = Radio::new();
    for probe in [
        serde_json::json!({"visible": true}),
        serde_json::json!({"backend": "  "}),
        serde_json::json!(["owl"]),
    ] {
        r.helper(&backend_helper(Some(probe.clone())));
        let doctor = r.doctor();
        assert!(
            doctor["missing"][0]["say"]
                .as_str()
                .unwrap()
                .contains(BROADCOM_SAYS),
            "{probe}: {doctor}"
        );
    }
    // Nor is a probe that fails, whatever it printed.
    r.helper("#!/bin/sh\necho '{\"backend\": \"owl\"}'\nexit 1\n");
    assert_eq!(r.ids(), ["hardware"]);
}

#[test]
fn a_backend_below_the_minimum_contract_is_a_blocker_that_names_it() {
    let r = Radio::new();
    for contract in [Some("0.1.0"), None] {
        let mut probe = owl(serde_json::json!([]));
        match contract {
            Some(c) => probe["contract"] = c.into(),
            None => {
                probe.as_object_mut().unwrap().remove("contract");
            }
        }
        r.helper(&backend_helper(Some(probe)));
        let first = r.doctor()["missing"][0].clone();
        assert_eq!(first["id"], "backend", "{contract:?}");
        assert_eq!(
            first["say"],
            format!(
                "The installed radio backend (owl) follows helper contract {}, older than the 0.7.0 this version of Omdrop needs. Update its package.",
                contract.unwrap_or("none")
            )
        );
    }
}

#[test]
fn a_backend_cannot_claim_the_ids_the_panel_acts_on() {
    let r = Radio::new();
    let mut probe = owl(serde_json::json!([
        {"id": "driver", "say": "The OWL daemon\n  is missing."},
        {"id": "radio", "say": "Wi-Fi is not connected."},
        {"id": "", "say": "no id"},
        {"id": "x"},
        "not an item"
    ]));
    probe["contract"] = "0.8.1".into();
    r.helper(&backend_helper(Some(probe)));
    let doctor = r.doctor();
    let ids = r.ids();
    assert_eq!(ids[..2], ["backend-driver", "radio"], "{doctor}");
    assert!(!ids.contains(&"driver".to_string()), "{ids:?}");
    assert!(ids[2..].iter().all(|i| i == "library"), "{ids:?}");
    assert_eq!(doctor["missing"][0]["say"], "The OWL daemon is missing.");
}

#[test]
fn a_probe_that_hangs_is_the_backends_problem_not_a_missing_mac() {
    let mut r = Radio::new();
    r.helper(HUNG);
    r.set("OMDROP_PROBE_TIMEOUT", "1");
    let start = std::time::Instant::now();
    let missing = r.doctor()["missing"].clone();
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(missing[0]["id"], "backend");
    let say = missing[0]["say"].as_str().unwrap();
    assert!(
        say.starts_with("The radio backend did not answer when asked what it needs (")
            && say.ends_with(
                "omdrop-discoverable probe, 1 seconds). Reinstalling or updating its package may help."
            ),
        "{say}"
    );
    assert!(!missing.to_string().contains(BROADCOM_SAYS), "{missing}");
}

#[test]
fn a_probe_that_hangs_offers_no_install_button() {
    // install-driver refuses for a backend that does not answer, so the
    // library item, which brings up the panel's button, stays out.
    let mut r = Radio::new();
    r.helper("#!/bin/sh\n[ \"$1\" = probe ] || exit 2\nsleep 30\n");
    r.set("OMDROP_PROBE_TIMEOUT", "1");
    r.without_receiver_library();
    assert_eq!(r.ids(), ["backend"]);
}

#[test]
fn install_with_a_probing_backend_never_builds_the_broadcom_driver() {
    let mut r = Radio::new();
    r.helper(&backend_helper(Some(owl(serde_json::json!([])))));
    r.without_receiver_library();
    let out = r.run(&["install-driver"]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
    assert!(
        stdout.starts_with("Opening a terminal to install what the receiver needs.\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("pacman -S --needed --asdeps python-libarchive-c keyutils"),
        "{stdout}"
    );
    for broadcom in ["brcmfmac-awdl-dkms", "makepkg", "omdrop-awdl"] {
        assert!(!stdout.contains(broadcom), "{broadcom}: {stdout}");
    }
}

#[test]
fn install_with_a_probing_backend_and_nothing_missing_does_nothing() {
    let r = Radio::new();
    r.helper(&backend_helper(Some(owl(serde_json::json!([])))));
    let out = r.run(&["install-driver"]);
    if !receiver_libs_here() {
        eprintln!("this machine lacks the receiver's packages; covered above");
        return;
    }
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        text(&out.stdout),
        "The receiver's packages are installed and the radio comes from owl 0.1.0. Nothing to do.\n"
    );
}

#[test]
fn install_for_a_backend_below_the_contract_still_installs_the_receiver() {
    let mut r = Radio::new();
    let mut probe = owl(serde_json::json!([]));
    probe["contract"] = "0.6.0".into();
    r.helper(&backend_helper(Some(probe)));
    r.without_receiver_library();
    let out = r.run(&["install-driver"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        text(&out.stderr),
        "The installed radio backend (owl) follows helper contract 0.6.0, older than the 0.7.0 this version of Omdrop needs. Update its package.\n"
    );
    assert!(text(&out.stdout).contains("--asdeps python-libarchive-c keyutils"));
}

#[test]
fn install_refuses_when_the_probe_hangs() {
    let mut r = Radio::new();
    r.helper("#!/bin/sh\n[ \"$1\" = probe ] || exit 2\nsleep 30\n");
    r.set("OMDROP_PROBE_TIMEOUT", "1");
    let out = r.run(&["install-driver"]);
    assert_ne!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr).contains("did not answer"),
        "{}",
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    for broadcom in ["brcmfmac-awdl-dkms", "makepkg", "omdrop-awdl"] {
        assert!(!stdout.contains(broadcom), "{broadcom}: {stdout}");
    }
}

#[test]
fn an_intel_mac_is_pointed_at_the_backend_for_its_chip() {
    for (device, backend) in [("0x43a0", "omdrop-bcm4360"), ("0x43ba", "omdrop-owl")] {
        let r = Radio::new();
        r.helper(&backend_helper(None));
        on_an_intel_mac(&r, device);
        let doctor = r.doctor();
        assert_eq!(r.ids(), ["hardware"], "{device}");
        let say = doctor["missing"][0]["say"].as_str().unwrap();
        assert!(say.contains(backend), "{device}: {say}");
        assert!(say.contains("Apple Silicon"), "{device}: {say}");
    }
}

#[test]
fn install_on_an_intel_mac_builds_nothing() {
    let r = Radio::new();
    r.helper(&backend_helper(None));
    on_an_intel_mac(&r, "0x43ba");
    let out = r.run(&["install-driver"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("omdrop-owl"),
        "{}",
        text(&out.stderr)
    );
    let stdout = text(&out.stdout);
    for broadcom in ["brcmfmac-awdl-dkms", "makepkg", "omdrop-awdl"] {
        assert!(!stdout.contains(broadcom), "{broadcom}: {stdout}");
    }
}

#[test]
fn install_without_a_probe_still_refuses_a_machine_with_no_broadcom() {
    let r = Radio::new();
    r.helper(&backend_helper(None));
    let out = r.run(&["install-driver"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains(BROADCOM_SAYS),
        "{}",
        text(&out.stderr)
    );
}

// omdrop-awdl 0.10.0 answers probe through its hooks as backend `awdl`, but
// it is still the Broadcom driver install-driver builds: its version is
// checked against the pin, and install-driver updates it.

/// pacman with brcmfmac-awdl-dkms at `installed`, or without it, and no
/// repository that carries it.
fn with_driver(r: &Radio, installed: Option<&str>) {
    let answer = match installed {
        Some(v) => format!("echo 'brcmfmac-awdl-dkms {v}'"),
        None => "exit 1".to_string(),
    };
    write_exec(
        &r.f.root.join("bin/pacman"),
        &format!("#!/bin/sh\n[ \"$1 $2\" = '-Q brcmfmac-awdl-dkms' ] || exit 1\n{answer}\n"),
    );
}

fn awdl_hooks(missing: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "backend": "awdl", "version": "0.10.0", "contract": "0.10.0", "hooks": 1,
        "hardware": true, "missing": missing,
    })
}

const AWDL_RADIO: &str = "AirDrop's Wi-Fi driver is not loaded. Restart to load it.";

#[test]
fn awdl_with_an_outdated_driver_offers_install_driver_which_builds_it() {
    let r = Radio::new();
    r.helper(&backend_helper(Some(awdl_hooks(serde_json::json!([
        {"id": "radio", "say": AWDL_RADIO}
    ])))));
    with_driver(&r, Some("0.9.0-1"));
    let doctor = r.doctor();
    assert_eq!(
        doctor["missing"].as_array().unwrap()[..2],
        [
            serde_json::json!({"id": "driver", "say": "The Wi-Fi driver is older than the 0.11.0 this version of Omdrop needs (installed: 0.9.0-1). Update it with: omdrop install-driver"}),
            serde_json::json!({"id": "radio", "say": AWDL_RADIO}),
        ],
        "{doctor}"
    );
    assert!(!doctor.to_string().contains(BROADCOM_SAYS), "{doctor}");

    let out = r.run(&["install-driver"]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
    assert!(
        stdout.starts_with("Opening a terminal to install the driver.\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("omdrop-awdl.git") && stdout.contains("&& makepkg"),
        "{stdout}"
    );

    // A driver pacman does not know is no newer.
    with_driver(&r, None);
    assert_eq!(
        r.doctor()["missing"][0]["say"],
        "The Wi-Fi driver is older than the 0.11.0 this version of Omdrop needs (installed: none). Update it with: omdrop install-driver"
    );
}

#[test]
fn awdl_on_a_native_kernel_calls_the_update_helpers_not_a_driver() {
    let r = Radio::new();
    let mut hooks = awdl_hooks(serde_json::json!([]));
    hooks["module"] = "kernel".into();
    r.helper(&backend_helper(Some(hooks)));
    with_driver(&r, Some("0.10.9-1"));
    assert_eq!(
        r.doctor()["missing"][0],
        serde_json::json!({"id": "driver", "say": "AirDrop's helpers (omdrop-awdl 0.10.9-1) are older than the 0.11.0 this version of Omdrop needs. This kernel's own Wi-Fi driver does AirDrop, so updating them builds no driver. Update them with: omdrop install-driver"}),
    );
    let out = r.run(&["install-driver"]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
    assert!(
        stdout.starts_with("Opening a terminal to install AirDrop's helpers.\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("patched"), "{stdout}");

    // A DKMS kernel, or a backend too old to say, keeps the driver wording.
    for module in [Some("dkms"), Some("unknown"), None] {
        let mut hooks = awdl_hooks(serde_json::json!([]));
        if let Some(m) = module {
            hooks["module"] = m.into();
        }
        r.helper(&backend_helper(Some(hooks)));
        let say = r.doctor()["missing"][0]["say"].to_string();
        assert!(
            say.contains("The Wi-Fi driver is older"),
            "{module:?}: {say}"
        );
    }
}

#[test]
fn awdl_with_a_current_driver_has_nothing_to_install() {
    let mut r = Radio::new();
    r.helper(&backend_helper(Some(awdl_hooks(serde_json::json!([])))));
    with_driver(&r, Some("0.11.0-1"));
    assert!(!r.ids().contains(&"driver".to_string()), "{}", r.doctor());
    let out = r.run(&["install-driver"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    if receiver_libs_here() {
        assert_eq!(
            text(&out.stdout),
            "The driver and the Python library the receiver needs are both installed and current. Nothing to do.\n"
        );
    }
    // Missing receiver packages are installed without rebuilding the driver,
    // and the wording says so on a DKMS or a native kernel alike.
    r.without_receiver_library();
    for module in [None, Some("kernel")] {
        let mut hooks = awdl_hooks(serde_json::json!([]));
        if let Some(m) = module {
            hooks["module"] = m.into();
        }
        r.helper(&backend_helper(Some(hooks)));
        let out = r.run(&["install-driver"]);
        let stdout = text(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
        assert!(
            stdout.starts_with("Opening a terminal to install what the receiver needs.\n")
                && stdout.contains("pacman -S --needed --asdeps python-libarchive-c keyutils"),
            "{module:?}: {stdout}"
        );
        for driver in ["brcmfmac-awdl-dkms", "makepkg", "omdrop-awdl", "patched"] {
            assert!(!stdout.contains(driver), "{module:?} {driver}: {stdout}");
        }
    }
}

/// pacman with brcmfmac-awdl-dkms 0.9.0-1 installed and its sync databases
/// offering `offered`. Outside the C locale it answers in Spanish, as a
/// translated pacman does.
fn with_repo_driver(r: &Radio, offered: &str) {
    write_exec(
        &r.f.root.join("bin/pacman"),
        &format!(
            "#!/bin/sh\ncase \"$1 $2\" in\n  '-Q brcmfmac-awdl-dkms') echo 'brcmfmac-awdl-dkms 0.9.0-1' ;;\n  '-Si brcmfmac-awdl-dkms') key=Versión; [ \"$LC_ALL\" = C ] && key=Version\n    printf 'Repository      : omarchy\\nName            : brcmfmac-awdl-dkms\\n%s         : {offered}\\nDescription     : x: y\\n\\nRepository      : extra\\nName            : brcmfmac-awdl-dkms\\n%s         : 0.0.1-1\\n' \"$key\" \"$key\" ;;\n  *) exit 1 ;;\nesac\n"
        ),
    );
}

#[test]
fn a_repository_driver_older_than_the_pin_is_not_installed() {
    // The sync databases are read as they are on disk, never refreshed, so
    // they can offer a driver older than this version needs.
    let r = Radio::new();
    r.helper(&backend_helper(Some(awdl_hooks(serde_json::json!([])))));
    for (offered, from_repo) in [
        ("0.10.9-1", false),
        ("0.11.0rc1-1", false),
        ("0.11.0-1", true),
        ("0.11.1-1", true),
        ("1:0.1.0-1", true),
    ] {
        with_repo_driver(&r, offered);
        let out = r.run(&["install-driver"]);
        let stdout = text(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
        assert_eq!(
            stdout.contains("sudo pacman -S --needed --noconfirm brcmfmac-awdl-dkms"),
            from_repo,
            "{offered}: {stdout}"
        );
        assert_eq!(
            stdout.contains("omdrop-awdl.git") && stdout.contains("&& makepkg"),
            !from_repo,
            "{offered}: {stdout}"
        );
    }
}

#[test]
fn awdl_on_hardware_it_cannot_drive_is_refused_alone() {
    let mut r = Radio::new();
    let mut probe = awdl_hooks(serde_json::json!([
        {"id": "hardware", "say": "This computer has no Apple Broadcom Wi-Fi."},
        {"id": "radio", "say": AWDL_RADIO}
    ]));
    probe["hardware"] = false.into();
    r.helper(&backend_helper(Some(probe)));
    with_driver(&r, Some("0.9.0-1"));
    r.without_receiver_library();
    assert_eq!(
        r.doctor()["missing"],
        serde_json::json!([{"id": "hardware", "say": "This computer has no Apple Broadcom Wi-Fi."}])
    );
    let out = r.run(&["install-driver"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "This computer has no Apple Broadcom Wi-Fi.\n"
    );
    assert_eq!(text(&out.stdout), "");
}

/// UFW installed and its service active.
fn with_ufw_active(r: &Radio) {
    write_exec(&r.f.root.join("bin/ufw"), "#!/bin/sh\nexit 0\n");
    write_exec(&r.f.root.join("bin/systemctl"), "#!/bin/sh\nexit 0\n");
}

/// Apple's Broadcom Wi-Fi on PCI, on an Apple Silicon device tree.
fn on_a_mac(r: &Radio) {
    let dev = r.f.root.join("sys/bus/pci/devices/0000:01:00.0");
    std::fs::create_dir_all(&dev).unwrap();
    std::fs::write(dev.join("vendor"), "0x14e4\n").unwrap();
    std::fs::write(dev.join("class"), "0x028000\n").unwrap();
    let dt = r.f.root.join("sys/firmware/devicetree/base");
    std::fs::create_dir_all(&dt).unwrap();
    std::fs::write(
        dt.join("compatible"),
        b"apple,j293\0apple,t8103\0apple,arm-platform\0",
    )
    .unwrap();
}

/// Broadcom Wi-Fi on PCI, but no Apple Silicon device tree: an Intel
/// MacBook, where omdrop-awdl's package does not even build.
fn on_an_intel_mac(r: &Radio, device: &str) {
    let dev = r.f.root.join("sys/bus/pci/devices/0000:03:00.0");
    std::fs::create_dir_all(&dev).unwrap();
    std::fs::write(dev.join("vendor"), "0x14e4\n").unwrap();
    std::fs::write(dev.join("device"), format!("{device}\n")).unwrap();
    std::fs::write(dev.join("class"), "0x028000\n").unwrap();
}

/// With the driver current, install-driver still adds the firewall rule
/// while UFW is active, and builds nothing.
fn assert_installs_only_the_firewall_rule(r: &Radio) {
    let out = r.run(&["install-driver"]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}{}", text(&out.stderr));
    assert!(stdout.contains(" firewall install"), "{stdout}");
    for driver in ["brcmfmac-awdl-dkms", "makepkg", "omdrop-awdl"] {
        assert!(!stdout.contains(driver), "{driver}: {stdout}");
    }
    assert!(!stdout.contains("Nothing to do"), "{stdout}");
    if receiver_libs_here() {
        assert!(
            stdout.starts_with("Opening a terminal to add the firewall rule the receiver needs.\n"),
            "{stdout}"
        );
        assert!(!stdout.contains("pacman"), "{stdout}");
    }
}

#[test]
fn a_current_awdl_driver_still_gets_the_firewall_rule_while_ufw_is_active() {
    let r = Radio::new();
    r.helper(&backend_helper(Some(awdl_hooks(serde_json::json!([])))));
    with_driver(&r, Some("0.11.0-1"));
    with_ufw_active(&r);
    assert_installs_only_the_firewall_rule(&r);
}

#[test]
fn a_current_driver_without_a_probe_still_gets_the_firewall_rule_while_ufw_is_active() {
    let r = Radio::new();
    r.helper(&backend_helper(None));
    on_a_mac(&r);
    with_driver(&r, Some("0.11.0-1"));
    with_ufw_active(&r);
    assert_installs_only_the_firewall_rule(&r);
}

#[test]
fn a_current_driver_with_ufw_inactive_has_nothing_to_do() {
    if !receiver_libs_here() {
        eprintln!("this machine lacks the receiver's packages; nothing would be current");
        return;
    }
    for probe in [None, Some(awdl_hooks(serde_json::json!([])))] {
        let r = Radio::new();
        r.helper(&backend_helper(probe.clone()));
        on_a_mac(&r);
        with_driver(&r, Some("0.11.0-1"));
        write_exec(&r.f.root.join("bin/ufw"), "#!/bin/sh\nexit 0\n");
        let out = r.run(&["install-driver"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(
            text(&out.stdout),
            "The driver and the Python library the receiver needs are both installed and current. Nothing to do.\n",
            "{probe:?}"
        );
    }
}

/// The receiver's rule as `ufw` writes it into user6.rules, comment and all.
const RECEIVER_TUPLE: &str = "### tuple ### allow tcp 8771 fe80::/10 any fe80::/10 in_awdl0 comment=4f6d64726f702041697244726f70207265636569766572";
const SSH_TUPLE: &str = "### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in";

fn ufw_rules(r: &Radio, tuples: &[&str]) {
    let mut text = String::from("*filter\n");
    for t in tuples {
        text.push_str(t);
        text.push('\n');
    }
    text.push_str("COMMIT\n");
    std::fs::write(r.f.root.join("etc/ufw/user6.rules"), text).unwrap();
}

/// A radio backend with nothing missing, and UFW on: the plugin's own items
/// are all doctor can report.
fn ready_owl_behind_ufw() -> Radio {
    let r = Radio::new();
    r.helper(&backend_helper(Some(owl(serde_json::json!([])))));
    with_ufw_active(&r);
    r
}

#[test]
fn ufw_enforcing_without_the_receivers_rule_is_reported_last() {
    let r = ready_owl_behind_ufw();
    ufw_rules(&r, &[SSH_TUPLE]);
    let doctor = r.doctor();
    let last = doctor["missing"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    assert_eq!(last["id"], "firewall");
    assert!(
        last["say"]
            .as_str()
            .unwrap()
            .contains("Apple devices can find this computer but not connect"),
        "{last}"
    );
}

#[test]
fn the_firewall_is_reported_only_when_ufw_certainly_drops_the_receiver() {
    let rule_there = ready_owl_behind_ufw();
    ufw_rules(&rule_there, &[SSH_TUPLE, RECEIVER_TUPLE]);
    let unreadable = ready_owl_behind_ufw();
    let no_policy = ready_owl_behind_ufw();
    ufw_rules(&no_policy, &[SSH_TUPLE]);
    std::fs::remove_file(no_policy.f.root.join("etc/default/ufw")).unwrap();
    let accepting = ready_owl_behind_ufw();
    ufw_rules(&accepting, &[SSH_TUPLE]);
    std::fs::write(
        accepting.f.root.join("etc/default/ufw"),
        "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n",
    )
    .unwrap();
    let disabled = ready_owl_behind_ufw();
    ufw_rules(&disabled, &[SSH_TUPLE]);
    std::fs::write(disabled.f.root.join("etc/ufw/ufw.conf"), "ENABLED=no\n").unwrap();
    let inactive = Radio::new();
    inactive.helper(&backend_helper(Some(owl(serde_json::json!([])))));
    write_exec(&inactive.f.root.join("bin/ufw"), "#!/bin/sh\nexit 0\n");
    ufw_rules(&inactive, &[SSH_TUPLE]);
    for (name, r) in [
        ("the rule is there", rule_there),
        ("the rules can't be read", unreadable),
        ("the default policy can't be read", no_policy),
        ("incoming traffic is accepted by default", accepting),
        ("ufw is disabled", disabled),
        ("ufw.service is inactive", inactive),
    ] {
        assert!(!r.ids().contains(&"firewall".to_string()), "{name}");
    }
}

#[test]
fn a_broader_rule_that_admits_the_receiver_is_enough() {
    for broader in [
        "### tuple ### allow tcp 8771 ::/0 any ::/0 in",
        "### tuple ### allow any any ::/0 any ::/0 in_awdl0",
        "### tuple ### allow tcp 8000:9000 ::/0 any ::/0 in",
        "### tuple ### allow tcp 80,443,8771 ::/0 any ::/0 in",
        "### tuple ### limit tcp 8771 ::/0 any ::/0 in",
        "### tuple ### allow_log tcp 8771 ::/0 any ::/0 in",
    ] {
        let r = ready_owl_behind_ufw();
        ufw_rules(&r, &[SSH_TUPLE, broader]);
        assert!(!r.ids().contains(&"firewall".to_string()), "{broader}");
    }
}

#[test]
fn a_rule_that_cant_admit_the_receiver_doesnt_count() {
    for other in [
        RECEIVER_TUPLE.replace(" 8771 ", " 87710 "),
        RECEIVER_TUPLE.replace(" 8771 ", " 8772:9000 "),
        RECEIVER_TUPLE.replace("in_awdl0", "in_awdl01"),
        RECEIVER_TUPLE.replace("in_awdl0", "out_awdl0"),
        RECEIVER_TUPLE.replace(" tcp ", " udp "),
        RECEIVER_TUPLE.replace("allow", "deny"),
    ] {
        let r = ready_owl_behind_ufw();
        ufw_rules(&r, &[&other]);
        assert!(r.ids().contains(&"firewall".to_string()), "{other}");
    }
}

#[test]
fn install_adds_the_rule_unless_it_is_known_to_be_there() {
    for (rules, adds) in [
        (Some(&[SSH_TUPLE][..]), true),
        (None, true),
        (Some(&[SSH_TUPLE, RECEIVER_TUPLE][..]), false),
    ] {
        let r = ready_owl_behind_ufw();
        if let Some(rules) = rules {
            ufw_rules(&r, rules);
        }
        let out = r.run(&["install-driver"]);
        let stdout = text(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(
            stdout.contains(" firewall install"),
            adds,
            "{rules:?}: {stdout}"
        );
    }
}

#[test]
fn a_current_driver_with_the_rule_in_place_has_nothing_to_do() {
    if !receiver_libs_here() {
        eprintln!("this machine lacks the receiver's packages; nothing would be current");
        return;
    }
    for probe in [None, Some(awdl_hooks(serde_json::json!([])))] {
        let r = Radio::new();
        r.helper(&backend_helper(probe.clone()));
        on_a_mac(&r);
        with_driver(&r, Some("0.11.0-1"));
        with_ufw_active(&r);
        ufw_rules(&r, &[SSH_TUPLE, RECEIVER_TUPLE]);
        let out = r.run(&["install-driver"]);
        assert_eq!(
            text(&out.stdout),
            "The driver and the Python library the receiver needs are both installed and current. Nothing to do.\n",
            "{probe:?}"
        );
    }
}

/// The identity commands log what reached them.
fn logging_identity(f: &Fixture) {
    std::fs::write(
        f.root.join("plugins/netmojo.omdrop/bin/identity.py"),
        "import os, sys\nwith open(os.environ['CAPTURE'], 'a') as f:\n    f.write('identity.py ' + ' '.join(sys.argv[1:]) + '\\n')\n",
    )
    .unwrap();
}

#[test]
fn the_1password_identity_follows_the_backends_contract_not_the_driver_package() {
    let r = Radio::new();
    logging_identity(&r.f);
    // No brcmfmac-awdl-dkms is installed (pacman answers nothing).
    r.helper(&backend_helper(Some(owl(serde_json::json!([])))));
    let out = r.run(&["identity", "1password", "import"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let events = std::fs::read_to_string(&r.f.capture).unwrap();
    assert!(events.contains("identity.py import\n"), "{events}");
    // omdrop-awdl's hooks state their package version as the contract.
    r.helper(&backend_helper(Some(awdl_hooks(serde_json::json!([])))));
    let out = r.run(&["identity", "1password", "import"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    let mut probe = owl(serde_json::json!([]));
    probe["contract"] = "0.6.9".into();
    r.helper(&backend_helper(Some(probe)));
    let out = r.run(&["identity", "1password", "use", "item"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "Keeping the identity in 1Password needs a radio backend that follows contract 0.7.0 or newer (owl follows 0.6.9).\n"
    );
    let events = std::fs::read_to_string(&r.f.capture).unwrap();
    assert!(!events.contains("identity.py use"), "{events}");
}

#[test]
fn without_a_probe_the_1password_identity_still_needs_the_driver_package() {
    let r = Radio::new();
    logging_identity(&r.f);
    r.helper(&backend_helper(None));
    let out = r.run(&["identity", "1password", "import"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        text(&out.stderr),
        "Keeping the identity in 1Password needs driver 0.7.0 or newer (installed: none). Update it with: omdrop install-driver\n"
    );
}

#[test]
fn the_1password_identity_waits_for_a_backend_that_answers() {
    let mut r = Radio::new();
    r.helper(HUNG);
    r.set("OMDROP_PROBE_TIMEOUT", "1");
    let out = r.run(&["identity", "1password", "import"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("did not answer"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_missing_sender_names_the_backend_not_install_driver() {
    let r = Radio::new();
    let mut probe = owl(serde_json::json!([]));
    probe["contract"] = "0.8.1".into();
    r.helper(&backend_helper(Some(probe)));
    let photo = r.f.root.join("photo.jpg");
    std::fs::write(&photo, "x").unwrap();
    let out = r.run(&["send", photo.to_str().unwrap()]);
    assert_ne!(out.status.code(), Some(0));
    assert_eq!(
        text(&out.stderr),
        "The program that sends files is not installed. It comes with the radio backend. Update the package that provides it (owl): omdrop install-driver leaves it alone.\n"
    );

    // omdrop-awdl, with or without its hooks, is what install-driver updates.
    for helper in [None, Some(awdl_hooks(serde_json::json!([])))] {
        r.helper(&backend_helper(helper.clone()));
        let out = r.run(&["send", photo.to_str().unwrap()]);
        assert_eq!(
            text(&out.stderr),
            "The program that sends files is not installed. It comes with the Wi-Fi driver package. Update it with: omdrop install-driver\n",
            "{helper:?}"
        );
    }
}

/// The fixture's plugin, as the omdrop package installs it: under a root that
/// OMDROP_PACKAGE_ROOT names in place of /usr. Omarchy's two plugin commands
/// are stubbed to log their calls.
fn packaged(f: &Fixture) -> (PathBuf, PathBuf) {
    let log = r#"printf '%s\n' "$(basename "$0") $*" >> "$CAPTURE""#;
    for name in ["omarchy-shell", "omarchy-plugin-enable"] {
        // ENABLE_RC makes adding the widget fail.
        write_exec(
            &f.root.join("bin").join(name),
            &format!("#!/bin/sh\n{log}\nexit \"${{ENABLE_RC:-0}}\"\n"),
        );
    }
    let plugin = std::fs::canonicalize(f.root.join("plugins/netmojo.omdrop")).unwrap();
    let target = f.root.join("home/.config/omarchy/plugins/netmojo.omdrop");
    (plugin, target)
}

fn root_env(f: &Fixture) -> String {
    f.root.display().to_string()
}

#[test]
fn setup_links_a_packaged_plugin_into_the_shells_plugins_once() {
    let f = Fixture::new();
    let (plugin, target) = packaged(&f);
    let root = root_env(&f);
    let (out, ev) = f.run(&["setup"], &[("OMDROP_PACKAGE_ROOT", &root)]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(std::fs::read_link(&target).unwrap(), plugin);
    assert!(text(&out.stdout).contains("Added Omdrop to the shell's plugins"));
    assert!(ev.contains("omarchy-shell shell rescanPlugins"), "{ev}");
    assert!(ev.contains("omarchy-plugin-enable netmojo.omdrop"), "{ev}");

    // Already linked: nothing to do, and the widget is not added twice.
    let (out, ev) = f.run(&["setup"], &[("OMDROP_PACKAGE_ROOT", &root)]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(ev.matches("omarchy-plugin-enable").count(), 1, "{ev}");
}

#[test]
fn setup_from_a_checkout_links_nothing() {
    let f = Fixture::new();
    let (_, target) = packaged(&f);
    let (out, _) = f.run(&["setup"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(!target.exists() && std::fs::symlink_metadata(&target).is_err());
}

#[test]
fn a_previous_installation_is_kept_without_a_terminal() {
    // The panel's first `omdrop on` runs setup with no one to ask.
    let f = Fixture::new();
    let (_, target) = packaged(&f);
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("marker"), "git clone").unwrap();
    let (out, ev) = f.run(&["setup"], &[("OMDROP_PACKAGE_ROOT", &root_env(&f))]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        std::fs::read_to_string(target.join("marker")).unwrap(),
        "git clone"
    );
    assert!(
        text(&out.stderr).contains("Run omdrop setup in a terminal to replace it"),
        "{}",
        text(&out.stderr)
    );
    assert!(!ev.contains("omarchy-plugin-enable"), "{ev}");
}

/// `setup` in the terminal script(1) gives it, answering Enter (Yes) to the
/// question about a previous clone at the plugin's link: (stdout, link, the
/// directory the link lives in).
fn agree_to_replace(f: &Fixture, env: &[(&str, &str)]) -> Option<(String, PathBuf, PathBuf)> {
    let Ok(script) = which_script() else {
        eprintln!("skipped: no script(1)");
        return None;
    };
    let (plugin, target) = packaged(f);
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("marker"), "git clone").unwrap();
    std::fs::write(target.join("manifest.json"), r#"{"version": "0.0.1"}"#).unwrap();
    let mut cmd = f.command_as(
        &script,
        &[
            "-qec",
            &format!("{} setup", f.omdrop.display()),
            "/dev/null",
        ],
    );
    cmd.env("OMDROP_PACKAGE_ROOT", root_env(f))
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"\n").unwrap();
    let out = child.wait_with_output().unwrap();
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("Previous Omdrop plugin installation detected at")
            && stdout
                .contains("will replace it with a newer version (0.0.1 → 9.9.9). Continue? (Y/n)"),
        "{stdout}"
    );
    assert_eq!(std::fs::read_link(&target).unwrap(), plugin);
    let dir = target.parent().unwrap().to_path_buf();
    Some((stdout, target, dir))
}

fn asides(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".netmojo.omdrop.replaced-")
        })
        .map(|e| e.path())
        .collect()
}

fn assert_trashed(env: &[(&str, &str)]) {
    let f = Fixture::new();
    let Some((stdout, _, dir)) = agree_to_replace(&f, env) else {
        return;
    };
    assert!(
        stdout.contains(
            "Moved the previous installation to the trash. Restore it from Files if needed."
        ),
        "{stdout}"
    );
    let trashed = f.root.join("home/.local/share/Trash/files/netmojo.omdrop");
    assert_eq!(
        std::fs::read_to_string(trashed.join("marker")).unwrap(),
        "git clone"
    );
    assert!(asides(&dir).is_empty());
}

#[test]
fn a_previous_installation_goes_to_the_trash_when_the_user_agrees() {
    assert_trashed(&[]);
}

#[test]
fn a_copy_the_trash_took_counts_even_when_gio_reports_failure() {
    assert_trashed(&[("GIO_MOVED_RC", "1")]);
}

#[test]
fn a_previous_installation_the_trash_refuses_is_moved_aside() {
    let f = Fixture::new();
    let Some((stdout, _, dir)) = agree_to_replace(&f, &[("GIO_RC", "1")]) else {
        return;
    };
    let aside = asides(&dir);
    assert_eq!(aside.len(), 1, "{stdout}");
    assert!(
        stdout.contains(&format!(
            "Moved the previous installation to {}.",
            aside[0].display()
        )),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(aside[0].join("marker")).unwrap(),
        "git clone"
    );
}

fn which_script() -> Result<PathBuf, ()> {
    ["/usr/bin/script", "/bin/script"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .ok_or(())
}

#[test]
fn end_of_input_keeps_the_previous_installation() {
    // Ctrl-D at the question is No; only an empty line is Yes.
    let Ok(script) = which_script() else {
        eprintln!("skipped: no script(1)");
        return;
    };
    let f = Fixture::new();
    let (_, target) = packaged(&f);
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("marker"), "git clone").unwrap();
    let mut cmd = f.command_as(
        &script,
        &[
            "-qec",
            &format!("{} setup", f.omdrop.display()),
            "/dev/null",
        ],
    );
    cmd.env("OMDROP_PACKAGE_ROOT", root_env(&f))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"\x04").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stdout));
    assert_eq!(
        std::fs::read_to_string(target.join("marker")).unwrap(),
        "git clone"
    );
}

#[test]
fn a_failed_widget_add_is_retried_until_it_works_and_not_after() {
    let f = Fixture::new();
    packaged(&f);
    let root = root_env(&f);
    let (out, _) = f.run(
        &["setup"],
        &[("OMDROP_PACKAGE_ROOT", &root), ("ENABLE_RC", "1")],
    );
    assert!(
        text(&out.stderr).contains("The next omdrop setup tries again"),
        "{}",
        text(&out.stderr)
    );
    f.run(&["setup"], &[("OMDROP_PACKAGE_ROOT", &root)]);
    let (_, ev) = f.run(&["setup"], &[("OMDROP_PACKAGE_ROOT", &root)]);
    // Once when it failed, once when it worked, and never again: a user who
    // removes the widget keeps it removed.
    assert_eq!(ev.matches("omarchy-plugin-enable").count(), 2, "{ev}");
}

#[test]
fn a_packaged_setup_leaves_the_path_link_alone() {
    // /usr/bin/omdrop is the command; a link to an older copy names the path
    // under ~/.config, which the package's link takes over.
    let f = Fixture::new();
    let (_, target) = packaged(&f);
    let link = f.root.join("home/.local/bin/omdrop");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(target.join("bin/omdrop"), &link).unwrap();
    let (out, _) = f.run(&["setup"], &[("OMDROP_PACKAGE_ROOT", &root_env(&f))]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        target.join("bin/omdrop")
    );
}

#[test]
fn receive_mode_is_saved_atomically_and_reported_without_restarting() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let native = f.root.join("native");
    std::fs::create_dir(&native).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_omdrop"), native.join("omdrop")).unwrap();
    write_exec(&native.join("omdrop-receiver"), "#!/bin/sh\nexit 0\n");
    std::fs::remove_file(&f.omdrop).unwrap();
    std::os::unix::fs::symlink(native.join("omdrop"), &f.omdrop).unwrap();
    let native_env = [("OMDROP_IMPLEMENTATION", "")];
    let (out, _) = f.run(&["receive-mode"], &native_env);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"auto\n");
    let (out, ev) = f.run(&["receive-mode", "ask"], &native_env);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"ask\n");
    let path = f.root.join("home/.config/omdrop/receive-mode");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "ask\n");
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!ev.contains("restart"));
    let (out, _) = f.run(&["status", "--json"], &native_env);
    let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status["receive_mode"], "ask");
    let (out, _) = f.run(&["receive-mode", "invalid"], &native_env);
    assert!(!out.status.success());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "ask\n");
    let (out, _) = f.run(&["receive-mode", "auto"], &native_env);
    assert!(out.status.success());
    assert_eq!(out.stdout, b"auto\n");
}

#[test]
fn receive_mode_cannot_offer_confirmation_with_the_python_fallback() {
    let f = Fixture::new();
    let (out, _) = f.run(&["receive-mode", "ask"], &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Rust receiver"));
    assert!(!f.root.join("home/.config/omdrop/receive-mode").exists());
}

#[test]
fn open_links_is_saved_and_reported_and_needs_the_rust_receiver() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let (out, _) = f.run(&["open-links", "always"], &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Rust receiver"));
    let native = f.root.join("native");
    std::fs::create_dir(&native).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_omdrop"), native.join("omdrop")).unwrap();
    write_exec(&native.join("omdrop-receiver"), "#!/bin/sh\nexit 0\n");
    std::fs::remove_file(&f.omdrop).unwrap();
    std::os::unix::fs::symlink(native.join("omdrop"), &f.omdrop).unwrap();
    let native_env = [("OMDROP_IMPLEMENTATION", "")];
    let (out, _) = f.run(&["open-links"], &native_env);
    assert_eq!(out.stdout, b"never\n");
    for mode in ["contacts", "always", "never"] {
        let (out, _) = f.run(&["open-links", mode], &native_env);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let path = f.root.join("home/.config/omdrop/open-links");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{mode}\n"));
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let (out, _) = f.run(&["status", "--json"], &native_env);
        let status: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(status["open_links"], mode);
    }
    let (out, _) = f.run(&["open-links", "everyone"], &native_env);
    assert!(!out.status.success());
}

/// Only a link the receiver said to open is handed to `handle --open`.
#[test]
fn watch_opens_only_the_links_the_receiver_names() {
    let f = Fixture::new();
    let opened = arrival(&f, "a.url");
    let saved = arrival(&f, "b.url");
    let journal = [
        format!("{TS}open link a.url"),
        format!("{TS}link stored as a.url -> https://example.com/a"),
        "open link b.url".to_string(),
        format!("{TS}link stored as b.url -> https://example.com/b"),
    ]
    .join("\n");
    let (out, ev) = f.run(&["watch", "--window", "10m"], &[("JOURNAL", &journal)]);
    assert!(out.status.success());
    let handled = |p: &Path| {
        ev.lines()
            .find(|l| l.contains(" handle ") && l.ends_with(&format!(" {}", p.display())))
            .unwrap_or_else(|| panic!("{} not handled:\n{ev}", p.display()))
            .to_string()
    };
    assert!(handled(&opened).contains(" --open "), "{ev}");
    assert!(!handled(&saved).contains(" --open "), "{ev}");
}

#[test]
fn handle_open_opens_only_a_web_link() {
    let f = Fixture::new();
    write_exec(
        &f.root.join("bin/omarchy-launch-browser"),
        "#!/bin/sh\nprintf 'omarchy-launch-browser %s\\n' \"$*\" >> \"$CAPTURE\"\n",
    );
    let web = arrival(&f, "web.url");
    std::fs::write(&web, "[InternetShortcut]\nURL=https://example.com/a\n").unwrap();
    let (out, ev) = f.run(&["handle", "--open", web.to_str().unwrap()], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        ev.contains("omarchy-launch-browser https://example.com/a\n"),
        "{ev}"
    );
    assert!(ev.contains("Opened in your browser"), "{ev}");

    let f = Fixture::new();
    write_exec(
        &f.root.join("bin/omarchy-launch-browser"),
        "#!/bin/sh\nprintf 'omarchy-launch-browser %s\\n' \"$*\" >> \"$CAPTURE\"\n",
    );
    let local = arrival(&f, "local.url");
    std::fs::write(&local, "[InternetShortcut]\nURL=file:///etc/passwd\n").unwrap();
    let (_, ev) = f.run(&["handle", "--open", local.to_str().unwrap()], &[]);
    assert!(!ev.contains("omarchy-launch-browser"), "{ev}");
    assert!(!ev.contains("Opened in your browser"), "{ev}");
}

#[test]
fn receive_answer_only_replies_to_a_live_private_request() {
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;
    let f = Fixture::new();
    let directory = f.root.join("run/omdrop/receive-requests");
    omdrop_proto::receive_answer::private_directory(&directory, true).unwrap();
    let token = "0123456789abcdef0123456789abcdef";
    let path = omdrop_proto::receive_answer::socket_path(&directory, token).unwrap();
    let socket = UnixDatagram::bind(&path).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let (out, _) = f.run(&["receive-answer", token, "accept"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut bytes = [0; 16];
    let n = socket.recv(&mut bytes).unwrap();
    assert_eq!(&bytes[..n], b"accept");
    std::fs::remove_file(&path).unwrap();
    let (out, _) = f.run(&["receive-answer", token, "accept"], &[]);
    assert!(!out.status.success());
    assert!(!path.exists());
    let (out, _) = f.run(&["receive-answer", "../../invalid", "accept"], &[]);
    assert!(!out.status.success());
}
