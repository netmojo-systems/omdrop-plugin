//! Where everything is: our own files, the plugin, and the programs we run.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

use crate::util::{env_nonempty, home, which};

pub const UNIT: &str = "airdrop-receiver.service";
/// The transient .timer that closes the window.
pub const WINDOW: &str = "omdrop-window";
/// The watcher announces every file that lands and, in one-file mode, turns
/// us off after the first. Its own ExecStart carries the window's shape.
pub const WATCH: &str = "omdrop-watch";
/// Turns a window off at the 1Password cache's hard expiry: a kernel timeout
/// clears the cache, but only stopping the receiver clears the copy it loaded.
pub const ID_EXPIRY: &str = "omdrop-identity-expiry";
/// Being visible to Everyone is not a state to leave on by accident, so `on`
/// is bounded unless you say otherwise. Ten minutes is what iOS uses.
pub const DEFAULT_WINDOW: &str = "10m";
/// An iPhone opens its AirDrop listener in short bursts, so the sender polls
/// for one; this is how long `send` gives it. A Mac in Everyone mode listens
/// throughout and never spends a second of it.
pub const DEFAULT_SEND_WAIT: &str = "30";
pub const PLUGIN_ID: &str = "netmojo.omdrop";

const COMMAND: &str = "/usr/bin/omdrop";
const LIBEXEC: &str = "/usr/lib/omdrop-core";

pub struct Ctx {
    self_exe: PathBuf,
    pub config_home: PathBuf,
    /// ~/.config/airdrop/config.toml, read by the receiver.
    pub config: PathBuf,
    /// omdrop's own settings, apart from config.toml on purpose: the receiver
    /// refuses to start on a key it does not recognise.
    pub settings: PathBuf,
    /// Contacts Only: `visibility` and `known-senders`, read by the receiver.
    pub contacts_dir: PathBuf,
    pub runtime: PathBuf,
    pub discoverable: PathBuf,
    pub sender: PathBuf,
    /// The sender is core's own `send-to-peer`, which cleans every peer name onto one row.
    pub core_sender: bool,
    pub receiver: PathBuf,
    pub name_wait: u64,
    plugin: OnceLock<Option<PathBuf>>,
}

static CTX: LazyLock<Ctx> = LazyLock::new(Ctx::from_env);

pub fn ctx() -> &'static Ctx {
    &CTX
}

impl Ctx {
    fn from_env() -> Self {
        let home = home();
        let config_home = env_nonempty("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("{home}/.config")));
        let runtime = env_nonempty("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                // SAFETY: getuid cannot fail.
                PathBuf::from(format!("/run/user/{}", unsafe { libc::getuid() }))
            });
        let self_exe = self_exe();
        let helpers = helper_dir(&self_exe);
        let discoverable = env_nonempty("OMDROP_DISCOVERABLE")
            .map(PathBuf::from)
            .unwrap_or_else(|| Path::new(LIBEXEC).join("omdrop-radio"));
        let native_sender = helpers.join("send-to-peer");
        let sender = env_nonempty("OMDROP_SENDER").map(PathBuf::from);
        let core_sender = sender.as_ref().is_none_or(|path| path == &native_sender);
        let receiver = helpers.join("omdrop-receiver");

        Self {
            self_exe,
            config: config_home.join("airdrop/config.toml"),
            settings: config_home.join("omdrop/settings"),
            contacts_dir: config_home.join("omdrop"),
            config_home,
            runtime,
            discoverable,
            sender: sender.unwrap_or(native_sender),
            core_sender,
            receiver,
            name_wait: name_wait(std::env::var("OMDROP_NAME_WAIT").ok().as_deref()),
            plugin: OnceLock::new(),
        }
    }

    pub fn state_dir(&self) -> PathBuf {
        self.runtime.join("omdrop")
    }

    pub fn window_file(&self) -> PathBuf {
        self.state_dir().join("window")
    }

    pub fn plugin_dir(&self) -> Option<&Path> {
        self.plugin
            .get_or_init(|| find_plugin(&self.self_exe))
            .as_deref()
    }

    pub fn command_path(&self) -> &Path {
        &self.self_exe
    }
}

/// `readlink -f /proc/self/exe`, minus the " (deleted)" a package upgrade
/// leaves on a running binary, so the next `systemd-run $SELF` finds the new one.
fn self_exe() -> PathBuf {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("omdrop"));
    let bytes = exe.as_os_str().as_bytes();
    match bytes.strip_suffix(b" (deleted)") {
        Some(b) => PathBuf::from(std::ffi::OsStr::from_bytes(b)),
        None => exe,
    }
}

fn helper_dir(exe: &Path) -> &Path {
    if exe == Path::new(COMMAND) {
        Path::new(LIBEXEC)
    } else {
        exe.parent().unwrap_or(Path::new("."))
    }
}

/// Decimal seconds for named discovery: leading zeros stripped, bounded
/// before conversion so oversized values cannot wrap; anything else is 120.
pub fn name_wait(raw: Option<&str>) -> u64 {
    let raw = raw.unwrap_or("120");
    let digits = raw.trim_start_matches('0');
    if !digits.is_empty()
        && digits.len() <= 10
        && digits.bytes().all(|b| b.is_ascii_digit())
        && let Ok(n) = digits.parse::<u64>()
        && n <= 2_147_483_647
    {
        return n;
    }
    120
}

fn find_plugin(exe: &Path) -> Option<PathBuf> {
    // Use the package's own files even when a previous clone still needs replacing.
    if exe == Path::new(COMMAND) {
        return Some(PathBuf::from("/usr/share/omdrop"));
    }
    if let Some(root) = env_nonempty("OMDROP_PACKAGE_ROOT") {
        let dir = Path::new(&root).join("share/omdrop");
        if dir.join("manifest.json").is_file() {
            return Some(dir);
        }
    }
    if let Some(dir) = std::env::args_os()
        .next()
        .and_then(|arg| plugin_from_invocation(&arg))
    {
        return Some(dir);
    }
    let mut candidates = Vec::new();
    if let Some(x) = env_nonempty("XDG_CONFIG_HOME") {
        candidates.push(PathBuf::from(x).join("omarchy/plugins").join(PLUGIN_ID));
    }
    candidates.push(
        PathBuf::from(home())
            .join(".config/omarchy/plugins")
            .join(PLUGIN_ID),
    );
    candidates
        .into_iter()
        .find(|d| d.join("manifest.json").is_file())
}

fn plugin_from_invocation(argv0: &OsString) -> Option<PathBuf> {
    let a = Path::new(argv0);
    let mut path = if a.as_os_str().as_bytes().contains(&b'/') {
        a.to_path_buf()
    } else {
        which(&argv0.to_string_lossy())?
    };
    for _ in 0..16 {
        let dir = logical(&path.parent().unwrap_or(Path::new(".")).join(".."))?;
        if crate::util::is_readable(&dir.join("manifest.json")) {
            return Some(dir);
        }
        let meta = std::fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_symlink() {
            return None;
        }
        let next = std::fs::read_link(&path).ok()?;
        path = if next.is_absolute() {
            next
        } else {
            path.parent().unwrap_or(Path::new(".")).join(next)
        };
    }
    None
}

/// `cd DIR && pwd`: absolute, `..` removed lexically, symlinks kept. `None`
/// when the directory does not exist.
pub fn logical(p: &Path) -> Option<PathBuf> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        let cwd = std::env::var_os("PWD")
            .map(PathBuf::from)
            .filter(|w| w.is_absolute() && same_file(w, Path::new(".")))
            .or_else(|| std::env::current_dir().ok())?;
        cwd.join(p)
    };
    let mut out = PathBuf::from("/");
    for c in abs.components() {
        match c {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
        }
    }
    out.is_dir().then_some(out)
}

fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_wait_is_decimal_and_bounded() {
        for (raw, want) in [
            ("0008", 8),
            ("0000000000000000009", 9),
            ("2147483647", 2_147_483_647),
            ("0", 120),
            ("000", 120),
            ("-1", 120),
            ("1+1", 120),
            ("08x", 120),
            ("2147483648", 120),
            ("99999999999999999999", 120),
            ("", 120),
        ] {
            assert_eq!(name_wait(Some(raw)), want, "{raw}");
        }
        assert_eq!(name_wait(None), 120);
    }

    #[test]
    fn packaged_command_uses_package_assets_and_private_helpers() {
        let exe = Path::new("/usr/bin/omdrop");
        assert_eq!(helper_dir(exe), Path::new("/usr/lib/omdrop-core"));
        assert_eq!(find_plugin(exe), Some(PathBuf::from("/usr/share/omdrop")));
        assert_eq!(
            helper_dir(Path::new("/tmp/debug/omdrop")),
            Path::new("/tmp/debug")
        );
    }

    #[test]
    fn the_plugin_is_found_through_a_link_to_its_command() {
        let tmp = tempfile::tempdir().unwrap();
        let plugin = tmp.path().join("plugins/netmojo.omdrop");
        std::fs::create_dir_all(plugin.join("bin")).unwrap();
        std::fs::write(plugin.join("manifest.json"), "{}").unwrap();
        std::fs::write(plugin.join("bin/omdrop"), "").unwrap();
        let bin = tmp.path().join("local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(plugin.join("bin/omdrop"), bin.join("omdrop")).unwrap();
        let found = plugin_from_invocation(&bin.join("omdrop").into_os_string());
        assert_eq!(found, Some(plugin));
        assert_eq!(
            plugin_from_invocation(&tmp.path().join("nowhere/omdrop").into_os_string()),
            None
        );
    }
}
