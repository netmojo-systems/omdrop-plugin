"""omdrop-core is offered, never required, and installed from this plugin.

`doctor` lists it under `offers`, which never makes the plugin unready, on the
hardware core has been tested on. `install-core` installs the plugin's own
core/: from a repository that carries that version or newer, otherwise built
from core/ with makepkg in a terminal the user watches.
"""
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OMDROP = ROOT / "bin" / "omdrop"


def core_wanted():
    text = (ROOT / "core" / "PKGBUILD").read_text()
    ver = re.search(r"^pkgver=(\S+)$", text, re.M).group(1)
    rel = re.search(r"^pkgrel=(\S+)$", text, re.M).group(1)
    return f"{ver}-{rel}"


def probe_helper(backend, hardware=True, hooks=False):
    """An omdrop-discoverable: omdrop-awdl 0.9.x's (no probe) for None, else
    one whose probe names BACKEND, reports HARDWARE, contract v1 hooks if
    HOOKS, and nothing missing."""
    if backend is None:
        return '#!/bin/sh\necho "usage: omdrop-discoverable start|stop|status" >&2\nexit 2\n'
    probe = {"backend": backend, "version": "1.0.0", "contract": "0.7.0",
             "hardware": hardware, "missing": []}
    if hooks:
        probe["hooks"] = 1
    answer = json.dumps(probe)
    return f"#!/bin/sh\n[ \"$1\" = probe ] || exit 2\ncat <<'EOF'\n{answer}\nEOF\n"


class InstallCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        tmp = Path(self.tmp.name)
        self.bin = tmp / "bin"
        self.bin.mkdir()
        # pacman answers from CORE_INSTALLED/PKG_INSTALLED (pacman -Q),
        # CORE_REPO/PKG_REPO (pacman -Si), and CORE_OWNER (pacman -Qqo).
        self.command("pacman", """#!/bin/sh
if [ "$1" = -Qqo ]; then [ -n "$CORE_OWNER" ] || exit 1; echo "$CORE_OWNER"; exit 0; fi
case "$1:$2" in
  -Q:omdrop-core) [ -n "$CORE_INSTALLED" ] || exit 1; echo "omdrop-core $CORE_INSTALLED" ;;
  -Si:omdrop-core) [ -n "$CORE_REPO" ] || exit 1
       printf 'Repository      : extra\\nName            : omdrop-core\\nVersion         : %s\\n' "$CORE_REPO" ;;
  -Q:omdrop) [ -n "$PKG_INSTALLED" ] || exit 1; echo "omdrop $PKG_INSTALLED" ;;
  -Si:omdrop) [ -n "$PKG_REPO" ] || exit 1
       printf 'Repository      : extra\\nName            : omdrop\\nVersion         : %s\\n' "$PKG_REPO" ;;
  *) exit 1 ;;
esac
""")
        # The receiver's unit is installed; RECEIVING makes it active.
        self.command("systemctl", """#!/bin/sh
case "$*" in
  *is-active*airdrop-receiver*) [ -n "$RECEIVING" ] && { echo active; exit 0; }; echo inactive; exit 3 ;;
  *is-active*) exit 3 ;;
esac
exit 0
""")
        self.command("omarchy-launch-floating-terminal-with-presentation",
                     "#!/bin/sh\nprintf '%s\\n' \"$1\"\n")
        self.broadcom = tmp / "sys" / "bus" / "pci" / "devices" / "0000:01:00.0"
        self.broadcom.mkdir(parents=True)
        (self.broadcom / "vendor").write_text("0x14e4\n")
        (self.broadcom / "class").write_text("0x028000\n")
        self.devicetree = tmp / "sys" / "firmware" / "devicetree" / "base" / "compatible"
        self.devicetree.parent.mkdir(parents=True)
        self.devicetree.write_bytes(b"apple,j293\0apple,t8103\0apple,arm-platform\0")
        self.backend(None)
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("OMDROP_IMPLEMENTATION", "CORE_INSTALLED", "CORE_REPO",
                                 "PKG_INSTALLED", "PKG_REPO", "CORE_OWNER", "RECEIVING",
                                 "XDG_BIN_HOME")}
        self.env.update(PATH=f"{self.bin}:{self.env['PATH']}",
                        HOME=str(tmp),
                        XDG_CONFIG_HOME=str(tmp / ".config"),
                        XDG_CACHE_HOME=str(tmp / ".cache"),
                        OMDROP_SYSFS=str(tmp / "sys"),
                        OMDROP_CORE="/nonexistent",
                        # No backend hooks unless a test installs them: the
                        # default, /usr/lib/omdrop/radio, is this machine's.
                        OMDROP_HOOKS=str(tmp / "no-hooks"),
                        OMDROP_DISCOVERABLE=str(self.bin / "omdrop-discoverable"))

    def command(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def backend(self, name, hardware=True, hooks=False):
        self.command("omdrop-discoverable", probe_helper(name, hardware, hooks))

    def no_broadcom(self):
        (self.broadcom / "vendor").write_text("0x8086\n")

    def intel_mac(self):
        # Broadcom Wi-Fi, but no Apple Silicon device tree.
        self.devicetree.unlink()

    def backend_with_hooks(self, name="owl"):
        # A backend that ships core's hooks beside its helper, as omdrop-owl
        # does from 0.4.0.
        self.backend(name, hooks=True)
        radio = Path(self.tmp.name) / "radio"
        radio.mkdir(exist_ok=True)
        (radio / "probe").write_text("#!/bin/sh\nexit 0\n")
        (radio / "probe").chmod(0o755)
        self.env["OMDROP_HOOKS"] = str(radio)

    def omdrop(self, *args):
        return subprocess.run([OMDROP, *args], env=self.env, capture_output=True, text=True)

    def doctor(self):
        result = self.omdrop("doctor", "--json")
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def install(self):
        result = self.omdrop("install-core")
        return result.returncode, result.stdout + result.stderr

    # --- doctor ---------------------------------------------------------------

    def test_core_is_offered_where_the_backend_runs_it_and_never_blocks(self):
        for backend in (None, "awdl", "owl", "kait2en"):
            with self.subTest(backend=backend):
                if backend in ("owl", "kait2en"):
                    self.backend_with_hooks(backend)
                else:
                    self.backend(backend)
                doctor = self.doctor()
                self.assertEqual([o["id"] for o in doctor["offers"]], ["core"], doctor)
                self.assertIn("omdrop install-core", doctor["offers"][0]["say"])
                self.assertNotIn("core", [m["id"] for m in doctor["missing"]])

    def test_a_ready_plugin_stays_ready_with_core_on_offer(self):
        self.backend("awdl")
        doctor = self.doctor()
        self.assertTrue(doctor["ready"], doctor)
        self.assertTrue(doctor["offers"], doctor)

    def test_core_is_not_offered_where_the_backend_cannot_run_it(self):
        # omdrop-owl before 0.4.0 has no hooks, so core would get no commands.
        self.backend("owl")
        self.assertEqual(self.doctor()["offers"], [])
        self.backend_with_hooks()
        self.backend("owl", hardware=False, hooks=True)
        self.assertEqual(self.doctor()["offers"], [])
        # Core's check: hook files whose probe doesn't report "hooks": 1.
        self.backend("kait2en")
        self.assertEqual(self.doctor()["offers"], [])
        self.assertNotEqual(self.install()[0], 0)
        self.backend("awdl", hardware=False)
        self.assertEqual(self.doctor()["offers"], [])
        self.backend(None)
        self.no_broadcom()
        self.assertEqual(self.doctor()["offers"], [])
        self.broadcom.joinpath("vendor").write_text("0x14e4\n")
        self.intel_mac()
        self.assertEqual(self.doctor()["offers"], [])

    def test_core_is_not_offered_to_someone_who_chose_python(self):
        self.env["OMDROP_IMPLEMENTATION"] = "python"
        self.assertEqual(self.doctor()["offers"], [])

    def test_core_is_not_offered_once_installed(self):
        self.env["CORE_INSTALLED"] = core_wanted()
        self.assertEqual(self.doctor()["offers"], [])

    def test_the_text_doctor_lists_the_offer_apart_from_blockers(self):
        out = self.omdrop("doctor").stdout
        self.assertRegex(out, r"(?s)\nTo do:\n  - omdrop-core.*going away.*omdrop install-core")

    def old_core(self, owner=None, hooks=True):
        # An installed core that answers `version` with one older than
        # CORE_MIN, beside a radio backend that ships core's hooks.
        core = self.bin / "core"
        core.write_text("#!/bin/sh\necho 'omdrop-core 0.0.1'\nexit 7\n")
        core.chmod(0o755)
        self.env["OMDROP_CORE"] = str(core)
        radio = Path(self.tmp.name) / "radio"
        radio.mkdir(exist_ok=True)
        if hooks:
            (radio / "probe").write_text("#!/bin/sh\nexit 0\n")
            (radio / "probe").chmod(0o755)
        self.env["OMDROP_HOOKS"] = str(radio)
        if owner:
            self.env["CORE_OWNER"] = owner

    def test_a_core_too_old_for_this_plugin_is_reported_and_blocks_nothing(self):
        # omdrop-awdl's hooks, whose probe reports nothing missing, so the
        # radio this machine happens to have or lack is out of the answer.
        self.backend("awdl")
        self.old_core(owner="omdrop-core")
        self.env["CORE_INSTALLED"] = "0.0.1-1"
        doctor = self.doctor()
        self.assertTrue(doctor["ready"], doctor)
        self.assertEqual([o["id"] for o in doctor["offers"]], ["core"], doctor)
        say = doctor["offers"][0]["say"]
        self.assertIn("The installed omdrop-core (0.0.1) is older than the", say)
        self.assertIn("running its Python version instead", say)
        self.assertTrue(say.endswith("Update it with: omdrop install-core"), say)

    def test_a_too_old_core_from_another_package_names_that_package(self):
        for owner, update in (("omdrop-owl", "Update the omdrop-owl package, which provides it."),
                              (None, "Update the package that provides it.")):
            with self.subTest(owner=owner):
                self.env.pop("CORE_OWNER", None)
                self.old_core(owner=owner)
                say = self.doctor()["offers"][0]["say"]
                self.assertTrue(say.endswith(update), say)
                self.assertNotIn("install-core", say)

    def test_core_without_a_backend_with_hooks_points_at_the_driver(self):
        # omdrop-awdl before 0.10.0 ships no hooks: core is installed (here
        # by the omdrop package) and current, but gets no commands.
        self.backend(None)
        self.old_core(owner="omdrop", hooks=False)
        doctor = self.doctor()
        self.assertEqual([o["id"] for o in doctor["offers"]], ["core"], doctor)
        self.assertTrue(doctor["offers"][0]["say"].endswith("Update it with: omdrop install-driver"),
                        doctor["offers"][0]["say"])

    def test_core_without_hooks_on_another_backend_offers_nothing(self):
        # A backend with no hooks, which isn't the user's to fix.
        self.backend("owl")
        self.old_core(owner="omdrop", hooks=False)
        self.assertEqual(self.doctor()["offers"], [])

    def test_install_core_leaves_a_packaged_core_to_the_package(self):
        ver, rel = self._pkgbuild_ver()
        self.old_core(owner="omdrop")
        self.env["PKG_INSTALLED"] = f"{ver}-{rel}"
        code, out = self.install()
        self.assertEqual(code, 1, out)
        self.assertIn("/usr/bin/omdrop setup", out)
        self.assertNotIn("makepkg", out)

    def test_a_core_package_from_before_the_move_off_path_is_offered_as_an_update(self):
        # omdrop-core 0.1.2 and older installed /usr/bin/omdrop and nothing at
        # OMDROP_CORE: no hand-off, and install-core replaces the package.
        self.backend("awdl")
        self.env["CORE_INSTALLED"] = "0.1.1-1"
        doctor = self.doctor()
        self.assertTrue(doctor["ready"], doctor)
        self.assertEqual([o["id"] for o in doctor["offers"]], ["core"], doctor)
        say = doctor["offers"][0]["say"]
        self.assertIn("The installed omdrop-core (0.1.1-1) is older than the", say)
        self.assertTrue(say.endswith("Update it with: omdrop install-core"), say)
        self.assertNotIn("not installed", say)

    def test_core_is_installed_off_path_where_the_plugin_looks(self):
        # The plugin's omdrop is the one command on PATH, so it decides
        # whether core runs. The package puts core's omdrop beside its other
        # programs, where the plugin looks, and nothing in /usr/bin.
        self.assertRegex(OMDROP.read_text(),
                         r'(?m)^OMDROP_CORE="\$\{OMDROP_CORE:-/usr/lib/omdrop-core/omdrop\}"$')
        pkgbuild = (ROOT / "core" / "PKGBUILD").read_text()
        self.assertRegex(pkgbuild, r'(?m)^  local lib="\$\{pkgdir\}/usr/lib/omdrop-core" prog$')
        self.assertRegex(pkgbuild, r'(?m)^  for prog in omdrop .*; do$')
        self.assertNotIn("${pkgdir}/usr/bin", pkgbuild)

    # --- install-core ---------------------------------------------------------

    def test_without_a_repository_package_it_builds_this_plugins_core(self):
        code, out = self.install()
        self.assertEqual(code, 0, out)
        builds = re.findall(r"^.*\bmakepkg\b.*$", out, re.M)
        self.assertEqual(len(builds), 1, out)
        self.assertIn("omarchy-pkgs/pkgbuilds/omdrop/PKGBUILD", out)
        self.assertIn("tar -C ", out)
        self.assertNotIn("git archive", out)
        self.assertIn('makepkg --dir "$tmp"', builds[0])
        self.assertIn("--install", builds[0])
        # The build tree goes to a private temp dir under the cache, never into the clone.
        cache = Path(self.env["XDG_CACHE_HOME"]) / "omdrop"
        self.assertIn(f"mktemp -d {cache}/build.XXXXXX", out)
        self.assertIn("/usr/bin/omdrop setup", out)
        self.assertNotIn("pacman -S", out)

    def test_it_builds_core_beside_a_backends_hooks(self):
        for backend in ("owl", "kait2en"):
            with self.subTest(backend=backend):
                self.backend_with_hooks(backend)
                self.no_broadcom()
                code, out = self.install()
                self.assertEqual(code, 0, out)
                self.assertEqual(len(re.findall(r"^.*\bmakepkg\b.*$", out, re.M)), 1, out)

    def test_an_older_install_beside_a_backends_hooks_is_updated(self):
        self.backend_with_hooks("kait2en")
        self.no_broadcom()
        self.env["CORE_INSTALLED"] = "0.0.1-1"
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertIn("makepkg", out)

    def test_a_repository_with_this_version_or_newer_is_used_instead(self):
        ver, rel = self._pkgbuild_ver()
        for repo in (f"{ver}-{rel}", "99.0.0-1"):
            with self.subTest(repo=repo):
                self.env["PKG_REPO"] = repo
                code, out = self.install()
                self.assertEqual(code, 0, out)
                self.assertRegex(out, r"(?m)^sudo pacman -S --needed omdrop$")
                self.assertIn("/usr/bin/omdrop setup", out)
                self.assertNotIn("makepkg", out)

    def test_an_older_repository_package_is_not_installed(self):
        self.env["PKG_REPO"] = "0.0.1-1"
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertNotIn("pacman -S", out)
        self.assertIn("makepkg", out)

    def test_a_current_install_has_nothing_to_do(self):
        ver, rel = self._pkgbuild_ver()
        self.env["PKG_INSTALLED"] = f"{ver}-{rel}"
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertIn("Nothing to do", out)
        self.assertNotIn("makepkg", out)

    def test_current_standalone_core_still_migrates_to_unified_omdrop(self):
        ver, rel = self._pkgbuild_ver()
        sha = "c" * 64
        pkg = f"omdrop-{ver}-{rel}-aarch64.pkg.tar.zst"
        checksums = Path(self.tmp.name) / "release-checksums.txt"
        checksums.write_text(f"# core={core_wanted()}\n{sha}  {pkg}\n")
        self.env["CORE_INSTALLED"] = core_wanted()
        self.env["OMDROP_RELEASE_CHECKSUMS"] = str(checksums)
        self.env["OMDROP_ARCH"] = "aarch64"
        result = self.omdrop("install")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertNotIn("Nothing to do", out)
        self.assertIn("sudo pacman -U --needed", out)
        self.assertIn("/usr/bin/omdrop setup", out)

    def test_an_older_install_is_updated(self):
        self.env["CORE_INSTALLED"] = "0.0.1-1"
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertIn("makepkg", out)

    # The package puts nothing on PATH, and replacing a core that was
    # /usr/bin/omdrop removes that command, so install-core links the plugin's.

    def link(self):
        return Path(self.env["HOME"]) / ".local" / "bin" / "omdrop"

    def test_it_puts_the_plugins_command_on_path_before_installing(self):
        self.env["CORE_INSTALLED"] = "0.1.1-1"
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertEqual(os.readlink(self.link()), str(ROOT / "bin" / "omdrop"))
        said = f"Put the omdrop command on your PATH at {self.link()}."
        self.assertIn(said, out)
        self.assertLess(out.index(said), out.index("Opening a terminal"), out)
        # Already in place: nothing to say.
        code, out = self.install()
        self.assertNotIn("Put the omdrop command", out)

    def test_the_link_does_not_wait_for_the_install_to_succeed(self):
        self.env["CORE_INSTALLED"] = "0.1.1-1"
        self.env["RECEIVING"] = "1"
        code, out = self.install()
        self.assertNotEqual(code, 0)
        self.assertEqual(os.readlink(self.link()), str(ROOT / "bin" / "omdrop"))

    def test_a_command_of_the_users_own_is_left_alone(self):
        self.link().parent.mkdir(parents=True)
        self.link().write_text("#!/bin/sh\necho mine\n")
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertFalse(self.link().is_symlink())
        self.assertEqual(self.link().read_text(), "#!/bin/sh\necho mine\n")
        self.assertIn(f"Left {self.link()} alone: it is not ours", out)
        self.assertIn("makepkg", out)

    def test_it_refuses_while_receiving(self):
        self.env["RECEIVING"] = "1"
        code, out = self.install()
        self.assertNotEqual(code, 0)
        self.assertIn("omdrop off", out)
        self.assertNotIn("makepkg", out)

    def test_it_refuses_where_core_is_untested(self):
        for setup in ("owl", "kait2en", "awdl-no-hardware", "no-broadcom", "intel-mac"):
            with self.subTest(setup=setup):
                if setup in ("owl", "kait2en"):
                    self.backend(setup)
                elif setup == "awdl-no-hardware":
                    self.backend("awdl", hardware=False)
                elif setup == "no-broadcom":
                    self.backend(None)
                    self.no_broadcom()
                else:
                    self.backend(None)
                    (self.broadcom / "vendor").write_text("0x14e4\n")
                    self.intel_mac()
                code, out = self.install()
                self.assertNotEqual(code, 0, out)
                self.assertNotIn("makepkg", out)
                self.assertNotIn("pacman -S", out)

    # --- the hand-off to core -------------------------------------------------

    def test_install_core_is_never_handed_to_an_installed_core(self):
        # A core built before install-core existed answers it with its usage.
        ran = Path(self.tmp.name) / "core-ran"
        self.command("old-core", f"#!/bin/sh\ntouch {ran}\necho 'usage: omdrop ...' >&2\nexit 1\n")
        self.env["OMDROP_CORE"] = str(self.bin / "old-core")
        for implementation in (None, "rust"):
            with self.subTest(implementation=implementation):
                if implementation is None:
                    self.env.pop("OMDROP_IMPLEMENTATION", None)
                else:
                    self.env["OMDROP_IMPLEMENTATION"] = implementation
                code, out = self.install()
                self.assertEqual(code, 0, out)
                self.assertIn("makepkg", out)
                self.assertFalse(ran.exists(), out)

    def test_install_core_runs_here_with_rust_chosen_and_no_core(self):
        self.env["OMDROP_IMPLEMENTATION"] = "rust"
        code, out = self.install()
        self.assertEqual(code, 0, out)
        self.assertIn("makepkg", out)

    def test_install_core_still_refuses_an_unknown_implementation(self):
        self.env["OMDROP_IMPLEMENTATION"] = "ruby"
        code, out = self.install()
        self.assertEqual(code, 2, out)
        self.assertIn("OMDROP_IMPLEMENTATION must be python or rust", out)
        self.assertNotIn("makepkg", out)

    # --- omdrop install, --local-build, and verified release downloads --------

    def _pkgbuild_ver(self):
        text = (ROOT / "omarchy-pkgs" / "pkgbuilds" / "omdrop" / "PKGBUILD").read_text()
        ver = re.search(r"^pkgver=(\S+)$", text, re.M).group(1)
        rel = re.search(r"^pkgrel=(\S+)$", text, re.M).group(1)
        return ver, rel

    def test_install_downloads_and_verifies_pinned_release_package(self):
        ver, rel = self._pkgbuild_ver()
        sha = "a" * 64
        pkg = f"omdrop-{ver}-{rel}-aarch64.pkg.tar.zst"
        checksums = Path(self.tmp.name) / "release-checksums.txt"
        checksums.write_text(f"# core={core_wanted()}\n{sha}  {pkg}\n")
        self.env["OMDROP_RELEASE_CHECKSUMS"] = str(checksums)
        self.env["OMDROP_ARCH"] = "aarch64"
        result = self.omdrop("install")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertIn(f"releases/download/v{ver}/{pkg}", out)
        self.assertIn(f"'{sha}'", out)
        self.assertIn("mktemp -d", out)
        self.assertIn("chmod 700", out)
        self.assertIn("sha256sum -c -", out)
        self.assertIn("sudo pacman -U --needed", out)
        self.assertIn("/usr/bin/omdrop setup", out)
        self.assertNotIn("makepkg", out)

    def test_install_checksum_mismatch_aborts_before_pacman_and_setup(self):
        ver, rel = self._pkgbuild_ver()
        sha = "a" * 64
        pkg = f"omdrop-{ver}-{rel}-x86_64.pkg.tar.zst"
        checksums = Path(self.tmp.name) / "release-checksums.txt"
        checksums.write_text(f"# core={core_wanted()}\n{sha}  {pkg}\n")
        self.env["OMDROP_RELEASE_CHECKSUMS"] = str(checksums)
        self.env["OMDROP_ARCH"] = "x86_64"
        # Capture the exact inner bash script launched in the terminal.
        script_file = Path(self.tmp.name) / "captured.sh"
        self.command("omarchy-launch-floating-terminal-with-presentation",
                     f"#!/bin/sh\nprintf '%s\\n' \"$1\" > {script_file}\n")
        result = self.omdrop("install")
        self.assertEqual(result.returncode, 0, result.stderr)

        # Execute the generated script with stubbed curl (tampered payload) and
        # stubbed sudo; verify sha256sum fails and sudo never runs.
        sudo_ran = Path(self.tmp.name) / "sudo-ran"
        self.command("curl", "#!/bin/sh\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\nprintf 'tampered' > \"$out\"\n")
        self.command("sudo", f"#!/bin/sh\ntouch {sudo_ran}\nexit 0\n")
        script = script_file.read_text()
        # Strip the outer interactive wrapper (read -n 1) by running the core
        # commands from `mkdir -p` through `/usr/bin/omdrop setup` under `set -e`.
        lines = script.splitlines()
        start = next(i for i, l in enumerate(lines) if "mkdir -p " in l)
        end = next(i for i, l in enumerate(lines) if "/usr/bin/omdrop setup" in l)
        inner = "set -e\n" + "\n".join(lines[start:end + 1]) + "\n"
        run = subprocess.run(["bash", "-c", inner], env=self.env, capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("FAILED", run.stdout + run.stderr)
        self.assertFalse(sudo_ran.exists(), "sudo pacman -U must not run after checksum mismatch")

    def test_install_stale_core_pin_falls_back_to_makepkg(self):
        ver, rel = self._pkgbuild_ver()
        checksums = Path(self.tmp.name) / "release-checksums.txt"
        checksums.write_text(f"# core=0.0.1-1\n{'d' * 64}  omdrop-{ver}-{rel}-x86_64.pkg.tar.zst\n")
        self.env["OMDROP_RELEASE_CHECKSUMS"] = str(checksums)
        self.env["OMDROP_ARCH"] = "x86_64"
        result = self.omdrop("install")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertIn("makepkg", out)
        self.assertNotIn("curl", out)

    def test_install_local_build_skips_repo_and_prebuilt_download(self):
        ver, rel = self._pkgbuild_ver()
        checksums = Path(self.tmp.name) / "release-checksums.txt"
        checksums.write_text(f"# core={core_wanted()}\n{'b' * 64}  omdrop-{ver}-{rel}-x86_64.pkg.tar.zst\n")
        self.env["OMDROP_RELEASE_CHECKSUMS"] = str(checksums)
        self.env["OMDROP_ARCH"] = "x86_64"
        self.env["PKG_REPO"] = f"{ver}-{rel}"
        result = self.omdrop("install", "--local-build")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertIn("makepkg", out)
        self.assertNotIn("pacman -S", out)
        self.assertNotIn("pacman -U", out)

    def test_install_ignores_malformed_checksum_pin_and_falls_back_to_makepkg(self):
        ver, rel = self._pkgbuild_ver()
        checksums = Path(self.tmp.name) / "release-checksums.txt"
        checksums.write_text(f"# core={core_wanted()}\nSKIP  omdrop-{ver}-{rel}-x86_64.pkg.tar.zst\n")
        self.env["OMDROP_RELEASE_CHECKSUMS"] = str(checksums)
        self.env["OMDROP_ARCH"] = "x86_64"
        result = self.omdrop("install")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertIn("makepkg", out)
        self.assertNotIn("curl", out)

    def test_install_rejects_unknown_flag(self):
        result = self.omdrop("install", "--bogus")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("usage: omdrop install [--local-build]", result.stderr)

    def test_install_from_clone_after_packaged_install_points_to_packaged_setup(self):
        ver, rel = self._pkgbuild_ver()
        self.env["CORE_OWNER"] = "omdrop"
        self.env["PKG_INSTALLED"] = f"{ver}-{rel}"
        result = self.omdrop("install")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("/usr/bin/omdrop setup", result.stderr)
        self.assertNotIn("makepkg", result.stdout + result.stderr)

    def test_install_from_newer_clone_upgrades_packaged_omdrop(self):
        self.env["CORE_OWNER"] = "omdrop"
        self.env["PKG_INSTALLED"] = "0.21.0-1"
        result = self.omdrop("install")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        self.assertIn("makepkg", out)
        self.assertIn("/usr/bin/omdrop setup", out)

    def test_local_build_reinstalls_equal_version_without_needed(self):
        ver, rel = self._pkgbuild_ver()
        self.env["CORE_OWNER"] = "omdrop"
        self.env["PKG_INSTALLED"] = f"{ver}-{rel}"
        result = self.omdrop("install", "--local-build")
        out = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, out)
        builds = re.findall(r"^.*\bmakepkg\b.*$", out, re.M)
        self.assertEqual(len(builds), 1, out)
        self.assertNotIn("--needed", builds[0])

    def test_local_build_refuses_to_downgrade_newer_packaged_omdrop(self):
        self.env["CORE_OWNER"] = "omdrop"
        self.env["PKG_INSTALLED"] = "99.0.0-1"
        result = self.omdrop("install", "--local-build")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("/usr/bin/omdrop setup", result.stderr)
        self.assertNotIn("makepkg", result.stdout + result.stderr)

    def _run_archive_snippet(self, proj: Path, pkgver: str) -> set[str]:
        import tarfile
        out_dir = Path(self.tmp.name) / f"archive-{proj.name}"
        out_dir.mkdir(exist_ok=True)
        script = f"""set -euo pipefail
tmp={out_dir}
if git -C {proj} rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  (cd {proj} && git ls-files -z | while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\\0' "$f"; done | tar --null --files-from - --transform="s,^,omdrop-plugin-{pkgver}/," -czf "$tmp/omdrop-{pkgver}.tar.gz")
else
  tar -C {proj} --exclude=core/target --exclude='*/__pycache__' --exclude='*.pyc' --transform="s,^,omdrop-plugin-{pkgver}/," -czf "$tmp/omdrop-{pkgver}.tar.gz" manifest.json Panel.qml Radar.qml OmdropIcon.qml EveryBar.js preview.png README.md LICENSE bin share skills docs core
fi
"""
        proc = subprocess.run(["bash", "-c", script], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        with tarfile.open(out_dir / f"omdrop-{pkgver}.tar.gz", "r:gz") as tf:
            return set(tf.getnames())

    def test_local_build_git_archive_uses_working_tree_and_excludes_untracked(self):
        import tarfile
        proj = Path(self.tmp.name) / "git-checkout"
        (proj / "docs").mkdir(parents=True)
        (proj / "README.md").write_text("v1\n")
        (proj / "docs" / "tracked.md").write_text("tracked\n")
        subprocess.run(["git", "-C", str(proj), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(proj), "config", "user.name", "Test"], check=True)
        subprocess.run(["git", "-C", str(proj), "config", "user.email", "test@example.com"], check=True)
        subprocess.run(["git", "-C", str(proj), "add", "README.md", "docs/tracked.md"], check=True)
        subprocess.run(["git", "-C", str(proj), "commit", "-q", "-m", "init"], check=True)
        # Uncommitted edit to tracked file + untracked file under docs/.
        (proj / "README.md").write_text("v2-uncommitted\n")
        (proj / "docs" / "untracked.md").write_text("do not ship\n")

        names = self._run_archive_snippet(proj, "0.22.0")
        self.assertIn("omdrop-plugin-0.22.0/README.md", names)
        self.assertIn("omdrop-plugin-0.22.0/docs/tracked.md", names)
        self.assertNotIn("omdrop-plugin-0.22.0/docs/untracked.md", names)
        with tarfile.open(Path(self.tmp.name) / "archive-git-checkout" / "omdrop-0.22.0.tar.gz", "r:gz") as tf:
            self.assertEqual(tf.extractfile("omdrop-plugin-0.22.0/README.md").read(), b"v2-uncommitted\n")

    def test_local_build_git_free_snapshot_archives_intended_inputs_only(self):
        proj = Path(self.tmp.name) / "git-free-snapshot"
        for d in ("bin", "share", "skills", "docs", "core/target"):
            (proj / d).mkdir(parents=True)
        for f in ("manifest.json", "Panel.qml", "Radar.qml", "OmdropIcon.qml",
                  "EveryBar.js", "preview.png", "README.md", "LICENSE",
                  "bin/omdrop", "share/a", "skills/a", "docs/a", "core/Cargo.toml",
                  "core/target/junk", "stray-top-level.txt"):
            (proj / f).write_text("x\n")

        names = self._run_archive_snippet(proj, "0.22.0")
        self.assertIn("omdrop-plugin-0.22.0/bin/omdrop", names)
        self.assertIn("omdrop-plugin-0.22.0/docs/a", names)
        self.assertIn("omdrop-plugin-0.22.0/core/Cargo.toml", names)
        self.assertNotIn("omdrop-plugin-0.22.0/stray-top-level.txt", names)
        self.assertNotIn("omdrop-plugin-0.22.0/core/target/junk", names)


if __name__ == "__main__":
    unittest.main()
