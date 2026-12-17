"""Run the Marketplace installer with isolated package, network and service commands."""
import hashlib
import os
import re
import subprocess
import tarfile
import tempfile
import textwrap
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
RECIPE = Path("omarchy-pkgs/pkgbuilds/omdrop")
PAYLOAD = b"release package"
SHA = hashlib.sha256(PAYLOAD).hexdigest()


class InstallTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.plugin = self.home / "Marketplace copy"
        self.bin = self.home / "bin"
        self.bin.mkdir()
        self.cache = self.home / "cache with spaces"
        self.env = dict(PATH=f"{self.bin}:{os.environ['PATH']}", HOME=str(self.home),
                        XDG_CACHE_HOME=str(self.cache))
        self.log = self.home / "calls"
        self.log.touch()

        # Redirect the one absolute system command inside the private copy.
        self.installer = self.plugin / "bin/install-omdrop"
        self.installer.parent.mkdir(parents=True)
        source = (ROOT / "bin/install-omdrop").read_text()
        self.installer.write_text(source.replace('/usr/bin/omdrop', '"$HOME/bin/omdrop"'))
        self.installer.chmod(0o755)
        recipe = self.plugin / RECIPE
        recipe.mkdir(parents=True)
        for file in ("PKGBUILD", "omdrop.install"):
            (recipe / file).write_bytes((ROOT / RECIPE / file).read_bytes())
        pkgbuild = (recipe / "PKGBUILD").read_text()
        self.version = re.search(r"^pkgver=(\S+)$", pkgbuild, re.M).group(1)
        self.release = re.search(r"^pkgrel=(\S+)$", pkgbuild, re.M).group(1)
        self.wanted = f"{self.version}-{self.release}"
        self.package = f"omdrop-{self.wanted}-x86_64.pkg.tar.zst"
        self.pins = recipe / "release-checksums.txt"
        (self.plugin / "Panel.qml").write_text("panel")

        self.command("systemctl", """
            case "$*" in
              *--user*is-active*airdrop-receiver.service*) [ -n "${RECEIVING:-}" ] || exit 3 ;;
              *) exit 1 ;;
            esac
        """)
        self.command("uname", 'echo "${ARCH:-x86_64}"')
        self.command("pacman", r"""
            case "$*" in
              '-Q omdrop') [ -n "${INSTALLED:-}" ] || exit 1; echo "omdrop $INSTALLED" ;;
              '-Qq omdrop-core')
                if [ -n "${STANDALONE:-}" ]; then echo omdrop-core
                elif [ -n "${INSTALLED:-}" ]; then echo omdrop
                else exit 1; fi ;;
              '-Si omdrop')
                echo repo >> "$HOME/calls"
                [ -n "${REPO:-}" ] || exit 1
                printf 'Name            : omdrop\nVersion         : %s\n' "$REPO" ;;
              *) exit 1 ;;
            esac
        """)
        self.command("vercmp", r"""
            if [ "$1" = "$2" ]; then echo 0
            elif [ "$(printf '%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; then echo -1
            else echo 1; fi
        """)
        self.command("curl", """
            while [ $# -gt 0 ]; do
                case "$1" in
                  -o) out=$2; shift ;;
                  https:*) echo "download $1" >> "$HOME/calls" ;;
                esac
                shift
            done
            printf '%s' "${PAYLOAD:-release package}" > "$out"
            exit "${CURL_EXIT:-0}"
        """)
        self.command("sudo", """
            echo "sudo $1 $2 $3 ${4##*/}" >> "$HOME/calls"
            if [ "$2" = -U ]; then cp "$4" "$HOME/downloaded"; fi
            exit "${INSTALL_EXIT:-0}"
        """)
        for tool in ("cc", "fakeroot"):
            (self.bin / tool).symlink_to("/usr/bin/false")
        self.command("makepkg", """
            echo "build $*" >> "$HOME/calls"
            pwd > "$HOME/build-path"
            stat -c %a . > "$HOME/build-mode"
            cp PKGBUILD omdrop.install omdrop-*.tar.gz "$HOME/"
            exit "${INSTALL_EXIT:-0}"
        """)
        self.command("omdrop", """
            echo "omdrop $*" >> "$HOME/calls"
            exit "${SETUP_EXIT:-0}"
        """)

    def command(self, name, body):
        path = self.bin / name
        path.write_text("#!/bin/sh\nset -eu\n" + textwrap.dedent(body) + "\n")
        path.chmod(0o755)

    def install(self, *args, success=True, **env):
        self.log.write_text("")
        result = subprocess.run([self.installer, *args], cwd=self.home, env={**self.env, **env},
                                stdin=subprocess.DEVNULL, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.calls = self.log.read_text().splitlines()
        self.assertEqual(list((self.cache / "omdrop").glob("*")), [])
        return result

    def test_rejects_unknown_or_extra_arguments(self):
        for args in [("--bogus",), ("--local-build", "--local-build")]:
            with self.subTest(args=args):
                result = self.install(*args, success=False)
                self.assertIn("usage:", result.stderr)
                self.assertEqual(self.calls, [])

    def test_refuses_to_replace_running_receiver(self):
        result = self.install(RECEIVING="1", REPO=self.wanted, success=False)
        self.assertIn("omdrop off", result.stderr)
        self.assertEqual(self.calls, [])

    def test_active_receiver_with_dangling_old_command_gives_a_usable_stop_command(self):
        (self.bin / "omdrop").unlink()
        (self.bin / "omdrop").symlink_to(self.plugin / "bin/omdrop")
        result = self.install(RECEIVING="1", PATH=str(self.bin), success=False)
        self.assertIn("systemctl --user stop airdrop-receiver.service", result.stderr)
        self.assertNotIn("omdrop off", result.stderr)
        self.assertEqual(self.calls, [])

    def test_missing_build_tools_do_not_block_repository_install(self):
        for name in ("dirname", "mkdir", "mktemp", "cp", "sed", "head", "rm"):
            (self.bin / name).symlink_to(f"/usr/bin/{name}")
        for tool in ("fakeroot", "cc", "makepkg"):
            with self.subTest(missing=tool):
                hidden = (self.bin / tool).rename(self.home / tool)
                result = self.install("--local-build", success=False, PATH=str(self.bin))
                self.assertIn(f"Local builds need {tool}.", result.stderr)
                self.assertIn("sudo pacman -S --needed base-devel rust", result.stderr)
                self.assertEqual(self.calls, [])
                self.install(REPO=self.wanted, PATH=str(self.bin))
                self.assertEqual(self.calls, ["repo", "sudo pacman -S --needed omdrop", "omdrop setup"])
                hidden.rename(self.bin / tool)

    def test_standalone_core_replacement_is_explained_and_decline_stops_setup(self):
        result = self.install(REPO=self.wanted, STANDALONE="1", INSTALL_EXIT="1", success=False)
        self.assertIn("replaces standalone omdrop-core", result.stdout)
        self.assertEqual(self.calls, ["repo", "sudo pacman -S --needed omdrop"])
        self.install(REPO=self.wanted, STANDALONE="1")
        self.assertEqual(self.calls[-1], "omdrop setup")

    def test_current_install_switches_to_packaged_plugin_without_reinstalling(self):
        for version in [self.wanted, "99.0.0-1"]:
            with self.subTest(version=version):
                self.install(INSTALLED=version)
                self.assertEqual(self.calls, ["omdrop setup"])

    def test_suitable_repository_precedes_download_and_updates_old_package(self):
        self.pins.write_text(f"{SHA}  {self.package}\n")
        for version in [self.wanted, "99.0.0-1"]:
            with self.subTest(version=version):
                result = self.install(REPO=version, INSTALLED="0.22.0-1")
                self.assertNotIn("replaces standalone omdrop-core", result.stdout)
                self.assertEqual(self.calls, ["repo", "sudo pacman -S --needed omdrop", "omdrop setup"])

    def test_old_repository_uses_verified_release_for_this_architecture(self):
        arm = f"omdrop-{self.wanted}-aarch64.pkg.tar.zst"
        self.pins.write_text(f"{'0' * 64}  {self.package}\n{SHA}  {arm}\n")
        self.install(REPO="0.22.0-1", ARCH="aarch64")
        url = f"https://github.com/netmojo-systems/omdrop-plugin/releases/download/v{self.version}/{arm}"
        self.assertEqual(self.calls, ["repo", f"download {url}", f"sudo pacman -U --needed {arm}",
                                      "omdrop setup"])
        self.assertEqual((self.home / "downloaded").read_bytes(), PAYLOAD)

    def test_download_or_integrity_failure_stops_before_install_and_setup(self):
        self.pins.write_text(f"{SHA}  {self.package}\n")
        for env in [dict(PAYLOAD="tampered"), dict(CURL_EXIT="22")]:
            with self.subTest(env=env):
                self.install(success=False, **env)
                self.assertEqual([call.split()[0] for call in self.calls], ["repo", "download"])

    def test_only_exact_version_release_arch_and_strict_sha_are_eligible(self):
        self.pins.write_text(
            f"{SHA}  omdrop-0.22.0-1-x86_64.pkg.tar.zst\n"
            f"{SHA}  omdrop-{self.version}-99-x86_64.pkg.tar.zst\n"
            f"{SHA}  omdrop-{self.wanted}-aarch64.pkg.tar.zst\n"
            f"SKIP  {self.package}\n{SHA[:-1]}  {self.package}\n"
        )
        self.install()
        self.assertEqual([call.split()[0] for call in self.calls], ["repo", "build", "omdrop"])

    def test_explicit_local_build_reinstalls_same_version_without_downgrading(self):
        result = self.install("--local-build", INSTALLED=self.wanted)
        self.assertNotIn("replaces standalone omdrop-core", result.stdout)
        build, setup = self.calls
        self.assertIn("--install", build)
        self.assertNotIn("--needed", build)
        self.assertEqual(setup, "omdrop setup")
        result = self.install("--local-build", INSTALLED="99.0.0-1", success=False)
        self.assertIn("Refusing to downgrade", result.stderr)
        self.assertEqual(self.calls, [])

    def test_local_build_bypasses_both_binary_sources_and_checks_private_snapshot(self):
        self.pins.write_text(f"{SHA}  {self.package}\n")
        source = "core/crates/omdrop-cli/src/main.rs"
        for name in [source, "core/Cargo.lock", "share/airdrop-receiver.service", "share/secret.pem",
                     "core/target/debug/omdrop", "core/crates/omdrop-cli/src/login.key", ".env"]:
            file = self.plugin / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(name)
        self.install("--local-build", REPO=self.wanted)
        build, setup = self.calls
        self.assertIn("--syncdeps", build)
        self.assertIn("--check", build)
        self.assertIn("--install", build)
        self.assertEqual(setup, "omdrop setup")
        directory = Path((self.home / "build-path").read_text().strip())
        self.assertEqual(directory.parent, self.cache / "omdrop")
        self.assertEqual((self.home / "build-mode").read_text().strip(), "700")
        archive = self.home / f"omdrop-{self.version}.tar.gz"
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertIn(f"sha256sums=('{digest}')", (self.home / "PKGBUILD").read_text())
        with tarfile.open(archive) as files:
            self.assertCountEqual(files.getnames(), [f"omdrop-plugin-{self.version}/{name}" for name in
                                   [source, "core/Cargo.lock", "share/airdrop-receiver.service", "Panel.qml"]])

    def test_git_build_uses_checkout_for_recipe_and_source_but_not_untracked_files(self):
        subprocess.run(["git", "init", "-q"], cwd=self.plugin, env=self.env, check=True)
        subprocess.run(["git", "add", "."], cwd=self.plugin, env=self.env, check=True)
        (self.plugin / "Panel.qml").write_text("working tree")
        (self.plugin / RECIPE / "omdrop.install").write_text("matching hook")
        private = self.plugin / "core/crates/omdrop-cli/src/private.rs"
        private.parent.mkdir(parents=True)
        private.write_text("not part of the package")
        self.pins.write_text(f"{SHA}  {self.package}\n")  # An untracked pin is not trusted.
        self.install()
        self.assertEqual((self.home / "omdrop.install").read_text(), "matching hook")
        with tarfile.open(self.home / f"omdrop-{self.version}.tar.gz") as files:
            panel = f"omdrop-plugin-{self.version}/Panel.qml"
            self.assertEqual(files.getnames(), [panel])
            self.assertEqual(files.extractfile(panel).read(), b"working tree")

    def test_failed_package_install_never_runs_setup(self):
        for repo in [self.wanted, ""]:
            with self.subTest(repo=repo):
                self.install(REPO=repo, INSTALL_EXIT="1", success=False)
                self.assertEqual(self.calls[-1].split()[0], "sudo" if repo else "build")
                self.assertNotIn("omdrop setup", self.calls)

    def test_setup_failure_is_reported_to_launcher(self):
        result = self.install(INSTALLED=self.wanted, SETUP_EXIT="7", success=False)
        self.assertEqual(result.returncode, 7)


if __name__ == "__main__":
    unittest.main()
