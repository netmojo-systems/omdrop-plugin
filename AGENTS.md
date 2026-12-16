# Notes for coding agents

Read [CONTRIBUTING.md](CONTRIBUTING.md) before making any code change. It lists what a pull request needs: the problem, your setup, evidence from real hardware, and tests. Those rules apply to agents as much as to people.

## Runtime and packaging

- **Develop the runtime in `core/`.** `omdrop-cli` owns `/usr/bin/omdrop`, including the link handler and file chooser. Keep the panel's command arguments, JSON responses, settings, and exit codes compatible.
- **Keep installation separate from runtime.** The Marketplace copy's `bin/install-omdrop` installs the unified `omdrop` package before a CLI exists. `omdrop setup` links `/usr/share/omdrop` into the user's plugins directory and asks before replacing an existing copy.
- **Never run a checkout as root or point polkit or a systemd unit at it.** Only `/usr/lib/omdrop-core/omdrop-radio` runs through polkit. Radio backends supply [version 1 hooks](core/docs/backend-contract.md). Propose contract changes in an issue first.
- **Test as an ordinary user.** In `core/`, run `cargo test --workspace --locked`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, and `cargo fmt --check`. For installation changes, run `python3 -m unittest discover -s tests` from the repository root.
- **Keep release versions together** in `manifest.json`, the Cargo workspace and lockfile, and `omarchy-pkgs/pkgbuilds/omdrop/PKGBUILD`. Pin the release archive and both architecture packages after tagging. Update `DRIVER_COMMIT`, `DRIVER_VERSION`, and the literal checkout revision together in `core/crates/omdrop-cli/src/driver.rs`.

## Safety

- **Don't touch a live radio.** Tests must not depend on the machine they run on, and must not transmit. The Rust tests that run the real sender do so in a private network namespace and skip where one is unavailable; keep it that way.
- **The receiver handles untrusted input.** Anything nearby can send to it in Everyone mode. A change there must keep the existing size, member and disk limits, and say what a hostile sender could do with the new code path (CONTRIBUTING.md, "Receiver changes").
- **Logs and dumps can identify people.** Follow CONTRIBUTING.md, "Before you share logs", before pasting any into an issue or pull request.
