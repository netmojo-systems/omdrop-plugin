# omdrop-core

The radio-independent half of Omdrop, AirDrop for Omarchy, in Rust: the `omdrop` command, the AirDrop receiver and sender, identity, the advertisers, and the one root entry point. It lives in `core/` of the [omdrop-plugin](https://github.com/netmojo-systems/omdrop-plugin) repository, beside the panel that uses it. A radio backend supplies the hooks that bring up `awdl0`; see [the backend contract](docs/backend-contract.md).

The `omdrop` package installs the Rust runtime and the panel assets together. `/usr/bin/omdrop` is the command for both the panel and the terminal. The panel and skill live in `/usr/share/omdrop`. See [installation](../README.md#install).

The Intel T2 MacBook Pro (BCM4364) verification used stock omdrop-core with omdrop-kait2en-radio ([#146](https://github.com/netmojo-systems/omdrop-plugin/issues/146), [#162](https://github.com/netmojo-systems/omdrop-plugin/issues/162)). This verifies that backend, not the 1.0 package upgrade.

## Programs

|Installed as|Crate|Runs as|
|---|---|---|
|`/usr/bin/omdrop`|`omdrop-cli`|user|
|`/usr/lib/omdrop-core/omdrop-receiver`|`omdrop-receiver`|user (systemd user unit)|
|`/usr/lib/omdrop-core/send-to-peer`|`omdrop-send`|user|
|`/usr/lib/omdrop-core/airdrop-send`|`omdrop-send`|user|
|`/usr/lib/omdrop-core/omdrop-radio`|`omdrop-radio`|root, through polkit action `org.omarchy.omdrop.radio`|
|`/usr/lib/omdrop-core/omdrop-adv`|`omdrop-adv`|root (and user for the `ble` wake)|

Libraries:

- `omdrop-identity`: the [identity contract](https://github.com/netmojo-systems/omdrop-awdl/blob/main/docs/identity-contract.md), the kernel-keyring cache, the disk and self-signed identities, the 1Password lifecycle, and bounded plist parsing (`safeplist`) for every crate that reads a plist it did not write. Passes the shared `identity-vectors.json`.
- `omdrop-proto`: TLS, DVZip and cpio, HTTP framing, the Contacts Only policy, and debug dumps.

The runtime parses archives in Rust and limits plist size, count, and depth. The root helper runs radio hooks with a fixed, cleared environment.

## Build

Needs Rust 1.88 or newer, the `rust-version` in `Cargo.toml`.

```bash
cargo build --release --workspace
```

To build and install the full package from your checkout, run `./bin/install-omdrop --local-build` from the repository root as an ordinary user. Run `/usr/bin/omdrop setup` for each user who needs the panel.

`omdrop-radio` requires [version 1 backend hooks](docs/backend-contract.md) in `/usr/lib/omdrop/radio/`. The probe must report `"hooks": 1` and supported hardware. See [radio backends](../docs/radio-backend.md) for omdrop-awdl, omdrop-kait2en-radio, omdrop-bcm4360, and omdrop-owl.

## Test

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Run the tests as an ordinary user, never as root or namespace root: `omdrop-radio`'s test seam is disabled for uid 0, and the identity code switches to root mode. Some tests need `openssl`, `dbus-daemon` and unprivileged user namespaces; tests that cannot set these up skip. Tests never touch Bluetooth, the real keyring or the live identity.

On a machine with a live `awdl0`, run the suite in its own network namespace, mapped back to a non-root uid:

```bash
unshare -rnm sh -c 'mount -t sysfs none /sys && ip link set lo up &&
  exec unshare --user --map-user=1001 --map-group=1001 cargo test --offline --workspace'
```

Keep `CARGO_TARGET_DIR` on disk. Where `/tmp` is tmpfs, a target directory there holds several gigabytes of RAM.

For the standalone installer, run `python3 -m unittest tests/test_install.py` from the repository root.

Fuzzing: `fuzz/` has cargo-fuzz targets for the archive decoder, extraction, the plist parser and HTTP request parsing. The corpus and crash inputs stay local, out of the repository, because the marketplace's security scan cannot process them. The targets need a nightly toolchain:

```bash
cd fuzz && cargo +nightly fuzz run cpio_extract -- -max_total_time=300
```

## Licence

MIT. See [LICENSE](LICENSE).
