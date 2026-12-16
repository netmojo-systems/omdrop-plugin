# Omdrop

AirDrop for [Omarchy](https://omarchy.org), on Macs and PCs. Send and receive files and web links with nearby iPhones, iPads, and Macs, in both Everyone and Contacts Only mode.

![Omdrop: AirDrop for Omarchy, on Macs and PCs. The panel shows the device header and switch, nearby devices above a signal-strength radar, and rows for Received, Visible for, Receive from, and Settings.](preview.png)

## Requirements

Omdrop needs a radio backend package to provide `awdl0` (AWDL, the Wi-Fi link AirDrop runs on). Backends conflict with each other, so install one for your hardware:

| Hardware | Radio backend | Notes |
| --- | --- | --- |
| Apple Silicon Macs with Broadcom Wi-Fi (M1, M2) | [omdrop-awdl](https://github.com/netmojo-systems/omdrop-awdl) | Uses AWDL in Wi-Fi firmware; installed on first use. See [Hardware Compatibility](https://github.com/netmojo-systems/omdrop-awdl/blob/main/README.md#hardware-compatibility). |
| Intel Macs with T2 and Broadcom BCM4364 (for example, 2018 MacBook Pro) | [omdrop-kait2en-radio](https://github.com/23rd/omdrop-kait2en-radio) | Runs `t2drop` in `awdl-only` mode on a KaiT2en AWDL-capable kernel. Install before the plugin; uses `omdrop-core`. |
| Intel MacBooks with Broadcom BCM4360 (2013–2017) | [omdrop-bcm4360](https://github.com/bydash-xyz/omdrop-bcm4360) | Software AWDL over `wl`. Install before the plugin; requires a 5 GHz channel 149 access point while visible. |
| PCs with other Wi-Fi cards | omdrop-owl ([Owly](https://github.com/t4t5/owly)) | Software AWDL via `owlyd`. Install before the plugin; see [Supported hardware](https://github.com/t4t5/owly#supported-hardware). |

See [docs/radio-backend.md](docs/radio-backend.md) for what a backend provides. [LocalSend](https://localsend.org), which ships with Omarchy, is an open alternative that requires its app on every device.

## Install

```bash
omarchy plugin add https://github.com/netmojo-systems/omdrop-plugin.git
```

Answer yes when prompted to enable the plugin. The icon (a triangle dropping into a box) appears on the right of the bar. To move it, run `omarchy bar move netmojo.omdrop --section center`.

With a backend that ships contract v1 hooks (`omdrop-awdl` 0.10.0+, `omdrop-kait2en-radio`, `omdrop-bcm4360`, or `omdrop-owl` 0.4.0+), install `omdrop-core` (the Rust implementation) with Omdrop off:

```bash
omdrop install-core
```

On first use, the panel opens a terminal that asks for your password to install any missing receiver packages, build the Wi-Fi driver on Apple Silicon Macs, and add the UFW rule for TCP 8771 on `awdl0`.

<details>
<summary>Install from the <code>omdrop</code> package, and <code>omdrop-core</code> details</summary>

### From the `omdrop` package

The `omdrop` package installs the plugin and `omdrop-core` together (pending merge of [omacom/omarchy-pkgs#1536](https://github.com/omacom/omarchy-pkgs/pull/1536)). Until it lands in Omarchy's package repository, build and install it from this repository's `PKGBUILD`:

```bash
git clone https://github.com/netmojo-systems/omdrop-plugin.git
cd omdrop-plugin/omarchy-pkgs/pkgbuilds/omdrop
makepkg -si
/usr/bin/omdrop setup       # once per user: adds the widget to the bar
```

Run `/usr/bin/omdrop setup` the first time so an earlier `~/.local/bin/omdrop` install doesn't shadow it. `setup` asks before replacing an existing plugin copy and moves it to the trash. The radio backend still comes from its own package (`brcmfmac-awdl-dkms`, `omdrop-kait2en-radio`, `omdrop-bcm4360`, or `omdrop-owl`).

### How `omdrop` selects `omdrop-core`

- `omdrop` (`~/.local/bin/omdrop`, created by `omdrop setup` or the first `omdrop on`) is always the plugin's entry point. `omdrop-core`'s own binary sits at `/usr/lib/omdrop-core/omdrop`, off `PATH`.
- When `omdrop-core` is installed and meets this release's minimum version, and the backend ships contract v1 hooks (`/usr/lib/omdrop/radio/`), `omdrop` hands every command to `omdrop-core`.
- `omdrop setup`, `omdrop doctor`, and `omdrop install-core` offer `omdrop-core` with `omdrop-awdl` and any backend whose probe reports `"hooks": 1` on supported hardware ([#73](https://github.com/netmojo-systems/omdrop-plugin/issues/73), [#169](https://github.com/netmojo-systems/omdrop-plugin/pull/169)). With `omdrop-owl` older than 0.4.0, update it first.
- Without `omdrop-core` or hooks, or with an older `omdrop-core`, the bash and Python fallback runs and `omdrop doctor` explains how to update.
- Set `OMDROP_IMPLEMENTATION=python` to force the bash and Python fallback, or `OMDROP_IMPLEMENTATION=rust` to require `omdrop-core`.
- Run `omdrop --version` to include both plugin and `omdrop-core` versions in bug reports.

</details>

## Upgrade

```bash
omarchy plugin update netmojo.omdrop --yes   # fetch the latest release (--yes skips the diff pager)
omarchy-restart-shell                        # reload the bar panel
omdrop install-core                          # update omdrop-core if your backend supports it
omdrop install-driver                        # on Apple Silicon Macs, update the driver if needed
```

Run `omdrop install-core` before `omdrop install-driver` so `omdrop-core` checks the driver pin. Both commands are no-ops when current, and `omdrop install-core` requires Omdrop to be off. On PCs and Intel Macs, update the radio backend through its own package. If Omdrop was on during an upgrade, turn it off and on again to restart the receiver.

## Receive files

Click the bar icon to open the panel. The header shows the name Apple devices see, Omdrop's state, and the on/off switch (right-clicking the bar icon also toggles receiving).

- **Received** lists the five newest files received since you signed in, with transfer start times (hover for the full timestamp).
- **Visible for** shows the time left and lets you choose one file, a timed window, or until turned off.
- **Receive from** switches between **Everyone** and **Contacts only** and manages your known-senders list.
- **Settings** holds **Name** (default: hostname), **Save to** (default: `~/Downloads`), **Ask to receive** (default: off), and **Open links** (default: **Never**).

Received files are saved, copied to the clipboard, and announced in a notification; clicking the notification opens the file. Shared links arrive as `.url` or `.webloc` files, and only `http` and `https` links open (other schemes such as `file://` or `smb://` are refused).

With `omdrop-core`:

- **Open links** (`omdrop open-links never|contacts|always`) controls whether received web links also open in your browser automatically: **Never** (default), **Contacts** (verified known senders, even in Everyone mode), or **Always** (anyone nearby while visible to Everyone). Auto-opening is capped at 15 links per minute; with **Ask to receive** on, links open only after you accept.
- **Ask to receive** (`omdrop receive-mode ask|auto`) plays a chime and shows a notification with **Accept** and **Decline** before saving anything.

<details>
<summary>Keyboard shortcuts, Ask to receive rules, and sleep behaviour</summary>

### Keyboard shortcuts

| Key | Action |
| --- | --- |
| `j` / `k` or `↑` / `↓` | Move highlight through the switch, rows, and open row items |
| `Enter` / `Space` | Activate highlighted item (or toggle Omdrop when nothing is highlighted) |
| `h` / `l` | Adjust **Visible for** slider; on a highlighted received file, show (`l`) or hide (`h`) its full timestamp |
| `d` / `n` | Toggle Omdrop (`d`); open **Send a file** (`n`) |
| `x` / `Delete` | Remove a highlighted known sender (asks before removing) |
| `Escape` | Close the panel |

### Ask to receive details (`omdrop-core`)

- Only **Accept** accepts. **Decline**, closing the notification, a 45-second timeout, or a notification failure all refuse the transfer. Clicking the notification body does nothing. Check outcomes with `journalctl --user -u airdrop-receiver`.
- On Omarchy, timed-out or sender-cancelled requests stay on screen with their buttons removed, and notifications appear under Do Not Disturb. Other desktops need `notify-send` (`libnotify`) and a notification daemon with action buttons.
- After you accept, only the offered files (up to their reported sizes) are stored; mismatched uploads and transfers mixing files and links are refused. The displayed sender name is unverified.
- One request is handled at a time (concurrent senders are refused), and Contacts Only still filters first.

### Sleep and wake

If the computer sleeps while Omdrop is on, `omdrop-core` restores the window on wake (the Python fallback leaves it off). On a Mac, the radio takes 20 seconds to 2 minutes to return and the panel shows **Waking the radio**. Sleep time doesn't count against a timed window. A window that can't be restored, or whose 1Password identity expired during sleep, turns off.

</details>

## Send files

Open **Send a file** (or press `n`) in the panel. If Omdrop is off, this turns it on so the radio can hear nearby devices.

- The radar shows nearby devices as dots; brighter and nearer the centre means a stronger signal, not direction or distance.
- Named devices appear above the radar and ping as the sweep passes (mute with the speaker icon).
- Click a name or dot to choose one or more files. They go as a single transfer; the row shows progress and **×** cancels the send.

While **Send a file** is open, Omdrop asks nearby devices for their names and briefly announces your Apple ID over Bluetooth so Contacts Only devices answer. A Mac answers immediately; an iPhone listens in short bursts, so Omdrop retries for 30 seconds while waking it over Bluetooth (opening a share sheet on the phone wakes it immediately). Sending to a Contacts Only device requires an Apple-issued identity; otherwise set the recipient to **Everyone**.

To send files directly from the Flea file manager's context menu, use [flea-omdrop](https://github.com/netmojo-systems/flea-omdrop) on Macs (native Omdrop AirDrop integration), or upstream [Flea](https://github.com/thisisgm/flea) with Owly on PCs.

## Command line

```bash
omdrop on 15                      # visible to everyone for 15 minutes
omdrop on -c 10m                  # Contacts Only, for 10 minutes
omdrop on once                    # until one file arrives
omdrop off                        # refuses while a send is running; --force stops anyway
omdrop status
omdrop received                   # five newest files received since login (omdrop-core)
omdrop doctor                     # check backend, firewall, and setup readiness
omdrop name "Study Mac"
omdrop dir ~/Drops
omdrop limit 30                   # largest transfer, as % of free disk space (1–90, default 30)
omdrop peers -n                   # nearby devices, with names
omdrop send ~/photo.jpg MyMac     # by name, or --to part of an address
omdrop send ~/a.jpg ~/b.pdf MyMac # several files, accepted once
omdrop send "Studio Mac" https://omarchy.org/
omdrop send --wait 120 ~/photo.jpg iPhone
omdrop send --verbose ~/photo.jpg # protocol log, for bug reports
omdrop skill install              # link the AI agent skill (never installed automatically)
```

Aliases: `start` = `on`, `stop` = `off`, `list` = `peers`, `vis`/`viz` = `visibility`. Run `omdrop help` for all commands.

`omdrop send` accepts `http` and `https` links (and `.webloc`/`.url` files containing web links), sent separately from files. For a named recipient, it searches for up to two minutes and turns Omdrop on first if it's off (with `omdrop-core`, cancelling before that start finishes undoes it).

<details>
<summary>Lookup rules, progress output, environment variables, and agent skill details</summary>

- **Exact-match selection:** with `omdrop-core` running its own sender or `omdrop-awdl` 0.10.1+, the first device whose whole name matches is chosen as soon as it answers. Partial matches, other senders, and the bash/Python fallback wait for the full lookup (preferring exact matches over substrings, and requiring `--to ADDRESS` if several match). An unfinished lookup sends nothing.
- **Progress output:** `omdrop-core`'s `omdrop send` writes `\r<sent> / <total> bytes` to stderr (at most every 100 ms and at completion), matching `owly send` for file-manager progress bars.
- **`OMDROP_NAME_WAIT`:** sets the discovery timeout in decimal seconds (`1`–`2147483647`, default `120`; stopping lookup processes can take up to 2 s more). `--wait` controls the separate receiver-wake wait after discovery.
- **`OMDROP_UPLOAD_RTO_CAP=1`:** caps TCP resend backoff during uploads at 1.3 s and gives up after 120 s without acknowledgement (default off; requires Linux 6.15+). `0`, empty, or unset leaves TCP untouched; other values are refused.
- **`omdrop peers -n`:** `(no response)` means nothing answered on the AirDrop port; `(anonymous)` means the device withheld its name. Pass `--no-wake` to skip the Bluetooth announcement. With `omdrop-core`, learned names are cached for 30 minutes in `$XDG_RUNTIME_DIR/omdrop/peer-names.json`, and concurrent lookups serialize rather than probing in parallel.
- **`omdrop skill install` / `remove`:** links `skills/omdrop` into each existing `~/.agents/skills`, `~/.claude/skills`, `~/.codex/skills`, and `~/.pi/agent/skills` directory. Existing entries are replaced only if they are dangling links or links into a plugin's `skills/omdrop`.

</details>

## Contacts Only

```bash
omdrop senders add you@icloud.com   # an Apple ID email or phone number
omdrop visibility contacts
omdrop visibility everyone          # back to the default
```

You can also switch modes and add or remove senders from the panel's **Receive from** row; changes apply to the next transfer without restarting.

A sender is accepted only if Apple's signature on their identity record is valid, the record matches the TLS certificate, and one of its identifiers is on your list. An empty list refuses everyone. Hiding from non-contacts at discovery is best-effort (someone replaying a known contact's record can see you, but still can't send). Identifiers are stored in plain text for editing and hashed for comparison, never logged.

## Your AirDrop identity

Run `omdrop identity` to see which identity is active:

| Identity | Storage | What it allows |
| --- | --- | --- |
| Self-signed | `~/.omdrop/keys/certificate.self-signed.pem` and `key.self-signed.pem` (auto-created) | Receive from everyone or known senders; send to **Everyone** devices (listed under Other Devices). |
| Apple, on disk | `~/.omdrop/keys/certificate.pem`, `key.pem`, `validation_record.cms` | The same, plus sending to **Contacts Only** devices (listed under My Devices on your own devices). |
| Apple, in 1Password (recommended) | 1Password item, cached in kernel memory while in use | The same as on disk, without keeping the private key on disk. |

<details>
<summary>Obtaining an Apple-issued identity</summary>

Omdrop does not obtain or register an Apple-issued identity for you, and **the 1Password import command only stores an existing identity**.

The certificate, private key, and validation record come from a Mac signed into your own Apple Account. For this project's testing, extracting them required temporarily disabling System Integrity Protection in macOS Recovery, attaching Frida to `sharingd` during a live AirDrop transfer, and re-enabling SIP afterwards. This project does not document or automate those steps.

Anyone holding these keys can present themselves as you over AirDrop. Use only an identity from a device and account you control, and never share these files in issues or logs.

</details>

<details>
<summary>Store your Apple identity in 1Password</summary>

1. Install the [1Password CLI](https://developer.1password.com/docs/cli/get-started/) and open the 1Password app.
2. Enable **Settings → Security → Unlock using system authentication** and **Settings → Developer → Integrate with 1Password CLI** (requires a running polkit authentication agent).
3. Move the identity off disk:

   ```bash
   omdrop identity 1password import
   ```

   This creates **Omdrop AirDrop identity** in 1Password, verifies the copy, and deletes the files in `~/.omdrop/keys` only when identical. Use `--vault NAME` to pick a vault, or `omdrop identity 1password use ITEM` on another computer.

Omdrop fetches the identity on `omdrop on` and caches it in kernel memory for 12 hours (configurable via `identity_cache_hours=1..24` in `~/.config/omdrop/settings`; windows expire at most 24 hours after fetch). If 1Password is unavailable or you dismiss its prompt, that window falls back to the self-signed identity with a notification. Only approve 1Password prompts you triggered.

| Command | Effect |
| --- | --- |
| `omdrop identity unlock` | Fetch into the cache now (for example, at login). |
| `omdrop identity lock` | Turn Omdrop off and clear the cache. |
| `omdrop identity 1password off` | Stop using 1Password (keeps the item in 1Password). |

**Cache limits:** the cached identity lives in kernel memory (cleared on reboot or expiry, not on logout if systemd lingering is enabled). Any process running as your user (or root) can read it. While receiving, the receiver holds the key in memory with core dumps disabled, and `identity lock` stops the receiver before clearing the cache.

</details>

## Privileges

- **Radio helper (root via `pkexec`):** configuring AWDL requires root. The polkit policy allows passwordless execution from your active desktop session and requires an administrator password from remote or inactive sessions.
- **Receiver (your user):** runs as you, closes any non-`awdl0` connection before TLS, and enforces a default cap of 30% of free disk space (keeping at least 1 GiB free).
- **Firewall:** adds one UFW rule allowing TCP 8771 on `awdl0` from `fe80::/10` only. If UFW blocks incoming traffic without a matching rule, `omdrop doctor` and the panel report it.

<details>
<summary>Polkit actions, firewall checks, OpenDrop migration, and debug dumps</summary>

- **Polkit actions:** with `omdrop-core`, `/usr/lib/omdrop-core/omdrop-radio` runs under `org.omarchy.omdrop.radio` and executes backend hooks in `/usr/lib/omdrop/radio/`. Without `omdrop-core`, `/usr/lib/omdrop/omdrop-discoverable` runs under `org.omarchy.omdrop.discover` (`omdrop-awdl`), `io.github.bydash-xyz.omdrop-bcm4360.discover` (`omdrop-bcm4360`), or `io.github.t4t5.omdrop-owl.discover` (`omdrop-owl`).
- **UFW check:** `omdrop doctor` and the panel read `/etc/default/ufw`, `/etc/ufw/ufw.conf`, and `/etc/ufw/user6.rules` without root.
- **OpenDrop migration:** if `~/.opendrop/keys` exists and `~/.omdrop` doesn't, Omdrop copies it once and leaves `~/.opendrop` untouched.
- **Debug dumps:** off by default. `omdrop send --verbose` writes redacted dumps (validation records and certificates replaced by their sizes) to `$XDG_RUNTIME_DIR/omdrop/debug`.

</details>

## Remove

```bash
omdrop firewall remove
omdrop links remove
omdrop skill remove
omdrop identity lock                # clear a cached identity
omarchy plugin remove netmojo.omdrop
sudo pacman -R omdrop-core          # if installed
sudo pacman -R brcmfmac-awdl-dkms   # or omdrop-kait2en-radio, omdrop-bcm4360, omdrop-owl
rm -rf ~/.omdrop                    # this computer's AirDrop identity
```

## Known limitations

- Folders can't be sent; compress one first.
- iOS shows a refused Contacts Only transfer as "Waiting..." rather than an error.

## Contributing

[Open an issue](https://github.com/netmojo-systems/omdrop-plugin/issues) or [pull request](https://github.com/netmojo-systems/omdrop-plugin/pulls); see [CONTRIBUTING.md](CONTRIBUTING.md) for required setup info, hardware evidence, and tests. All new development goes into [omdrop-core](core/README.md) (`core/`).

## Trademark

"AirDrop" is a trademark of Apple Inc. Omdrop is an independent project, not affiliated with or endorsed by Apple.

## License

MIT. See [LICENSE](LICENSE).
