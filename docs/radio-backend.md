# Radio backends

Omdrop requires one backend that implements the [version 1 radio contract](../core/docs/backend-contract.md). The backend brings up `awdl0` and handles radio-specific work. The `omdrop` package supplies the sender, receiver, advertisers, and supervisor for every backend.

## Choose a backend

| Hardware | Backend | Requirements |
|---|---|---|
| Apple Silicon Macs with supported Broadcom Wi-Fi | [omdrop-awdl](https://github.com/netmojo-systems/omdrop-awdl) (`brcmfmac-awdl-dkms`) | Firmware AWDL through `brcmfmac`. Hooks require 0.10.0 or newer. Use `omdrop install-driver` for the version Omdrop requires. |
| Intel T2 Macs with Broadcom BCM4364 | [omdrop-kait2en-radio](https://github.com/23rd/omdrop-kait2en-radio) | KaiT2en kernel with AWDL support and `t2drop` in `awdl-only` mode. |
| Intel MacBooks with Broadcom BCM4360 | [omdrop-bcm4360](https://github.com/bydash-xyz/omdrop-bcm4360) | Broadcom `wl` driver and a 5 GHz access point on channel 149. Wi-Fi moves to that channel while Omdrop is visible. |
| Other [supported Wi-Fi cards](https://github.com/t4t5/owly#supported-hardware) | `omdrop-owl` from [Owly](https://github.com/t4t5/owly), 0.4.0 or newer | The hooks communicate with `owlyd` over D-Bus. Some cards disconnect from Wi-Fi while visible. |

The packages conflict. Except for omdrop-awdl, install and update the backend through its own package before using Omdrop. `omdrop install-driver` doesn't upgrade third-party backends.

## Check readiness

Run `omdrop doctor` or `omdrop doctor --json`. For backend details, run `/usr/lib/omdrop/radio/probe --json` as your regular user.

- The backend installs root-owned executables in `/usr/lib/omdrop/radio/`. A standalone discovery helper isn't sufficient.
- The probe must report `"hooks": 1` and `"hardware": true`. The `contract` string alone doesn't indicate hook support. If the hooks are missing or outdated, update the backend. If `hardware` is false, check the hardware requirements first.
- `missing` lists blockers in priority order. Give each a short `id` and a one-sentence `say` message. Omdrop reserves `driver`, `library`, `service`, and `firewall` for its own checks so the panel doesn't offer an unrelated fix for a backend problem.

The privileged supervisor, `/usr/lib/omdrop-core/omdrop-radio`, runs the hooks through a fixed interface. See the [hook reference](../core/docs/backend-contract.md) for arguments, permissions, output, timeouts, and conformance checks.

## omdrop-awdl's hooks

omdrop-awdl reports backend `awdl`. In addition to the probe's checks, `omdrop doctor` checks `brcmfmac-awdl-dkms` against the pinned version. If it's too old, `omdrop install-driver` updates it.

When `module` is `kernel`, the running kernel's `brcmfmac` already provides AWDL. The DKMS build stands aside, but the package still supplies the userspace helpers. Omdrop describes this as a helper update rather than a Wi-Fi driver update.
