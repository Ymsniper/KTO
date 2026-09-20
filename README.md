# KTO - Kick Them Out

Point it at an SSID and it disconnects the devices on that network, including
ones that reconnect. You give it the network name; it finds the access point,
finds the clients, and picks a disconnection method that fits the network's
security.

The old versions only really worked against open-management WPA/WPA2. This one
handles PMF (802.11w) and WPA3 too, without needing the network password, using
frame-level techniques that don't rely on forging protected management frames.

> Authorized use only. Run this against networks you own or have written
> permission to test. Unauthorized deauthentication is illegal in most places.

## How it picks an attack

KTO reads the target's beacon and looks at the RSN information element to decide
what the network supports, then chooses:

- No PMF: deauthentication and disassociation frames, sent both directions
  (AP to client and client to AP). This is the classic attack and the most
  reliable when it applies.
- PMF or WPA3: three password-free vectors that don't rely on forging protected
  frames.
  - CSA beacons: a spoofed beacon from the AP carrying a Channel Switch
    Announcement that counts clients onto a dead channel. Beacons are never
    protected by 802.11w, so this reaches PMF and WPA3 clients.
  - CSA action frame to broadcast, same idea.
  - Anonymous reassociation: a reassociation request to the AP with a broadcast
    source address. Many APs answer by deauthenticating the broadcast address
    themselves, so the AP does the kick and management-frame protection never
    enters into it.

Use `--all-vectors` to fire everything regardless of what the AP advertises.

One honest caveat: WPA3 with PMF is built to resist forged management frames.
No unauthenticated attacker can guarantee a kick against it. These vectors are
best-effort and land on many real deployments, but "works on every network" is
not a promise anyone can make about WPA3.

## Build

Needs a Rust toolchain and `iw` (from iproute2 / the wireless tools) on the
target machine.

```
cargo build --release
```

The binary lands at `target/release/kto`. Run it as root.

## Usage

```
sudo ./target/release/kto -i wlan0 -t "CorpNet" --auto-monitor
```

Without `--auto-monitor` the interface has to already be in monitor mode. With
it, KTO switches the interface to monitor on start and back to managed on exit.
If you don't pass `-c`, it sweeps the common 2.4 and 5 GHz channels to find the
target, then locks onto its channel.

Many home routers advertise one SSID from two radios (2.4 GHz WPA2 and 5 GHz
WPA3, different BSSIDs) for band steering. KTO surveys every BSSID that carries
the SSID and, when more than one shows up, lists them with band and security and
asks which to attack. Pick the one your target device is actually on, or name it
up front with `-b`/`--bssid`. This matters: a client on the 5 GHz WPA3 BSSID
won't drop if you attack the 2.4 GHz WPA2 clone.

KTO only deauths clients it has seen transmit, so an idle device may never show
up on its own. If a specific device won't drop while others do, name it with
`--client <MAC>`; KTO will then hit it every round regardless. Check three
things: it's on the BSSID/band you're attacking, its MAC is the one you expect,
and, for the rare NIC that ignores deauth, try `--all-vectors` (which adds the
channel-switch and reassociation vectors even on plain WPA2).

More examples:

```
# already in monitor mode, lock to a known channel
sudo ./target/release/kto -i wlan0mon -t "CorpNet" -c 6

# band-steered SSID: target the exact AP the device is on
sudo ./target/release/kto -i wlan0mon -t "CorpNet" -b 62:a6:dd:6d:0a:24

# spare your own devices
sudo ./target/release/kto -i wlan0 -t "CorpNet" --auto-monitor -w AA:BB:CC:DD:EE:FF

# passive: list clients, send nothing
sudo ./target/release/kto -i wlan0mon -t "CorpNet" --scan-only

# throw every vector at it regardless of security
sudo ./target/release/kto -i wlan0mon -t "CorpNet" --all-vectors
```

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `-i`, `--interface` | required | Wireless interface |
| `-t`, `--target` | required | Target SSID |
| `-b`, `--bssid` | auto | Target one AP by BSSID (band-steered / multi-AP SSIDs) |
| `-c`, `--channel` | auto | Lock to a channel, skip the discovery sweep |
| `--client` | none | Always target these MACs, even if idle/unseen |
| `-w`, `--whitelist` | none | Comma-separated MACs to spare |
| `--whitelist-file` | none | File of MACs to spare, one per line (`#` comments) |
| `-n`, `--count` | 8 | Frames per burst, per vector |
| `-s`, `--sleep` | 0.05 | Seconds between attack rounds (small = continuous; raise to throttle) |
| `--reason` | 7 | Deauth reason code (1 unspecified, 4 inactivity, 7 class-3) |
| `--broadcast` | off | Also send broadcast deauth on non-PMF networks |
| `--scan-only` | off | Discover clients, send nothing |
| `--auto-monitor` | off | Enable monitor mode on start, restore on exit |
| `--csa-channel` | 14 | Channel the CSA vectors herd clients onto |
| `--all-vectors` | off | Fire every vector regardless of AP security |
| `--no-deauth` | off | Disable deauth/disassoc |
| `--no-csa` | off | Disable the channel-switch vectors |
| `--no-anon` | off | Disable anonymous reassociation |
| `--no-color` | off | Plain output |

The interface MAC is whitelisted automatically so KTO never targets itself.

## Stopping

Ctrl+C stops cleanly, prints a per-client burst summary, and restores the
interface to managed mode if KTO put it into monitor mode.

## License

MIT, see `LICENSE`.
