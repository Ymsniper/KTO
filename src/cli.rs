use std::collections::HashSet;
use std::process::exit;

use crate::frames::REASON_CLASS3;
use crate::util::{parse_mac, Mac};

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct Config {
    pub interface: String,
    pub ssid: String,
    pub bssid: Option<Mac>,
    pub first: bool,
    pub clients: HashSet<Mac>,
    pub whitelist: HashSet<Mac>,
    pub channel: Option<u8>,
    pub count: u32,
    pub sleep: f64,
    pub reason: u16,
    pub broadcast: bool,
    pub scan_only: bool,
    pub auto_monitor: bool,
    pub all_vectors: bool,
    pub disable_deauth: bool,
    pub disable_csa: bool,
    pub disable_anon: bool,
    pub csa_channel: u8,
    pub no_tui: bool,
}

fn usage() -> String {
    format!(
        "KTO v{VERSION} - Kick Them Out (PMF-aware 802.11 disconnection)

USAGE:
    sudo kto -i <iface> -t <ssid> [options]

REQUIRED:
    -i, --interface <IFACE>   Monitor-mode interface (or add --auto-monitor)
    -t, --target <SSID>       Target network name

OPTIONS:
    -b, --bssid <MAC>         Target one AP by BSSID (for band-steered / multi-AP SSIDs)
    -f, --first               Attack the first matching AP found (skip the picker)
    -c, --channel <N>         Lock to a channel (skips the discovery sweep)
        --client <MACS>       Always target these client MACs, even if idle/unseen
    -w, --whitelist <MACS>    Comma-separated MACs to spare
        --whitelist-file <F>  File of MACs to spare, one per line (# = comment)
    -n, --count <N>           Frames per burst per vector (default 8)
    -s, --sleep <SECS>        Seconds between attack rounds (default 0.05, hammers
                              continuously; raise it to throttle)
        --reason <N>          Deauth reason code (default 7 = class-3-frame)
        --broadcast           Also use broadcast / AP-wide vectors (ignores the whitelist)
        --scan-only           Discover clients, send nothing
        --auto-monitor        Put the interface in monitor mode, restore on exit
        --csa-channel <N>     Channel the CSA attack herds clients to (default 14)
        --all-vectors         Fire every vector regardless of AP security
        --no-deauth           Disable deauth/disassoc vectors
        --no-csa              Disable channel-switch vectors
        --no-anon             Disable the anonymous reassociation vector
        --no-tui              Plain scrolling output instead of the live dashboard
        --no-color            Disable ANSI colour
    -h, --help                Show this help
    -V, --version             Show version

Vector selection (default): networks without PMF get deauth + disassoc;
PMF/WPA3 networks get CSA beacons + CSA action + anonymous reassociation,
none of which need the network password."
    )
}

fn next(args: &[String], i: &mut usize, flag: &str) -> String {
    *i += 1;
    if *i >= args.len() {
        eprintln!("error: {flag} needs a value");
        exit(2);
    }
    args[*i].clone()
}

fn add_macs(set: &mut HashSet<Mac>, csv: &str) {
    for raw in csv.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        match parse_mac(raw) {
            Some(m) => {
                set.insert(m);
            }
            None => eprintln!("warning: skipping invalid MAC: {raw}"),
        }
    }
}

pub fn parse() -> Config {
    let args: Vec<String> = std::env::args().collect();

    let mut interface = None;
    let mut ssid = None;
    let mut bssid = None;
    let mut first = false;
    let mut clients = HashSet::new();
    let mut whitelist = HashSet::new();
    let mut channel = None;
    let mut count = 8u32;
    let mut sleep = 0.05f64;
    let mut reason = REASON_CLASS3;
    let mut broadcast = false;
    let mut scan_only = false;
    let mut auto_monitor = false;
    let mut all_vectors = false;
    let mut disable_deauth = false;
    let mut disable_csa = false;
    let mut disable_anon = false;
    let mut csa_channel = 14u8;
    let mut no_tui = false;
    let mut color = true;

    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-i" | "--interface" => interface = Some(next(&args, &mut i, a)),
            "-t" | "--target" => ssid = Some(next(&args, &mut i, a)),
            "-b" | "--bssid" => {
                let v = next(&args, &mut i, a);
                bssid = Some(parse_mac(&v).unwrap_or_else(|| {
                    eprintln!("error: {a} expects a MAC, got {v}");
                    exit(2);
                }));
            }
            "-f" | "--first" => first = true,
            "-c" | "--channel" => channel = Some(parse_u8(&next(&args, &mut i, a), a)),
            "--client" => add_macs(&mut clients, &next(&args, &mut i, a)),
            "-w" | "--whitelist" => add_macs(&mut whitelist, &next(&args, &mut i, a)),
            "--whitelist-file" => {
                let path = next(&args, &mut i, a);
                match std::fs::read_to_string(&path) {
                    Ok(text) => {
                        for line in text.lines() {
                            let line = line.trim();
                            if line.is_empty() || line.starts_with('#') {
                                continue;
                            }
                            add_macs(&mut whitelist, line);
                        }
                    }
                    Err(e) => {
                        eprintln!("error: cannot read {path}: {e}");
                        exit(2);
                    }
                }
            }
            "-n" | "--count" => count = parse_u32(&next(&args, &mut i, a), a),
            "-s" | "--sleep" => sleep = parse_f64(&next(&args, &mut i, a), a),
            "--reason" => reason = parse_u32(&next(&args, &mut i, a), a) as u16,
            "--csa-channel" => csa_channel = parse_u8(&next(&args, &mut i, a), a),
            "--broadcast" => broadcast = true,
            "--scan-only" => scan_only = true,
            "--auto-monitor" => auto_monitor = true,
            "--all-vectors" => all_vectors = true,
            "--no-deauth" => disable_deauth = true,
            "--no-csa" => disable_csa = true,
            "--no-anon" => disable_anon = true,
            "--no-tui" => no_tui = true,
            "--no-color" => color = false,
            "-h" | "--help" => {
                println!("{}", usage());
                exit(0);
            }
            "-V" | "--version" => {
                println!("kto {VERSION}");
                exit(0);
            }
            other => {
                eprintln!("error: unknown argument: {other}\n");
                eprintln!("{}", usage());
                exit(2);
            }
        }
        i += 1;
    }

    crate::util::set_color(color);

    let interface = interface.unwrap_or_else(|| {
        eprintln!("error: -i/--interface is required\n\n{}", usage());
        exit(2);
    });
    let ssid = ssid.unwrap_or_else(|| {
        eprintln!("error: -t/--target is required\n\n{}", usage());
        exit(2);
    });

    Config {
        interface,
        ssid,
        bssid,
        first,
        clients,
        whitelist,
        channel,
        count,
        sleep,
        reason,
        broadcast,
        scan_only,
        auto_monitor,
        all_vectors,
        disable_deauth,
        disable_csa,
        disable_anon,
        csa_channel,
        no_tui,
    }
}

fn parse_u8(s: &str, flag: &str) -> u8 {
    s.parse().unwrap_or_else(|_| {
        eprintln!("error: {flag} expects a number, got {s}");
        exit(2);
    })
}

fn parse_u32(s: &str, flag: &str) -> u32 {
    s.parse().unwrap_or_else(|_| {
        eprintln!("error: {flag} expects a number, got {s}");
        exit(2);
    })
}

fn parse_f64(s: &str, flag: &str) -> f64 {
    s.parse().unwrap_or_else(|_| {
        eprintln!("error: {flag} expects a number, got {s}");
        exit(2);
    })
}
