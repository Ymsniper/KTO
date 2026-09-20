//! Minimal 802.11 parsing: enough to discover the target AP (SSID, channel,
//! RSN security) and to spot associated clients from data frames.

use crate::util::Mac;

pub struct BeaconInfo {
    pub bssid: Mac,
    pub ssid: String,
    pub channel: u8,
    pub pmf: bool,
    pub wpa3: bool,
    pub rsn_ie: Vec<u8>, // raw element bytes (id, len, data), empty if none
}

fn radiotap_len(buf: &[u8]) -> usize {
    if buf.len() < 4 {
        return 0;
    }
    u16::from_le_bytes([buf[2], buf[3]]) as usize
}

/// Return the 802.11 frame slice (after the radiotap header), or None.
fn dot11(buf: &[u8]) -> Option<&[u8]> {
    let off = radiotap_len(buf);
    if off == 0 || off + 24 > buf.len() {
        return None;
    }
    Some(&buf[off..])
}

fn addr(frame: &[u8], start: usize) -> Mac {
    let mut m = [0u8; 6];
    m.copy_from_slice(&frame[start..start + 6]);
    m
}

/// Parse RSN element contents (bytes after id+len) into (pmf, wpa3).
fn parse_rsn(data: &[u8]) -> (bool, bool) {
    // version(2) group(4) pw_count(2) pw*4 akm_count(2) akm*4 caps(2)
    if data.len() < 8 {
        return (false, false);
    }
    let mut off = 2 + 4;
    let pw_count = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
    off += 2 + pw_count * 4;
    if off + 2 > data.len() {
        return (false, false);
    }
    let akm_count = u16::from_le_bytes([data[off], data[off + 1]]) as usize;
    off += 2;

    let mut wpa3 = false;
    for _ in 0..akm_count {
        if off + 4 > data.len() {
            return (false, wpa3);
        }
        let oui = &data[off..off + 3];
        let suite = data[off + 3];
        if oui == [0x00, 0x0f, 0xac] && (suite == 8 || suite == 9) {
            wpa3 = true; // SAE / FT-SAE
        }
        off += 4;
    }

    let pmf = if off + 2 <= data.len() {
        let caps = u16::from_le_bytes([data[off], data[off + 1]]);
        caps & 0x00c0 != 0 // MFPC (0x80) or MFPR (0x40)
    } else {
        false
    };
    (pmf, wpa3)
}

/// Parse a beacon (or probe response) into target info. Returns None for any
/// other frame or a malformed one.
pub fn parse_beacon(buf: &[u8]) -> Option<BeaconInfo> {
    let f = dot11(buf)?;
    let subtype = (f[0] >> 4) & 0x0f;
    let ftype = (f[0] >> 2) & 0x03;
    if ftype != 0 || (subtype != 8 && subtype != 5) {
        return None; // not a beacon / probe response
    }

    let bssid = addr(f, 10); // addr2 = source = AP
    let mut pos = 24 + 12; // header + fixed params (timestamp, interval, caps)
    if pos > f.len() {
        return None;
    }

    let mut ssid: Option<String> = None;
    let mut channel: u8 = 0;
    let mut pmf = false;
    let mut wpa3 = false;
    let mut rsn_ie: Vec<u8> = Vec::new();

    while pos + 2 <= f.len() {
        let id = f[pos];
        let len = f[pos + 1] as usize;
        let dstart = pos + 2;
        if dstart + len > f.len() {
            break;
        }
        let data = &f[dstart..dstart + len];
        match id {
            0 => ssid = Some(String::from_utf8_lossy(data).to_string()),
            3 if len >= 1 => channel = data[0],
            48 => {
                let (p, w) = parse_rsn(data);
                pmf = p;
                wpa3 = w;
                rsn_ie = f[pos..dstart + len].to_vec();
            }
            _ => {}
        }
        pos = dstart + len;
    }

    Some(BeaconInfo {
        bssid,
        ssid: ssid?,
        channel,
        pmf,
        wpa3,
        rsn_ie,
    })
}

/// If this is a data frame tied to `bssid`, return the client MAC involved.
pub fn data_client(buf: &[u8], bssid: &Mac) -> Option<Mac> {
    let f = dot11(buf)?;
    let ftype = (f[0] >> 2) & 0x03;
    if ftype != 2 {
        return None; // only data frames indicate an associated client
    }
    let to_ds = f[1] & 0x01 != 0;
    let from_ds = f[1] & 0x02 != 0;
    let a1 = addr(f, 4);
    let a2 = addr(f, 10);

    let client = match (to_ds, from_ds) {
        // client -> AP: addr1 = BSSID, addr2 = client
        (true, false) if &a1 == bssid => a2,
        // AP -> client: addr1 = client, addr2 = BSSID
        (false, true) if &a2 == bssid => a1,
        _ => return None, // wrong BSSID, WDS, or ad-hoc
    };

    // Ignore group-addressed traffic (multicast/broadcast); it isn't a station.
    if client[0] & 0x01 != 0 {
        return None;
    }
    Some(client)
}

/// Client MAC from a data frame, or from an association / authentication /
/// deauth management frame tied to `bssid`. Catching management frames means a
/// client kicked before it ever sends data (common under a broadcast attack)
/// still shows up, and its reconnect attempts keep its "last seen" fresh.
pub fn client_of(buf: &[u8], bssid: &Mac) -> Option<Mac> {
    if let Some(c) = data_client(buf, bssid) {
        return Some(c);
    }
    let f = dot11(buf)?;
    if (f[0] >> 2) & 0x03 != 0 {
        return None; // not a management frame
    }
    // (re)assoc req/resp, auth, disassoc, deauth: addr3 is the BSSID and the
    // client is the other address. Beacons/probes/actions are excluded.
    match (f[0] >> 4) & 0x0f {
        0 | 1 | 2 | 3 | 10 | 11 | 12 => {}
        _ => return None,
    }
    let a1 = addr(f, 4);
    let a2 = addr(f, 10);
    if &addr(f, 16) != bssid {
        return None;
    }
    let client = if &a1 == bssid {
        a2
    } else if &a2 == bssid {
        a1
    } else {
        return None;
    };
    if client[0] & 0x01 != 0 || &client == bssid {
        return None;
    }
    Some(client)
}

#[cfg(test)]
mod tests {
    use super::*;

    // 8-byte radiotap stub (version, pad, len=8, empty present bitmap).
    const RT: [u8; 8] = [0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
    const BSSID: Mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn beacon_with_rsn() -> Vec<u8> {
        let mut f = RT.to_vec();
        f.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // fc + duration
        f.extend_from_slice(&[0xff; 6]); // addr1
        f.extend_from_slice(&BSSID); // addr2 = source AP
        f.extend_from_slice(&BSSID); // addr3
        f.extend_from_slice(&[0x00, 0x00]); // seq
        f.extend_from_slice(&[0u8; 8]); // timestamp
        f.extend_from_slice(&[0x64, 0x00]); // interval
        f.extend_from_slice(&[0x31, 0x04]); // capability
        f.extend_from_slice(&[0x00, 0x04, b't', b'e', b's', b't']); // SSID "test"
        f.extend_from_slice(&[0x03, 0x01, 0x06]); // DS param, channel 6
                                                  // RSN: PSK/CCMP, MFP-capable
        f.extend_from_slice(&[
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x80, 0x00,
        ]);
        f
    }

    #[test]
    fn parses_beacon_fields_and_pmf() {
        let bi = parse_beacon(&beacon_with_rsn()).expect("should parse");
        assert_eq!(bi.bssid, BSSID);
        assert_eq!(bi.ssid, "test");
        assert_eq!(bi.channel, 6);
        assert!(bi.pmf);
        assert!(!bi.wpa3);
        assert!(!bi.rsn_ie.is_empty());
    }

    #[test]
    fn detects_wpa3_sae_akm() {
        let mut f = RT.to_vec();
        f.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]);
        f.extend_from_slice(&[0xff; 6]);
        f.extend_from_slice(&BSSID);
        f.extend_from_slice(&BSSID);
        f.extend_from_slice(&[0x00, 0x00]);
        f.extend_from_slice(&[0u8; 8]);
        f.extend_from_slice(&[0x64, 0x00]);
        f.extend_from_slice(&[0x31, 0x04]);
        f.extend_from_slice(&[0x00, 0x02, b'w', b'3']);
        // RSN with SAE AKM (suite 8) and MFPR set
        f.extend_from_slice(&[
            0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, 0xc0, 0x00,
        ]);
        let bi = parse_beacon(&f).expect("should parse");
        assert!(bi.wpa3);
        assert!(bi.pmf);
    }

    #[test]
    fn extracts_client_from_data_frame() {
        let client: Mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let mut f = RT.to_vec();
        f.extend_from_slice(&[0x08, 0x01]); // data frame, to_ds
        f.extend_from_slice(&[0x00, 0x00]); // duration
        f.extend_from_slice(&BSSID); // addr1 = BSSID
        f.extend_from_slice(&client); // addr2 = client
        f.extend_from_slice(&[0x11; 6]); // addr3
        f.extend_from_slice(&[0x00, 0x00]); // seq
        assert_eq!(data_client(&f, &BSSID), Some(client));
        assert_eq!(data_client(&f, &[0x99; 6]), None);
    }

    #[test]
    fn ignores_multicast_destination() {
        let mut f = RT.to_vec();
        f.extend_from_slice(&[0x08, 0x02]); // data frame, from_ds (AP -> dest)
        f.extend_from_slice(&[0x00, 0x00]); // duration
        f.extend_from_slice(&[0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb]); // addr1 = multicast
        f.extend_from_slice(&BSSID); // addr2 = BSSID
        f.extend_from_slice(&BSSID); // addr3
        f.extend_from_slice(&[0x00, 0x00]); // seq
        assert_eq!(data_client(&f, &BSSID), None);
    }

    #[test]
    fn client_of_catches_auth_frame() {
        let client: Mac = [0x30, 0x05, 0x05, 0x4a, 0xef, 0x89];
        let mut f = RT.to_vec();
        f.extend_from_slice(&[0xb0, 0x00]); // management, authentication
        f.extend_from_slice(&[0x00, 0x00]); // duration
        f.extend_from_slice(&BSSID); // addr1 = AP
        f.extend_from_slice(&client); // addr2 = client
        f.extend_from_slice(&BSSID); // addr3 = BSSID
        f.extend_from_slice(&[0x00, 0x00]); // seq
        assert_eq!(client_of(&f, &BSSID), Some(client));
        // data_client alone ignores management frames
        assert_eq!(data_client(&f, &BSSID), None);
    }
}
