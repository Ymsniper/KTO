use std::sync::atomic::{AtomicBool, Ordering};

pub type Mac = [u8; 6];
pub const BROADCAST: Mac = [0xff; 6];

static COLOR: AtomicBool = AtomicBool::new(true);

pub fn set_color(on: bool) {
    COLOR.store(on, Ordering::Relaxed);
}

fn paint(code: &str, text: &str) -> String {
    if COLOR.load(Ordering::Relaxed) {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn parse_mac(s: &str) -> Option<Mac> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

pub fn fmt_mac(m: &Mac) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

fn ts() -> String {
    unsafe {
        let t = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}

fn line(tag: &str, tag_code: &str, msg: &str) {
    println!("{}  {} {}", paint("2", &ts()), paint(tag_code, tag), msg);
}

pub fn info(msg: &str) {
    line("[*]", "96", msg);
}

pub fn good(msg: &str) {
    line("[+]", "92", msg);
}

pub fn warn(msg: &str) {
    line("[~]", "93", msg);
}

pub fn bad(msg: &str) {
    line("[-]", "91", msg);
}

pub fn kick(msg: &str) {
    line("[!]", "1;91", msg);
}

pub fn bold(text: &str) -> String {
    paint("1", text)
}

pub fn red(text: &str) -> String {
    paint("91", text)
}
