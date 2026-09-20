use std::ffi::CString;
use std::io;
use std::mem;
use std::os::raw::c_void;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

// Not exposed by the libc crate on all versions.
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;

static SEND_ERR_WARNED: AtomicBool = AtomicBool::new(false);
static FRAMES_SENT: AtomicU64 = AtomicU64::new(0);

pub fn frames_sent() -> u64 {
    FRAMES_SENT.load(Ordering::Relaxed)
}

pub fn ifindex(name: &str) -> Option<i32> {
    let c = CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        None
    } else {
        Some(idx as i32)
    }
}

/// Read the permanent MAC of an interface from sysfs.
pub fn iface_mac(name: &str) -> Option<[u8; 6]> {
    let text = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?;
    crate::util::parse_mac(text.trim())
}

/// Open one AF_PACKET/SOCK_RAW socket bound to the monitor interface, used for
/// both injection (write) and capture (read). Non-blocking.
pub fn open_socket(ifindex: i32) -> Result<RawFd, String> {
    let proto_be = (libc::ETH_P_ALL as u16).to_be();

    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            proto_be as i32,
        )
    };
    if fd < 0 {
        return Err(format!("socket(AF_PACKET): {}", io::Error::last_os_error()));
    }

    // Join promiscuous membership so we see every frame on the air.
    let mut mrq: libc::packet_mreq = unsafe { mem::zeroed() };
    mrq.mr_ifindex = ifindex;
    mrq.mr_type = libc::PACKET_MR_PROMISC as u16;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_ADD_MEMBERSHIP,
            &mrq as *const _ as *const c_void,
            mem::size_of::<libc::packet_mreq>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        unsafe { libc::close(fd) };
        return Err(format!(
            "PACKET_ADD_MEMBERSHIP: {}",
            io::Error::last_os_error()
        ));
    }

    // Don't loop our own injected frames back into the capture path.
    let enable: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            PACKET_IGNORE_OUTGOING,
            &enable as *const _ as *const c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut saddr: libc::sockaddr_ll = unsafe { mem::zeroed() };
    saddr.sll_family = libc::AF_PACKET as u16;
    saddr.sll_protocol = proto_be;
    saddr.sll_ifindex = ifindex;
    let bret = unsafe {
        libc::bind(
            fd,
            &saddr as *const libc::sockaddr_ll as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bret < 0 {
        unsafe { libc::close(fd) };
        return Err(format!("bind: {}", io::Error::last_os_error()));
    }

    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };

    Ok(fd)
}

/// One raw frame including its radiotap header. The socket is non-blocking, so
/// a full TX queue returns EAGAIN; we retry briefly instead of dropping the
/// frame, which matters when injecting fast. Returns false only on a real error.
pub fn send(fd: RawFd, pkt: &[u8]) -> bool {
    for _ in 0..64 {
        let n = unsafe { libc::write(fd, pkt.as_ptr() as *const c_void, pkt.len()) };
        if n >= 0 {
            FRAMES_SENT.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EAGAIN) {
            std::thread::sleep(Duration::from_micros(200));
            continue;
        }
        if !SEND_ERR_WARNED.swap(true, Ordering::Relaxed) {
            eprintln!("[-] frame injection failed: {err}");
        }
        return false;
    }
    false
}

/// Non-blocking read. None means "nothing waiting" (or a transient error).
pub fn recv(fd: RawFd, buf: &mut [u8]) -> Option<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
    if n <= 0 {
        None
    } else {
        Some(n as usize)
    }
}
