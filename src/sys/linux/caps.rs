//! Giving up capabilities.

use std::io;

use super::last_error;

/// Give up every capability, for good: the ambient set, the bounding set where the process
/// may, and the calling thread's sets, then `no_new_privs`. Fails if another thread still holds
/// a capability (capabilities are per thread), or if that cannot be checked.
pub(crate) fn drop_capabilities() -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: libc::c_int,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

    // The ambient set first: an ambient capability survives `exec`. Kernels before 4.3 have
    // none and answer EINVAL.
    // SAFETY: PR_CAP_AMBIENT takes integer arguments only.
    let _ = unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    // The bounding set limits what any later `exec` can gain. Dropping needs CAP_SETPCAP; a
    // binary granted only CAP_NET_RAW gets EPERM, which is expected.
    let last = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse::<libc::c_int>().ok())
        .unwrap_or(63);
    for cap in 0..=last {
        // SAFETY: PR_CAPBSET_DROP takes integer arguments only.
        let _ = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) };
    }

    let mut header = Header { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let data = [Data { effective: 0, permitted: 0, inheritable: 0 }; 2];
    // SAFETY: capset(2) reads one header and two data words (version 3); both are live, and
    // `pid: 0` means the calling thread.
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) } < 0 {
        return Err(last_error("capset"));
    }
    // No later exec may gain privileges either (set-uid or file capabilities).
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } < 0 {
        return Err(last_error("PR_SET_NO_NEW_PRIVS"));
    }
    match privileged_threads() {
        Ok(0) => Ok(()),
        Ok(n) => Err(io::Error::other(format!(
            "{n} other thread(s) still hold capabilities: call drop_capabilities after opening the \
             sockets and before spawning threads or building a multi-threaded runtime"
        ))),
        Err(e) => Err(io::Error::new(e.kind(), format!("cannot check the other threads' capabilities: {e}"))),
    }
}

/// How many other threads of this process hold a capability.
fn privileged_threads() -> io::Result<usize> {
    // SAFETY: gettid takes no arguments.
    let me = unsafe { libc::syscall(libc::SYS_gettid) }.to_string();
    let mut n = 0;
    for entry in std::fs::read_dir("/proc/self/task")? {
        let entry = entry?;
        if entry.file_name().to_str() == Some(me.as_str()) {
            continue;
        }
        match std::fs::read_to_string(entry.path().join("status")) {
            Ok(status) if holds_capabilities(&status) => n += 1,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {} // the thread just ended
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Whether a `/proc/<pid>/task/<tid>/status` text shows any inheritable, permitted, effective
/// or ambient capability. A set that cannot be read counts as held.
fn holds_capabilities(status: &str) -> bool {
    let sets = ["CapInh", "CapPrm", "CapEff", "CapAmb"];
    let mut seen = 0;
    for (key, value) in status.lines().filter_map(|l| l.split_once(':')) {
        if sets.contains(&key) {
            seen += 1;
            if u64::from_str_radix(value.trim(), 16) != Ok(0) {
                return true;
            }
        }
    }
    seen < 3 // CapAmb is missing before Linux 4.3; the other three always exist
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Threat model T-05: the status parser sees every set, and an unreadable set counts as held.
    #[test]
    fn a_thread_status_shows_whether_it_holds_capabilities() {
        let none = "Name:\tx\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n";
        assert!(!holds_capabilities(none));
        assert!(holds_capabilities(&none.replace("CapPrm:\t0000000000000000", "CapPrm:\t0000000000002000")));
        assert!(holds_capabilities(&none.replace("CapAmb:\t0000000000000000", "CapAmb:\t0000000000001000")));
        assert!(holds_capabilities(&none.replace("CapEff:\t0000000000000000", "CapEff:\tzz")));
        assert!(holds_capabilities("Name:\tx\n"), "no sets at all");
        assert!(!holds_capabilities(&none.replace("CapAmb:\t0000000000000000\n", "")), "old kernel");
    }
}
