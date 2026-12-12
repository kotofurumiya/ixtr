//! Per-process limit on open file descriptors.
//!
//! Many systems start processes with a soft limit of 1024 for compatibility
//! with `select()`. ixtr waits on sockets with epoll or kqueue, which have no
//! such bound, and keeps one descriptor open per upstream query in flight and
//! per pooled upstream socket. A soft limit may be raised up to the hard limit
//! without privileges.

use std::io;

/// Raises the soft limit on open file descriptors as far as the process may,
/// and returns the soft limit in effect afterwards.
///
/// Returns `Ok(None)` on platforms without such a limit.
#[cfg(unix)]
#[allow(
    clippy::useless_conversion,
    reason = "rlim_t is narrower than u64 on some 32-bit targets"
)]
pub fn raise_open_files_limit() -> io::Result<Option<u64>> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable rlimit for getrlimit to fill.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let target = capped_by_os(limit.rlim_max);
    if target > limit.rlim_cur {
        let raised = libc::rlimit {
            rlim_cur: target,
            rlim_max: limit.rlim_max,
        };
        // SAFETY: `raised` is a valid rlimit that only moves the soft limit,
        // and never above the hard limit.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
            return Err(io::Error::last_os_error());
        }
        limit.rlim_cur = target;
    }
    Ok(Some(u64::from(limit.rlim_cur)))
}

/// See the Unix variant. No limit applies here.
#[cfg(not(unix))]
pub fn raise_open_files_limit() -> io::Result<Option<u64>> {
    Ok(None)
}

/// Grows the process's descriptor table to hold at least `count`
/// descriptors.
///
/// Call this while the process is still single-threaded. Linux grows the
/// table by doubling it, and once threads share the table each growth waits
/// for an RCU grace period, which stalls the thread opening the socket for
/// several milliseconds. A server that opens thousands of upstream sockets
/// under its first load would otherwise hit about a dozen such stalls. The
/// table never shrinks, so growing it once at startup removes them. `count`
/// is capped by the open file limit.
#[cfg(unix)]
pub fn reserve_descriptor_table(count: u64) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, writable rlimit for getrlimit to fill.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is narrower than u64 on some 32-bit targets"
    )]
    let highest = count.min(u64::from(limit.rlim_cur)).saturating_sub(1);
    let Ok(highest) = libc::c_int::try_from(highest) else {
        return Ok(());
    };
    let file = std::fs::File::open("/dev/null")?;
    if file.as_raw_fd() >= highest {
        return Ok(());
    }
    // Duplicating onto the highest slot forces the table to its final size.
    // SAFETY: `file` is an open descriptor; F_DUPFD_CLOEXEC takes no pointer.
    let dup = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, highest) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl returned a new descriptor that nothing else owns.
    drop(unsafe { OwnedFd::from_raw_fd(dup) });
    Ok(())
}

/// See the Unix variant. There is no descriptor table to grow here.
#[cfg(not(unix))]
pub fn reserve_descriptor_table(_count: u64) -> io::Result<()> {
    Ok(())
}

/// macOS may report an unlimited hard limit, yet `setrlimit` rejects a soft
/// limit above the per-process maximum `kern.maxfilesperproc`.
#[cfg(target_os = "macos")]
fn capped_by_os(hard: libc::rlim_t) -> libc::rlim_t {
    let mut max: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated, and `max` and `len` describe a
    // writable buffer of the size the sysctl returns.
    let status = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&mut max as *mut libc::c_int).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if status == 0 && max > 0 {
        hard.min(max as libc::rlim_t)
    } else {
        // OPEN_MAX from <sys/syslimits.h>, which the libc crate does not export.
        const OPEN_MAX: libc::rlim_t = 10240;
        hard.min(OPEN_MAX)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn capped_by_os(hard: libc::rlim_t) -> libc::rlim_t {
    hard
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    #[allow(
        clippy::useless_conversion,
        reason = "rlim_t is narrower than u64 on some 32-bit targets"
    )]
    fn raised_limit_is_at_least_the_previous_soft_limit() {
        let mut before = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `before` is a valid, writable rlimit.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) },
            0
        );
        let raised = raise_open_files_limit().unwrap().unwrap();
        assert!(raised >= u64::from(before.rlim_cur));
        assert!(raised <= u64::from(before.rlim_max));
    }

    #[test]
    fn reserving_the_table_leaves_the_highest_slot_closed() {
        reserve_descriptor_table(4096).unwrap();
        // SAFETY: F_GETFD only queries the descriptor and takes no pointer.
        let status = unsafe { libc::fcntl(4095, libc::F_GETFD) };
        assert_eq!(status, -1, "the reserved slot was left open");
    }
}
