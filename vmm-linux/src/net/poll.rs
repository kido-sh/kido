use std::collections::HashMap;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

pub const EV_READ: u32 = 1;
pub const EV_WRITE: u32 = 2;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const POLL_BATCH: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub struct PollEvent {
    pub token: u64,
    pub readable: bool,
    pub writable: bool,
    pub hup_or_err: bool,
}

struct WakeupInner {
    read_fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: OwnedFd,
}

pub struct Wakeup {
    inner: Arc<WakeupInner>,
}

impl Wakeup {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                inner: Arc::new(WakeupInner {
                    read_fd: unsafe { OwnedFd::from_raw_fd(fd) },
                }),
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut fds = [0 as libc::c_int; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            for fd in fds {
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                unsafe {
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
            Ok(Self {
                inner: Arc::new(WakeupInner {
                    read_fd: unsafe { OwnedFd::from_raw_fd(fds[0]) },
                    write_fd: unsafe { OwnedFd::from_raw_fd(fds[1]) },
                }),
            })
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.inner.read_fd.as_raw_fd()
    }

    pub fn waker(&self) -> Waker {
        Waker {
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn drain(&self) {
        let fd = self.inner.read_fd.as_raw_fd();
        #[cfg(target_os = "linux")]
        {
            let mut buf = 0u64;
            loop {
                let n = unsafe {
                    libc::read(
                        fd,
                        (&mut buf as *mut u64).cast::<libc::c_void>(),
                        std::mem::size_of::<u64>(),
                    )
                };
                if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe {
                    libc::read(
                        fd,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if n <= 0 {
                    break;
                }
            }
        }
    }
}

#[derive(Clone)]
pub struct Waker {
    inner: Arc<WakeupInner>,
}

impl Waker {
    pub fn wake(&self) {
        #[cfg(target_os = "linux")]
        {
            let fd = self.inner.read_fd.as_raw_fd();
            let val: u64 = 1;
            loop {
                let n = unsafe {
                    libc::write(
                        fd,
                        (&val as *const u64).cast::<libc::c_void>(),
                        std::mem::size_of::<u64>(),
                    )
                };
                if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let fd = self.inner.write_fd.as_raw_fd();
            let b: u8 = 1;
            loop {
                let n = unsafe { libc::write(fd, (&b as *const u8).cast::<libc::c_void>(), 1) };
                if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
        }
    }
}

#[cfg(target_os = "macos")]
struct KeventBuf(Vec<libc::kevent>);

// SAFETY: `udata` only stores an opaque integer `u64` token and is never dereferenced.
#[cfg(target_os = "macos")]
unsafe impl Send for KeventBuf {}

pub struct Poller {
    #[cfg(target_os = "linux")]
    epfd: OwnedFd,
    #[cfg(target_os = "linux")]
    raw: Vec<libc::epoll_event>,
    #[cfg(target_os = "macos")]
    kqfd: OwnedFd,
    #[cfg(target_os = "macos")]
    raw: KeventBuf,
    entries: HashMap<RawFd, (u64, u32)>,
    #[cfg(test)]
    modify_calls: u64,
}

impl Poller {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            if epfd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self {
                epfd: unsafe { OwnedFd::from_raw_fd(epfd) },
                raw: vec![libc::epoll_event { events: 0, u64: 0 }; POLL_BATCH],
                entries: HashMap::new(),
                #[cfg(test)]
                modify_calls: 0,
            })
        }
        #[cfg(target_os = "macos")]
        {
            let kqfd = unsafe { libc::kqueue() };
            if kqfd < 0 {
                return Err(io::Error::last_os_error());
            }
            unsafe {
                libc::fcntl(kqfd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(Self {
                kqfd: unsafe { OwnedFd::from_raw_fd(kqfd) },
                raw: KeventBuf(vec![unsafe { std::mem::zeroed() }; POLL_BATCH]),
                entries: HashMap::new(),
                #[cfg(test)]
                modify_calls: 0,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Ok(Self {
                entries: HashMap::new(),
                #[cfg(test)]
                modify_calls: 0,
            })
        }
    }

    #[cfg(test)]
    pub fn modify_calls(&self) -> u64 {
        self.modify_calls
    }

    pub fn register(&mut self, fd: RawFd, token: u64, interest: u32) -> io::Result<()> {
        let prev = self.entries.get(&fd).copied();
        #[cfg(target_os = "linux")]
        {
            let cur = prev.map_or(0, |(_, i)| i);
            if cur == 0 && interest != 0 {
                let mut ev = libc::epoll_event {
                    events: Self::to_epoll_events(interest),
                    u64: token,
                };
                let rc = unsafe {
                    libc::epoll_ctl(self.epfd.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev)
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            } else if cur != 0 && interest == 0 {
                let rc = unsafe {
                    libc::epoll_ctl(
                        self.epfd.as_raw_fd(),
                        libc::EPOLL_CTL_DEL,
                        fd,
                        std::ptr::null_mut(),
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(err);
                    }
                }
            } else if cur != 0 && interest != 0 {
                let mut ev = libc::epoll_event {
                    events: Self::to_epoll_events(interest),
                    u64: token,
                };
                let rc = unsafe {
                    libc::epoll_ctl(self.epfd.as_raw_fd(), libc::EPOLL_CTL_MOD, fd, &mut ev)
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ENOENT) {
                        let add_rc = unsafe {
                            libc::epoll_ctl(
                                self.epfd.as_raw_fd(),
                                libc::EPOLL_CTL_ADD,
                                fd,
                                &mut ev,
                            )
                        };
                        if add_rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            let (old_token, old_interest) = prev.unwrap_or((token, 0));
            if old_interest != 0 || interest != 0 {
                if let Err((err, surviving)) =
                    self.kq_update(fd, token, old_token, old_interest, interest)
                {
                    if prev.is_some() || surviving != 0 {
                        self.entries.insert(fd, (old_token, surviving));
                    }
                    return Err(err);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = prev;
        self.entries.insert(fd, (token, interest));
        Ok(())
    }

    pub fn modify(&mut self, fd: RawFd, token: u64, interest: u32) -> io::Result<()> {
        #[cfg(test)]
        {
            self.modify_calls += 1;
        }
        let Some(&(old_token, cur)) = self.entries.get(&fd) else {
            return Ok(());
        };
        if old_token == token && cur == interest {
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        {
            if cur == 0 && interest != 0 {
                let mut ev = libc::epoll_event {
                    events: Self::to_epoll_events(interest),
                    u64: token,
                };
                let rc = unsafe {
                    libc::epoll_ctl(self.epfd.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev)
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            } else if cur != 0 && interest == 0 {
                let rc = unsafe {
                    libc::epoll_ctl(
                        self.epfd.as_raw_fd(),
                        libc::EPOLL_CTL_DEL,
                        fd,
                        std::ptr::null_mut(),
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(err);
                    }
                }
            } else {
                let mut ev = libc::epoll_event {
                    events: Self::to_epoll_events(interest),
                    u64: token,
                };
                let rc = unsafe {
                    libc::epoll_ctl(self.epfd.as_raw_fd(), libc::EPOLL_CTL_MOD, fd, &mut ev)
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Err((err, surviving)) = self.kq_update(fd, token, old_token, cur, interest) {
                self.entries.insert(fd, (old_token, surviving));
                return Err(err);
            }
        }
        self.entries.insert(fd, (token, interest));
        Ok(())
    }

    pub fn deregister(&mut self, fd: RawFd) {
        if let Some((old_token, cur)) = self.entries.remove(&fd) {
            #[cfg(target_os = "linux")]
            if cur != 0 {
                unsafe {
                    libc::epoll_ctl(
                        self.epfd.as_raw_fd(),
                        libc::EPOLL_CTL_DEL,
                        fd,
                        std::ptr::null_mut(),
                    );
                }
            }
            #[cfg(target_os = "macos")]
            if cur != 0 {
                let _ = self.kq_update(fd, old_token, old_token, cur, 0);
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let _ = (old_token, cur);
            #[cfg(target_os = "linux")]
            let _ = old_token;
        }
    }

    pub fn wait(&mut self, out: &mut Vec<PollEvent>, timeout_ms: i32) -> io::Result<()> {
        out.clear();
        #[cfg(target_os = "linux")]
        {
            let n = unsafe {
                libc::epoll_wait(
                    self.epfd.as_raw_fd(),
                    self.raw.as_mut_ptr(),
                    self.raw.len() as i32,
                    timeout_ms,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    return Ok(());
                }
                return Err(err);
            }
            for ev in &self.raw[..n as usize] {
                let bits = ev.events;
                out.push(PollEvent {
                    token: ev.u64,
                    readable: (bits & ((libc::EPOLLIN | libc::EPOLLRDHUP) as u32)) != 0,
                    writable: (bits & (libc::EPOLLOUT as u32)) != 0,
                    hup_or_err: (bits & ((libc::EPOLLERR | libc::EPOLLHUP) as u32)) != 0,
                });
            }
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            let ts = if timeout_ms >= 0 {
                Some(libc::timespec {
                    tv_sec: (timeout_ms / 1000) as libc::time_t,
                    tv_nsec: ((timeout_ms % 1000) * 1_000_000) as libc::c_long,
                })
            } else {
                None
            };
            let ts_ptr = ts
                .as_ref()
                .map_or(std::ptr::null(), |t| t as *const libc::timespec);
            let n = unsafe {
                libc::kevent(
                    self.kqfd.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    self.raw.0.as_mut_ptr(),
                    self.raw.0.len() as libc::c_int,
                    ts_ptr,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    return Ok(());
                }
                return Err(err);
            }
            let count = n as usize;
            let mut seen: Option<HashMap<u64, usize>> = if count > 16 {
                Some(HashMap::with_capacity(count))
            } else {
                None
            };
            for ev in &self.raw.0[..count] {
                let token = ev.udata as usize as u64;
                let readable = ev.filter == libc::EVFILT_READ;
                let writable = ev.filter == libc::EVFILT_WRITE;
                let hup_or_err = (ev.flags & (libc::EV_EOF | libc::EV_ERROR)) != 0;
                if let Some(ref mut map) = seen {
                    if let Some(&idx) = map.get(&token) {
                        out[idx].readable |= readable;
                        out[idx].writable |= writable;
                        out[idx].hup_or_err |= hup_or_err;
                    } else {
                        map.insert(token, out.len());
                        out.push(PollEvent {
                            token,
                            readable,
                            writable,
                            hup_or_err,
                        });
                    }
                } else if let Some(existing) = out.iter_mut().find(|e| e.token == token) {
                    existing.readable |= readable;
                    existing.writable |= writable;
                    existing.hup_or_err |= hup_or_err;
                } else {
                    out.push(PollEvent {
                        token,
                        readable,
                        writable,
                        hup_or_err,
                    });
                }
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let mut pfds = Vec::with_capacity(self.entries.len());
            let mut tokens = Vec::with_capacity(self.entries.len());
            for (&fd, &(token, interest)) in &self.entries {
                if interest == 0 {
                    continue;
                }
                let mut ev: libc::c_short = 0;
                if (interest & EV_READ) != 0 {
                    ev |= libc::POLLIN;
                }
                if (interest & EV_WRITE) != 0 {
                    ev |= libc::POLLOUT;
                }
                pfds.push(libc::pollfd {
                    fd,
                    events: ev,
                    revents: 0,
                });
                tokens.push(token);
            }
            let n = unsafe {
                libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms)
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    return Ok(());
                }
                return Err(err);
            }
            for (pfd, token) in pfds.iter().zip(tokens.iter()) {
                if pfd.revents == 0 {
                    continue;
                }
                out.push(PollEvent {
                    token: *token,
                    readable: (pfd.revents & libc::POLLIN) != 0,
                    writable: (pfd.revents & libc::POLLOUT) != 0,
                    hup_or_err: (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL))
                        != 0,
                });
            }
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    fn to_epoll_events(interest: u32) -> u32 {
        let mut ev = (libc::EPOLLERR | libc::EPOLLHUP) as u32;
        if (interest & EV_READ) != 0 {
            ev |= (libc::EPOLLIN | libc::EPOLLRDHUP) as u32;
        }
        if (interest & EV_WRITE) != 0 {
            ev |= libc::EPOLLOUT as u32;
        }
        ev
    }

    #[cfg(target_os = "macos")]
    fn kq_update(
        &self,
        fd: RawFd,
        token: u64,
        old_token: u64,
        old_interest: u32,
        new_interest: u32,
    ) -> Result<(), (io::Error, u32)> {
        let mut changes: [libc::kevent; 2] = unsafe { std::mem::zeroed() };
        let mut is_delete = [false; 2];
        let mut filter_bit = [0u32; 2];
        let mut n = 0usize;
        let token_changed = old_token != token;

        let had_read = (old_interest & EV_READ) != 0;
        let want_read = (new_interest & EV_READ) != 0;
        if want_read && (!had_read || token_changed) {
            changes[n] = libc::kevent {
                ident: fd as libc::uintptr_t,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT,
                fflags: 0,
                data: 0,
                udata: token as usize as *mut libc::c_void,
            };
            filter_bit[n] = EV_READ;
            n += 1;
        } else if !want_read && had_read {
            changes[n] = libc::kevent {
                ident: fd as libc::uintptr_t,
                filter: libc::EVFILT_READ,
                flags: libc::EV_DELETE | libc::EV_RECEIPT,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            is_delete[n] = true;
            filter_bit[n] = EV_READ;
            n += 1;
        }

        let had_write = (old_interest & EV_WRITE) != 0;
        let want_write = (new_interest & EV_WRITE) != 0;
        if want_write && (!had_write || token_changed) {
            changes[n] = libc::kevent {
                ident: fd as libc::uintptr_t,
                filter: libc::EVFILT_WRITE,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT,
                fflags: 0,
                data: 0,
                udata: token as usize as *mut libc::c_void,
            };
            filter_bit[n] = EV_WRITE;
            n += 1;
        } else if !want_write && had_write {
            changes[n] = libc::kevent {
                ident: fd as libc::uintptr_t,
                filter: libc::EVFILT_WRITE,
                flags: libc::EV_DELETE | libc::EV_RECEIPT,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            is_delete[n] = true;
            filter_bit[n] = EV_WRITE;
            n += 1;
        }

        if n == 0 {
            return Ok(());
        }

        let mut receipts: [libc::kevent; 2] = unsafe { std::mem::zeroed() };
        let rc = loop {
            let r = unsafe {
                libc::kevent(
                    self.kqfd.as_raw_fd(),
                    changes.as_ptr(),
                    n as libc::c_int,
                    receipts.as_mut_ptr(),
                    n as libc::c_int,
                    std::ptr::null(),
                )
            };
            if r < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err((err, old_interest));
            }
            break r as usize;
        };
        if rc != n {
            return Err((
                io::Error::other(format!(
                    "kevent EV_RECEIPT returned {rc} receipts for {n} changes"
                )),
                old_interest,
            ));
        }

        let mut surviving = old_interest;
        let mut succeeded = [false; 2];
        let mut first_err: Option<io::Error> = None;
        for i in 0..n {
            let code = receipts[i].data as i32;
            if code == 0 || (is_delete[i] && code == libc::ENOENT) {
                succeeded[i] = true;
                if is_delete[i] {
                    surviving &= !filter_bit[i];
                } else {
                    surviving |= filter_bit[i];
                }
            } else if first_err.is_none() {
                first_err = Some(io::Error::from_raw_os_error(code));
            }
        }
        if let Some(err) = first_err {
            // Roll back any change that succeeded so kernel and userspace remain synced.
            for i in 0..n {
                if !succeeded[i] {
                    continue;
                }
                let bit = filter_bit[i];
                let was_set = (old_interest & bit) != 0;
                let rollback = if is_delete[i] && was_set {
                    libc::kevent {
                        ident: changes[i].ident,
                        filter: changes[i].filter,
                        flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT,
                        fflags: 0,
                        data: 0,
                        udata: old_token as usize as *mut libc::c_void,
                    }
                } else if !is_delete[i] && !was_set {
                    libc::kevent {
                        ident: changes[i].ident,
                        filter: changes[i].filter,
                        flags: libc::EV_DELETE | libc::EV_RECEIPT,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    }
                } else if !is_delete[i] && was_set && token_changed {
                    libc::kevent {
                        ident: changes[i].ident,
                        filter: changes[i].filter,
                        flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_RECEIPT,
                        fflags: 0,
                        data: 0,
                        udata: old_token as usize as *mut libc::c_void,
                    }
                } else {
                    continue;
                };
                let mut rb_rcpt: libc::kevent = unsafe { std::mem::zeroed() };
                let rb_rc = loop {
                    let r = unsafe {
                        libc::kevent(
                            self.kqfd.as_raw_fd(),
                            &rollback,
                            1,
                            &mut rb_rcpt,
                            1,
                            std::ptr::null(),
                        )
                    };
                    if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break r;
                };
                if rb_rc == 1 && rb_rcpt.data == 0 {
                    if was_set {
                        surviving |= bit;
                    } else {
                        surviving &= !bit;
                    }
                }
            }
            return Err((err, surviving));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn poller_wakeup_level_triggered_and_drain() {
        let wakeup = Wakeup::new().unwrap();
        let waker = wakeup.waker();
        let mut poller = Poller::new().unwrap();
        poller.register(wakeup.raw_fd(), 42, EV_READ).unwrap();

        let mut evs = Vec::new();
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());

        waker.wake();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 42);
        assert!(!evs[0].writable);
        assert!(!evs[0].hup_or_err);

        // Level-triggered: remains ready until drained.
        poller.wait(&mut evs, 0).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 42);

        wakeup.drain();
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());
    }

    #[test]
    fn poller_modify_coalesce_eof_deregister_and_high_fd_scale() {
        let mut poller = Poller::new().unwrap();
        let (mut a, mut b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();

        poller.register(a.as_raw_fd(), 100, EV_READ).unwrap();
        let mut evs = Vec::new();
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());

        // Make `a` both readable and writable -> coalesced into 1 PollEvent with writable=true.
        b.write_all(b"hi").unwrap();
        poller
            .modify(a.as_raw_fd(), 100, EV_READ | EV_WRITE)
            .unwrap();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 100);
        assert!(evs[0].writable);

        // Interest 0 silences events without closing FD.
        poller.modify(a.as_raw_fd(), 100, 0).unwrap();
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());

        // Drain data and close peer -> EV_EOF / hup_or_err fires on EV_READ.
        let mut tmp = [0u8; 8];
        assert_eq!(a.read(&mut tmp).unwrap(), 2);
        poller.modify(a.as_raw_fd(), 101, EV_READ).unwrap();
        drop(b);
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 101);
        assert!(evs[0].hup_or_err);

        poller.deregister(a.as_raw_fd());
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());

        // Register 32 socketpairs simultaneously and wake one -> O(1) exact token returned.
        let mut pairs = Vec::with_capacity(32);
        for i in 0..32u64 {
            let (s1, s2) = UnixStream::pair().unwrap();
            s1.set_nonblocking(true).unwrap();
            s2.set_nonblocking(true).unwrap();
            poller.register(s1.as_raw_fd(), 1000 + i, EV_READ).unwrap();
            pairs.push((s1, s2));
        }
        pairs[21].1.write_all(b"x").unwrap();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 1021);
        for (s1, _) in &pairs {
            poller.deregister(s1.as_raw_fd());
        }
    }

    #[test]
    fn poller_reregister_and_modify_transitions_stay_in_sync() {
        let mut poller = Poller::new().unwrap();
        let (a, mut b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        b.write_all(b"z").unwrap();

        // Register READ|WRITE, then re-register same FD with READ only & new token.
        // Old EVFILT_WRITE knote must be removed rather than leaked!
        poller
            .register(a.as_raw_fd(), 10, EV_READ | EV_WRITE)
            .unwrap();
        let mut evs = Vec::new();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 10);
        assert!(evs[0].writable);

        poller.register(a.as_raw_fd(), 20, EV_READ).unwrap();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 20);
        assert!(!evs[0].writable, "stale EVFILT_WRITE knote leaked across re-register");

        // Transition READ -> WRITE (simultaneous delete READ + add WRITE) with token change.
        poller.modify(a.as_raw_fd(), 30, EV_WRITE).unwrap();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 30);
        assert!(evs[0].writable);

        // Transition WRITE -> READ (simultaneous add READ + delete WRITE).
        poller.modify(a.as_raw_fd(), 40, EV_READ).unwrap();
        poller.wait(&mut evs, 50).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].token, 40);
        assert!(!evs[0].writable);

        // Re-register with interest 0 silences all filters cleanly.
        poller.register(a.as_raw_fd(), 50, 0).unwrap();
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());

        // Failing modify(EV_READ -> EV_WRITE) on an invalid FD (avoiding
        // parallel-test FD reuse after close) must return Err and stay clean.
        let bad_fd: RawFd = i32::MAX - 1;
        poller.entries.insert(bad_fd, (60, EV_READ));
        assert!(poller.modify(bad_fd, 61, EV_WRITE).is_err());
        poller.deregister(bad_fd);
        poller.wait(&mut evs, 0).unwrap();
        assert!(evs.is_empty());
    }
}
