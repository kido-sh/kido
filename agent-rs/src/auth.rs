use std::io::BufReader;
use std::net::Shutdown;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::proto::{
    self, AgentIdentity, ChallengeV3, ChannelReader, ChannelWriter, DeadlineStream,
    ERR_BAD_REQUEST, ERR_PQ_REQUIRED, ERR_UNAUTHORIZED, FORK_SALT_SIZE, FORK_TX_ID_SIZE,
    FRAME_RESPONSE, Hello, HelloForkV3, HelloResumeV3, HostKey, NEEDS_NEWER_CLI, NONCE_SIZE,
    OP_FORK_INIT, OP_HELLO, OP_HELLO_FORK, OP_HELLO_RESUME, OP_MIGRATE_REKEY, ReadRequestError,
    RekeyPolicy, Request, Response, ResumeError, ResumeKeyMaterial,
};
use crate::transport::AgentStream;

pub const PRE_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_PRE_AUTH: usize = 256;

struct PendingConn {
    id: u64,
    stream: Arc<AgentStream>,
    hello: bool,
}

#[derive(Default)]
pub struct Pending {
    conns: Mutex<Vec<PendingConn>>,
}

impl Pending {
    pub fn add(&self, id: u64, stream: Arc<AgentStream>) -> Option<Arc<AgentStream>> {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        let old = if conns.len() >= MAX_PRE_AUTH {
            let idx = conns.iter().position(|x| !x.hello).unwrap_or(0);
            Some(conns.remove(idx).stream)
        } else {
            None
        };
        conns.push(PendingConn {
            id,
            stream,
            hello: false,
        });
        old
    }

    pub fn hello_seen(&self, id: u64) {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = conns.iter_mut().find(|x| x.id == id) {
            c.hello = true;
        }
    }

    pub fn remove(&self, id: u64) {
        let mut conns = self.conns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(idx) = conns.iter().position(|x| x.id == id) {
            conns.remove(idx);
        }
    }
}

#[derive(Default)]
struct RateLogState {
    next: Option<Instant>,
    dropped: u64,
}

#[derive(Default)]
pub struct RateLog {
    state: Mutex<RateLogState>,
}

impl RateLog {
    pub fn log(&self, msg: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(next) = st.next
            && now < next
        {
            st.dropped += 1;
            return;
        }
        st.next = Some(now + Duration::from_secs(1));
        if st.dropped > 0 {
            let dropped = st.dropped;
            st.dropped = 0;
            crate::log_line(&format!("{msg} (and {dropped} more like it)"));
        } else {
            crate::log_line(msg);
        }
    }
}

pub struct PrevRetryExpect {
    pub tx_id: Zeroizing<[u8; FORK_TX_ID_SIZE]>,
    pub new_host_key: HostKey,
}

pub struct SelectedAuthCreds {
    pub identity: AgentIdentity,
    pub boot: Option<Zeroizing<Vec<u8>>>,
    pub host_key: HostKey,
    pub require_pq: bool,
    pub strict_isolation: bool,
    pub rekey_policy: RekeyPolicy,
    pub snap_gen: u64,
    pub prev_retry: Option<PrevRetryExpect>,
}

pub struct ResumeAuthOutcome {
    pub parts: kido_auth_pq::AgentResumeV3Parts,
    pub rekey_policy: RekeyPolicy,
    pub byte_budget: Arc<AtomicU64>,
    pub snap_gen: u64,
    pub host_key: HostKey,
}

pub struct ForkAuthOutcome {
    pub parts: kido_auth_pq::AgentForkV3Parts,
    pub rekey_policy: RekeyPolicy,
    pub snap_gen: u64,
    pub host_key: HostKey,
    pub used_prev_key: bool,
    pub prev_retry: Option<PrevRetryExpect>,
}

pub trait AuthBackend {
    fn select_creds(&self, hello: &Hello) -> Result<SelectedAuthCreds, String>;
    fn accept_v3_resume(&self, hello: &HelloResumeV3) -> Result<ResumeAuthOutcome, ResumeError>;
    fn accept_v3_fork(&self, hello: &HelloForkV3) -> Result<ForkAuthOutcome, ResumeError>;
}

pub struct AuthInfo {
    pub snap_gen: u64,
    pub used_prev_key: bool,
    pub auth_host_key: HostKey,
    pub is_pq: bool,
    pub established_resume: Option<ResumeKeyMaterial>,
    pub fork_derived_resume: Option<ResumeKeyMaterial>,
    pub fork_salt: Option<[u8; FORK_SALT_SIZE]>,
}

pub type AuthResult = Result<
    (
        Request,
        ChannelWriter<DeadlineStream>,
        ChannelReader<BufReader<DeadlineStream>>,
        AuthInfo,
    ),
    String,
>;

fn verify_prev_retry(req: &mut Request, expect: &PrevRetryExpect) -> bool {
    let tx_ok = req.fork_tx_id.len() == FORK_TX_ID_SIZE
        && proto::ct_eq(&req.fork_tx_id, &*expect.tx_id);
    let expect_host_bytes = expect.new_host_key.as_bytes();
    let host_ok = req.new_host_key.len() == expect_host_bytes.len()
        && proto::ct_eq(&req.new_host_key, expect_host_bytes);
    if req.op != OP_FORK_INIT || !(tx_ok & host_ok) {
        req.zeroize_secrets();
        return false;
    }
    true
}

pub fn authenticate<B: AuthBackend>(
    backend: &B,
    pending: &Pending,
    conn_id: u64,
    stream: Arc<AgentStream>,
    deadline: Instant,
) -> AuthResult {
    let mut br = BufReader::with_capacity(
        4 << 10,
        DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
    );
    let line = proto::read_line_bounded(&mut br).map_err(|e| format!("bad hello: {e}"))?;
    let h: Hello = serde_json::from_slice(&line).map_err(|e| format!("bad hello: {e}"))?;

    if h.is_v3_resume() {
        pending.hello_seen(conn_id);
        let hr = h.to_v3_resume();
        let ResumeAuthOutcome {
            parts,
            rekey_policy,
            byte_budget,
            snap_gen,
            host_key,
        } = match backend.accept_v3_resume(&hr) {
            Ok(outcome) => outcome,
            Err(e) => {
                let msg = e.to_string();
                let _ = proto::write_line(
                    DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                    &ChallengeV3::err(&msg),
                );
                return Err(msg);
            }
        };
        let mut req: Request = match serde_json::from_slice(&parts.raw_req) {
            Ok(r) => r,
            Err(e) => {
                let _ = proto::write_line(
                    DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                    &ChallengeV3::err(ERR_BAD_REQUEST),
                );
                return Err(format!("{ERR_BAD_REQUEST}: {e}"));
            }
        };
        // Privileged key-rotation operations require a full ML-DSA-87 signed handshake,
        // never 0-RTT symmetric resumption.
        if req.op == OP_MIGRATE_REKEY || req.op == OP_FORK_INIT {
            req.zeroize_secrets();
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(kido_auth_pq::ERR_REKEM_REQUIRED),
            );
            return Err(kido_auth_pq::ERR_REKEM_REQUIRED.into());
        }
        proto::write_line(
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            &parts.challenge,
        )
        .map_err(|e| e.to_string())?;
        pending.remove(conn_id);
        let (cw, cr) = proto::channel_pair_from_v3_keys(
            parts.seal,
            parts.open,
            parts.transcript,
            0,
            1,
            rekey_policy,
            Some(byte_budget),
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            br,
        );
        let mut cr = proto::upgrade_reader_if_empty(cr, 64 << 10);
        cr.reader_mut().get_mut().set_deadline(None);
        return Ok((
            req,
            cw,
            cr,
            AuthInfo {
                snap_gen,
                used_prev_key: false,
                auth_host_key: host_key,
                is_pq: true,
                established_resume: None,
                fork_derived_resume: None,
                fork_salt: None,
            },
        ));
    }

    if h.is_v3_fork() {
        pending.hello_seen(conn_id);
        let hf = h.to_v3_fork();
        let ForkAuthOutcome {
            parts,
            rekey_policy,
            snap_gen,
            host_key,
            used_prev_key,
            prev_retry,
        } = match backend.accept_v3_fork(&hf) {
            Ok(outcome) => outcome,
            Err(e) => {
                let msg = e.to_string();
                let _ = proto::write_line(
                    DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                    &ChallengeV3::err(&msg),
                );
                return Err(msg);
            }
        };
        let mut req: Request = match serde_json::from_slice(&parts.raw_req) {
            Ok(r) => r,
            Err(e) => {
                let _ = proto::write_line(
                    DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                    &ChallengeV3::err(ERR_BAD_REQUEST),
                );
                return Err(format!("{ERR_BAD_REQUEST}: {e}"));
            }
        };
        if req.op != OP_FORK_INIT {
            req.zeroize_secrets();
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(ERR_UNAUTHORIZED),
            );
            return Err(ERR_UNAUTHORIZED.into());
        }
        if req.entropy.is_empty() {
            req.entropy = parts.guest_entropy.to_vec();
        } else if !proto::ct_eq(&req.entropy, &parts.guest_entropy) {
            req.zeroize_secrets();
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(ERR_UNAUTHORIZED),
            );
            return Err(ERR_UNAUTHORIZED.into());
        }
        if let Some(ref expect) = prev_retry
            && !verify_prev_retry(&mut req, expect)
        {
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(ERR_UNAUTHORIZED),
            );
            return Err(ERR_UNAUTHORIZED.into());
        }
        proto::write_line(
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            &parts.challenge,
        )
        .map_err(|e| e.to_string())?;
        pending.remove(conn_id);
        let (cw, cr) = proto::channel_pair_from_v3_keys(
            parts.seal,
            parts.open,
            parts.transcript,
            0,
            1,
            rekey_policy,
            None,
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            br,
        );
        let mut cr = proto::upgrade_reader_if_empty(cr, 64 << 10);
        cr.reader_mut().get_mut().set_deadline(None);
        return Ok((
            req,
            cw,
            cr,
            AuthInfo {
                snap_gen,
                used_prev_key,
                auth_host_key: host_key,
                is_pq: true,
                established_resume: None,
                fork_derived_resume: Some(parts.child_resume),
                fork_salt: Some(parts.fork_salt),
            },
        ));
    }

    if h.op == OP_HELLO_RESUME || h.op == OP_HELLO_FORK {
        let _ = proto::write_line(
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            &ChallengeV3::err(ERR_PQ_REQUIRED),
        );
        return Err(ERR_PQ_REQUIRED.into());
    }

    if h.op != OP_HELLO || h.nonce.len() != NONCE_SIZE {
        let _ = proto::write_line(
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            &Response::err(NEEDS_NEWER_CLI),
        );
        return Err("client did not start with a valid hello".into());
    }
    pending.hello_seen(conn_id);
    let sel = match backend.select_creds(&h) {
        Ok(s) => s,
        Err(msg) => {
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(&msg),
            );
            return Err(msg);
        }
    };
    let enforce_pq = sel.require_pq || sel.host_key.is_pq() || sel.identity.is_pq();

    let (mut cw, mut cr, is_pq, candidate_resume) = if enforce_pq {
        if !h.is_v3() || h.x25519_eph.is_empty() || h.mlkem1024_ek.is_empty() {
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(ERR_PQ_REQUIRED),
            );
            return Err(ERR_PQ_REQUIRED.into());
        }
        let AgentIdentity::MlDsa87(ref id) = sel.identity else {
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(ERR_PQ_REQUIRED),
            );
            return Err(ERR_PQ_REQUIRED.into());
        };
        if !sel.host_key.is_pq() {
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(ERR_PQ_REQUIRED),
            );
            return Err(ERR_PQ_REQUIRED.into());
        }
        let h_v3 = h.to_v3();
        let (challenge, resume_key, cw, cr) = proto::agent_challenge_v3_with_resume(
            id,
            sel.boot.as_deref().map(Vec::as_slice),
            &h_v3,
            sel.rekey_policy,
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            br,
        )?;
        proto::write_line(
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            &challenge,
        )
        .map_err(|e| e.to_string())?;
        (cw, cr, true, Some(resume_key))
    } else {
        if h.is_v3() {
            let msg = "agent booted without ML-DSA-87 host key; provision kido_key_pq for kido-auth-v3";
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &ChallengeV3::err(msg),
            );
            return Err(msg.into());
        }
        if h.eph.is_empty() {
            let _ = proto::write_line(
                DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
                &Response::err(NEEDS_NEWER_CLI),
            );
            return Err("client did not start with a hello carrying an ephemeral key".into());
        }
        let AgentIdentity::Ed25519(ref id) = sel.identity else {
            return Err("agent identity mismatch for legacy v2 hello".into());
        };
        let boot32: Option<[u8; 32]> = sel
            .boot
            .as_deref()
            .and_then(|b| b.as_slice().try_into().ok());
        let (challenge, cw, cr) = proto::agent_challenge(
            id,
            boot32.as_ref(),
            &h,
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            br,
        )?;
        proto::write_line(
            DeadlineStream::new(Arc::clone(&stream), Some(deadline)),
            &challenge,
        )
        .map_err(|e| e.to_string())?;
        (cw, cr, false, None)
    };

    let mut req = match cr.read_request(&sel.host_key) {
        Ok(req) => {
            pending.remove(conn_id);
            req
        }
        Err(ReadRequestError::Unauthorized) => {
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err(ERR_UNAUTHORIZED));
            return Err(ERR_UNAUTHORIZED.into());
        }
        Err(e @ ReadRequestError::BadRequest(_)) => {
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err(ERR_BAD_REQUEST));
            return Err(e.to_string());
        }
        Err(e) => return Err(e.to_string()),
    };
    let used_prev_key = if let Some(ref expect) = sel.prev_retry {
        if !verify_prev_retry(&mut req, expect) {
            let _ = cw.write_message(FRAME_RESPONSE, &Response::err(ERR_UNAUTHORIZED));
            return Err(ERR_UNAUTHORIZED.into());
        }
        true
    } else {
        false
    };
    let established_resume = if !sel.strict_isolation && !used_prev_key {
        candidate_resume
    } else {
        None
    };
    let mut cr = proto::upgrade_reader_if_empty(cr, 64 << 10);
    cr.reader_mut().get_mut().set_deadline(None);
    Ok((
        req,
        cw,
        cr,
        AuthInfo {
            snap_gen: sel.snap_gen,
            used_prev_key,
            auth_host_key: sel.host_key,
            is_pq,
            established_resume,
            fork_derived_resume: None,
            fork_salt: None,
        },
    ))
}

pub fn evict_stream(stream: &AgentStream) {
    let _ = stream.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    struct StaticBackend<F: Fn(&Hello) -> SelectedAuthCreds>(F);

    impl<F: Fn(&Hello) -> SelectedAuthCreds> AuthBackend for StaticBackend<F> {
        fn select_creds(&self, hello: &Hello) -> Result<SelectedAuthCreds, String> {
            Ok((self.0)(hello))
        }

        fn accept_v3_resume(&self, _hello: &HelloResumeV3) -> Result<ResumeAuthOutcome, ResumeError> {
            Err(ResumeError::StrictRequired)
        }

        fn accept_v3_fork(&self, _hello: &HelloForkV3) -> Result<ForkAuthOutcome, ResumeError> {
            Err(ResumeError::StrictRequired)
        }
    }

    #[test]
    fn slowloris_pre_auth_hits_wall_clock_deadline() {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let identity = SigningKey::generate(&mut OsRng);
        let host = SigningKey::generate(&mut OsRng);
        let pending = Pending::default();

        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            for _ in 0..20 {
                if s.write_all(b"{").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(120));
            }
        });

        let (stream, _) = ln.accept().unwrap();
        let stream = Arc::new(AgentStream::Tcp(stream));
        pending.add(1, Arc::clone(&stream));
        let start = Instant::now();
        let deadline = start + Duration::from_millis(600);
        let backend = StaticBackend(|_| SelectedAuthCreds {
            identity: AgentIdentity::Ed25519(Box::new(SigningKey::from_bytes(
                &identity.to_bytes(),
            ))),
            boot: None,
            host_key: HostKey::Ed25519(host.verifying_key()),
            require_pq: false,
            strict_isolation: false,
            rekey_policy: RekeyPolicy::default(),
            snap_gen: 0,
            prev_retry: None,
        });
        let res = authenticate(&backend, &pending, 1, stream, deadline);
        let elapsed = start.elapsed();
        assert!(res.is_err());
        assert!(
            elapsed >= Duration::from_millis(550) && elapsed < Duration::from_millis(1200),
            "expected wall-clock deadline ~600ms, got {elapsed:?}"
        );
        let _ = client.join();
    }

    #[test]
    fn require_pq_rejects_classical_v2_hello_fail_closed() {
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let pq_identity = proto::MlDsa87SigningKey::generate().unwrap();
        let pq_host = proto::MlDsa87SigningKey::generate().unwrap();
        let pending = Pending::default();

        let client = thread::spawn(move || {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.set_nodelay(true);
            let mut br = BufReader::new(s.try_clone().unwrap());
            let v2_hello = serde_json::json!({
                "op": OP_HELLO,
                "nonce": B64.encode([0x11u8; NONCE_SIZE]),
                "eph": B64.encode([0x22u8; 32]),
            });
            proto::write_line(&mut s, &v2_hello).unwrap();
            let line = proto::read_line_bounded(&mut br).unwrap();
            let ch: ChallengeV3 = serde_json::from_slice(&line).unwrap();
            assert!(!ch.ok);
            assert_eq!(ch.error.as_deref(), Some(ERR_PQ_REQUIRED));
        });

        let (stream, _) = ln.accept().unwrap();
        let stream = Arc::new(AgentStream::Tcp(stream));
        pending.add(1, Arc::clone(&stream));
        let backend = StaticBackend(|_| SelectedAuthCreds {
            identity: AgentIdentity::MlDsa87(Box::new(pq_identity.clone_key())),
            boot: None,
            host_key: HostKey::MlDsa87(Box::new(pq_host.verifying_key())),
            require_pq: true,
            strict_isolation: true,
            rekey_policy: RekeyPolicy::default(),
            snap_gen: 0,
            prev_retry: None,
        });
        let res = authenticate(
            &backend,
            &pending,
            1,
            stream,
            Instant::now() + Duration::from_secs(5),
        );
        assert_eq!(res.err().as_deref(), Some(ERR_PQ_REQUIRED));
        client.join().unwrap();
    }
}
