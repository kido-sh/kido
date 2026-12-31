//! Standalone `kido-audio-worker` binary: multi-VM audio router daemon and `ctl` CLI.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kido_audio_ipc::default_ipc_socket_path;
use kido_audio_worker::control::send_control_command;
use kido_audio_worker::{AudioWorkerConfig, AudioWorkerServer, BackendChoice};

static SIG_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SIG_STOP.store(true, Ordering::Release);
}

fn install_signal_handlers() {
    unsafe {
        let handler = handle_signal as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
}

fn default_socket_path() -> Result<PathBuf, String> {
    default_ipc_socket_path()
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         kido-audio-worker serve [--socket PATH] [--ctl-socket PATH] [--backend auto|pipewire|alsa|null]\n  \
         kido-audio-worker ctl [--ctl-socket PATH | --socket PATH] <list-vms|list-sources|set-mic|set-gain|mute-out|duck|inject|status|shutdown> [ARGS...]"
    );
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("kido-audio-worker {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    match args[0].as_str() {
        "ctl" => run_ctl(&args[1..]),
        "serve" => run_serve(&args[1..]),
        flag if flag.starts_with('-') => run_serve(&args),
        other => {
            eprintln!("kido-audio-worker: unknown subcommand '{other}'");
            usage();
        }
    }
}

fn run_serve(args: &[String]) {
    let mut ipc_socket: Option<PathBuf> = None;
    let mut ctl_socket: Option<PathBuf> = None;
    let mut backend = BackendChoice::Auto;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                let Some(val) = args.get(i) else { usage() };
                ipc_socket = Some(PathBuf::from(val));
            }
            "--ctl-socket" => {
                i += 1;
                let Some(val) = args.get(i) else { usage() };
                ctl_socket = Some(PathBuf::from(val));
            }
            "--backend" => {
                i += 1;
                let Some(val) = args.get(i) else { usage() };
                backend = match BackendChoice::parse(val) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("kido-audio-worker: {e}");
                        std::process::exit(2);
                    }
                };
            }
            "-h" | "--help" => usage(),
            other => {
                eprintln!("kido-audio-worker: unknown option '{other}'");
                usage();
            }
        }
        i += 1;
    }

    let ipc_socket = match ipc_socket {
        Some(p) => p,
        None => match default_socket_path() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("kido-audio-worker: failed to resolve private runtime dir: {e}");
                std::process::exit(1);
            }
        },
    };
    let ctl_socket =
        ctl_socket.unwrap_or_else(|| AudioWorkerConfig::default_ctl_for_ipc(&ipc_socket));
    install_signal_handlers();

    let server = match AudioWorkerServer::start(AudioWorkerConfig {
        ipc_socket: ipc_socket.clone(),
        ctl_socket: ctl_socket.clone(),
        backend,
    }) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("kido-audio-worker: failed to start: {e}");
            std::process::exit(1);
        }
    };

    let active_backend = server.router().lock().unwrap().backend_name();
    eprintln!(
        "kido-audio-worker: listening ipc={} ctl={} backend={active_backend}",
        ipc_socket.display(),
        ctl_socket.display(),
    );

    while !SIG_STOP.load(Ordering::Acquire) && !server.is_shutdown() {
        std::thread::sleep(Duration::from_millis(50));
    }
    server.shutdown();
}

fn run_ctl(args: &[String]) {
    let mut ipc_socket: Option<PathBuf> = None;
    let mut ctl_socket: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                let Some(val) = args.get(i) else { usage() };
                ipc_socket = Some(PathBuf::from(val));
            }
            "--ctl-socket" => {
                i += 1;
                let Some(val) = args.get(i) else { usage() };
                ctl_socket = Some(PathBuf::from(val));
            }
            "-h" | "--help" => usage(),
            _ => break,
        }
        i += 1;
    }

    if i >= args.len() {
        usage();
    }
    let cmd_line = args[i..].join(" ");
    let ctl_path = match ctl_socket {
        Some(p) => p,
        None => {
            let ipc = match ipc_socket {
                Some(p) => p,
                None => match default_socket_path() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("kido-audio-worker ctl error: {e}");
                        std::process::exit(1);
                    }
                },
            };
            AudioWorkerConfig::default_ctl_for_ipc(&ipc)
        }
    };
    match send_control_command(&ctl_path, &cmd_line) {
        Ok(out) => {
            print!("{out}");
        }
        Err(e) => {
            eprintln!("kido-audio-worker ctl error: {e}");
            std::process::exit(1);
        }
    }
}
