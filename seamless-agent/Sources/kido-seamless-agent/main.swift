import AppKit
import SeamlessAgentCore
import Darwin
import Foundation

private struct CLIArgs {
    var vsockCID: UInt32 = DarwinVsockABI.vmAddrCIDHost
    var vsockPort: UInt32 = SeamlessProtocol.defaultPort
    var connectVsock = false
    var tcpEndpoint: (host: String, port: UInt16)?
    var listenTcpEndpoint: (host: String, port: UInt16)?
    var vmID: String = "kido-vm"
    var fps: Int = 60
    var mode: AgentCaptureMode = .scStream
    var enablePathALite = false
    var tcpShmTest = false
    var verbose = false
    var showHelp = false

    static func parse(_ args: [String]) throws -> CLIArgs {
        var out = CLIArgs()
        var idx = 1
        while idx < args.count {
            let arg = args[idx]
            switch arg {
            case "-h", "--help":
                out.showHelp = true
            case "-v", "--verbose":
                out.verbose = true
            case "--path-a-lite":
                out.enablePathALite = true
            case "--tcp-shm-test":
                out.tcpShmTest = true
            case "--listen":
                out.connectVsock = false
            case "--connect-vsock":
                out.connectVsock = true
            case "--listen-tcp":
                idx += 1
                guard idx < args.count, let parsed = TransportTarget.parseHostPort(args[idx]) else {
                    throw CLIError.invalidArgument("--listen-tcp requires host:port")
                }
                out.listenTcpEndpoint = parsed
            case "--tcp", "--connect":
                idx += 1
                guard idx < args.count, let parsed = TransportTarget.parseHostPort(args[idx]) else {
                    throw CLIError.invalidArgument("\(arg) requires host:port")
                }
                out.tcpEndpoint = parsed
            case "--vsock-port":
                idx += 1
                guard idx < args.count, let port = UInt32(args[idx]), port > 0 else {
                    throw CLIError.invalidArgument("--vsock-port requires a positive integer")
                }
                out.vsockPort = port
            case "--vsock-cid":
                idx += 1
                guard idx < args.count, let cid = UInt32(args[idx]) else {
                    throw CLIError.invalidArgument("--vsock-cid requires a uint32")
                }
                out.vsockCID = cid
            case "--vm-id":
                idx += 1
                guard idx < args.count, !args[idx].isEmpty else {
                    throw CLIError.invalidArgument("--vm-id requires a non-empty string")
                }
                out.vmID = args[idx]
            case "--fps":
                idx += 1
                guard idx < args.count, let fps = Int(args[idx]), fps >= 1, fps <= 120 else {
                    throw CLIError.invalidArgument("--fps requires an integer in 1...120")
                }
                out.fps = fps
            case "--mode":
                idx += 1
                guard idx < args.count, let mode = AgentCaptureMode(rawValue: args[idx]) else {
                    throw CLIError.invalidArgument("--mode requires 'scstream' or 'vmm-native'")
                }
                out.mode = mode
            default:
                throw CLIError.invalidArgument("unknown argument: \(arg)")
            }
            idx += 1
        }
        return out
    }

    func buildConfig() -> AgentConfig {
        let target: TransportTarget
        if let listenTcp = listenTcpEndpoint {
            target = .listenTcp(host: listenTcp.host, port: listenTcp.port)
        } else if let tcp = tcpEndpoint {
            target = .connectTcp(host: tcp.host, port: tcp.port)
        } else if connectVsock {
            target = .connectVsock(cid: vsockCID, port: vsockPort)
        } else if tcpShmTest {
            let tcpPort = UInt16(clamping: vsockPort)
            target = .listenTcp(
                host: "127.0.0.1",
                port: tcpPort == 0 ? UInt16(SeamlessProtocol.defaultPort) : tcpPort
            )
        } else {
            // Default: fail-closed AF_VSOCK listener matching host kido-seamless connect().
            target = .listenVsock(port: vsockPort)
        }
        return AgentConfig(
            transport: target,
            vmID: vmID,
            fps: fps,
            mode: mode,
            enablePathALite: enablePathALite,
            tcpShmTest: tcpShmTest,
            verbose: verbose
        )
    }
}

private enum CLIError: Error, CustomStringConvertible {
    case invalidArgument(String)

    var description: String {
        switch self {
        case .invalidArgument(let msg): return msg
        }
    }
}

private func printUsage() {
    let text = """
    Usage: kido-seamless-agent [options]

    Options:
      --vsock-port <port>   AF_VSOCK port (default: 5336)
      --vsock-cid <cid>     AF_VSOCK peer CID for --connect-vsock (default: 2 = VMADDR_CID_HOST)
      --listen              Listen on AF_VSOCK (CID=ANY, accepts CID=2 only; default)
      --connect-vsock       Connect outbound over AF_VSOCK to (cid, port)
      --listen-tcp <h:p>    Opt-in TCP listener (IPv4 or IPv6) for local dev/testing
      --tcp <host:port>     Opt-in outbound TCP connect (alias: --connect)
      --connect <host:port> Opt-in outbound TCP connect
      --vm-id <id>          Logical VM identifier advertised in HELLO (default: kido-vm)
      --fps <1..120>        Maximum capture rate per window (default: 60)
      --mode <mode>         Capture mode: scstream (default) or vmm-native (zero-SCK)
      --path-a-lite         Enable optional Path A-Lite rounded wallpaper backdrop lensing
      --tcp-shm-test        Enable local fallback IOSurface tokens and TCP test listener
      -v, --verbose         Log daemon diagnostics to stderr
      -h, --help            Show this help message
    """
    print(text)
}

do {
    let parsed = try CLIArgs.parse(CommandLine.arguments)
    if parsed.showHelp {
        printUsage()
        exit(0)
    }

    let config = parsed.buildConfig()
    let app = NSApplication.shared
    app.setActivationPolicy((config.enablePathALite || config.mode == .vmmNative) ? .accessory : .prohibited)

    let daemon = try SeamlessDaemon(config: config)

    signal(SIGPIPE, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    signal(SIGTERM, SIG_IGN)

    let sigIntSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
    sigIntSource.setEventHandler {
        daemon.stop()
        NSApplication.shared.terminate(nil)
    }
    sigIntSource.resume()

    let sigTermSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
    sigTermSource.setEventHandler {
        daemon.stop()
        NSApplication.shared.terminate(nil)
    }
    sigTermSource.resume()

    daemon.start()
    app.run()
} catch {
    fputs("kido-seamless-agent: \(error)\n", stderr)
    exit(2)
}
