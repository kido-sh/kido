import Darwin
import Foundation
import os

/// Darwin `AF_VSOCK` constants and exact 12-byte `<sys/vsock.h>` `struct sockaddr_vm` layout.
public enum DarwinVsockABI {
    public static let afVsock: Int32 = 40
    public static let vmAddrCIDHypervisor: UInt32 = 0
    public static let vmAddrCIDReserved: UInt32 = 1
    public static let vmAddrCIDHost: UInt32 = 2
    public static let vmAddrCIDAny: UInt32 = 0xFFFF_FFFF
    public static let sockAddrSize: Int = 12
}

/// Exact 12-byte Darwin `struct sockaddr_vm` matching XNU `<sys/vsock.h>`:
/// - `[0]`    `svm_len: u8 = 12`
/// - `[1]`    `svm_family: u8 = 40 (AF_VSOCK)`
/// - `[2..4]` `svm_reserved1: u16 = 0`
/// - `[4..8]` `svm_port: u32` (host byte order)
/// - `[8..12]` `svm_cid: u32` (host byte order)
public struct SockAddrVmDarwin: Equatable, Sendable {
    public var len: UInt8
    public var family: UInt8
    public var reserved1: UInt16
    public var port: UInt32
    public var cid: UInt32

    public init(cid: UInt32 = DarwinVsockABI.vmAddrCIDHost, port: UInt32 = SeamlessProtocol.defaultPort) {
        self.len = UInt8(DarwinVsockABI.sockAddrSize)
        self.family = UInt8(DarwinVsockABI.afVsock)
        self.reserved1 = 0
        self.port = port
        self.cid = cid
    }

    public init(len: UInt8, family: UInt8, reserved1: UInt16, port: UInt32, cid: UInt32) {
        self.len = len
        self.family = family
        self.reserved1 = reserved1
        self.port = port
        self.cid = cid
    }

    public var isValid: Bool {
        Int(len) >= DarwinVsockABI.sockAddrSize && Int32(family) == DarwinVsockABI.afVsock
    }

    /// Serializes directly into the 12-byte packed C ABI expected by XNU `connect`/`bind`.
    public func toBytes() -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: DarwinVsockABI.sockAddrSize)
        bytes[0] = len
        bytes[1] = family
        let r = reserved1.littleEndian
        bytes[2] = UInt8(truncatingIfNeeded: r)
        bytes[3] = UInt8(truncatingIfNeeded: r >> 8)
        let p = port.littleEndian
        bytes[4] = UInt8(truncatingIfNeeded: p)
        bytes[5] = UInt8(truncatingIfNeeded: p >> 8)
        bytes[6] = UInt8(truncatingIfNeeded: p >> 16)
        bytes[7] = UInt8(truncatingIfNeeded: p >> 24)
        let c = cid.littleEndian
        bytes[8] = UInt8(truncatingIfNeeded: c)
        bytes[9] = UInt8(truncatingIfNeeded: c >> 8)
        bytes[10] = UInt8(truncatingIfNeeded: c >> 16)
        bytes[11] = UInt8(truncatingIfNeeded: c >> 24)
        return bytes
    }

    public static func fromBytes(_ bytes: [UInt8]) -> SockAddrVmDarwin? {
        guard bytes.count >= DarwinVsockABI.sockAddrSize else { return nil }
        let len = bytes[0]
        let family = bytes[1]
        let reserved1 = UInt16(bytes[2]) | (UInt16(bytes[3]) << 8)
        let port = UInt32(bytes[4])
            | (UInt32(bytes[5]) << 8)
            | (UInt32(bytes[6]) << 16)
            | (UInt32(bytes[7]) << 24)
        let cid = UInt32(bytes[8])
            | (UInt32(bytes[9]) << 8)
            | (UInt32(bytes[10]) << 16)
            | (UInt32(bytes[11]) << 24)
        return SockAddrVmDarwin(len: len, family: family, reserved1: reserved1, port: port, cid: cid)
    }
}

public enum TransportTarget: Equatable, Sendable, CustomStringConvertible {
    /// Default production mode matching host `kido-seamless` (`AgentConnection::connect`):
    /// binds `AF_VSOCK` `(VMADDR_CID_ANY, port)` and accepts only `VMADDR_CID_HOST (2)`.
    case listenVsock(port: UInt32)
    /// Explicit opt-in TCP listener (IPv4 or IPv6) for local development/testing.
    case listenTcp(host: String, port: UInt16)
    /// Explicit outbound `AF_VSOCK` connection to `(cid, port)`.
    case connectVsock(cid: UInt32, port: UInt32)
    /// Explicit opt-in outbound TCP connection to `(host, port)`.
    case connectTcp(host: String, port: UInt16)

    public var description: String {
        switch self {
        case .listenVsock(let port):
            return "listen-vsock://any:\(port)"
        case .listenTcp(let host, let port):
            return "listen-tcp://\(host):\(port)"
        case .connectVsock(let cid, let port):
            return "vsock://cid=\(cid):\(port)"
        case .connectTcp(let host, let port):
            return "tcp://\(host):\(port)"
        }
    }

    /// Parses `"host:port"` or `"[ipv6]:port"` into a TCP endpoint.
    public static func parseHostPort(
        _ raw: String,
        defaultPort: UInt16 = UInt16(SeamlessProtocol.defaultPort)
    ) -> (host: String, port: UInt16)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if trimmed.hasPrefix("[") {
            guard let closeIdx = trimmed.firstIndex(of: "]") else { return nil }
            let host = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx])
            guard !host.isEmpty else { return nil }
            let after = trimmed.index(after: closeIdx)
            if after == trimmed.endIndex {
                return (host, defaultPort)
            }
            guard trimmed[after] == ":" else { return nil }
            let portStr = String(trimmed[trimmed.index(after: after)...])
            guard let port = UInt16(portStr), port > 0 else { return nil }
            return (host, port)
        }

        if let colon = trimmed.lastIndex(of: ":") {
            let host = String(trimmed[..<colon])
            let portStr = String(trimmed[trimmed.index(after: colon)...])
            guard !host.isEmpty, let port = UInt16(portStr), port > 0 else { return nil }
            return (host, port)
        }

        return (trimmed, defaultPort)
    }
}

public enum TransportError: Error, Equatable, CustomStringConvertible {
    case posix(op: String, code: Int32)
    case resolveFailed(host: String, port: UInt16, code: Int32)
    case closed
    case protocolError(SeamlessProtocolError)

    public var description: String {
        switch self {
        case .posix(let op, let code):
            let msg = String(cString: strerror(code))
            return "\(op) failed: errno \(code) (\(msg))"
        case .resolveFailed(let host, let port, let code):
            let msg = String(cString: gai_strerror(code))
            return "resolve \(host):\(port) failed: \(msg)"
        case .closed:
            return "connection closed"
        case .protocolError(let err):
            return "protocol error: \(err)"
        }
    }

    /// True when the OS error indicates `AF_VSOCK` is unavailable on this kernel/host.
    public var isVsockUnsupported: Bool {
        guard case .posix(_, let code) = self else { return false }
        return Self.isVsockUnsupportedErrno(code)
    }

    public static func isVsockUnsupportedErrno(_ code: Int32) -> Bool {
        switch code {
        case EAFNOSUPPORT, EPFNOSUPPORT, EPROTONOSUPPORT, ENODEV, ENOENT, EOPNOTSUPP:
            return true
        default:
            return false
        }
    }
}

/// Framed POSIX stream connection supporting Darwin `AF_VSOCK`, TCP, and `socketpair` tests.
///
/// Uses an active-I/O reference count plus `shutdown(SHUT_RDWR)` so `close()` never calls
/// `Darwin.close(fd)` while another thread is inside `read()`/`write()`, preventing FD reuse UAF.
public final class SeamlessConnection: @unchecked Sendable {
    private struct FDState {
        var fd: Int32
        var closing: Bool = false
        var activeOps: Int = 0
    }

    private let fdLock: OSAllocatedUnfairLock<FDState>
    private let writeLock = OSAllocatedUnfairLock()
    private let readLock = OSAllocatedUnfairLock()
    private var decoder = FrameStreamDecoder()
    public let peerLabel: String

    public init(fileDescriptor: Int32, peerLabel: String) {
        self.peerLabel = peerLabel
        self.fdLock = OSAllocatedUnfairLock(initialState: FDState(fd: fileDescriptor))
        Self.configureCommonSocketOptions(fd: fileDescriptor)
    }

    deinit {
        close()
    }

    public var isOpen: Bool {
        fdLock.withLock { !$0.closing && $0.fd >= 0 }
    }

    public func close() {
        let fdToShutdown: Int32? = fdLock.withLock { state in
            guard state.fd >= 0, !state.closing else { return nil }
            state.closing = true
            // Hold a temporary I/O ref across shutdown() so endIO() cannot close and allow
            // kernel reuse of this FD while shutdown() is executing.
            state.activeOps += 1
            return state.fd
        }
        guard let fd = fdToShutdown else { return }
        _ = Darwin.shutdown(fd, SHUT_RDWR)
        endIO()
    }

    private func beginIO() -> Int32? {
        fdLock.withLock { state in
            guard !state.closing, state.fd >= 0 else { return nil }
            state.activeOps += 1
            return state.fd
        }
    }

    private func endIO() {
        let closeFD: Int32 = fdLock.withLock { state in
            state.activeOps -= 1
            if state.closing && state.activeOps == 0 && state.fd >= 0 {
                let fd = state.fd
                state.fd = -1
                return fd
            }
            return -1
        }
        if closeFD >= 0 {
            _ = Darwin.close(closeFD)
        }
    }

    public static func connect(target: TransportTarget) throws -> SeamlessConnection {
        switch target {
        case .connectVsock(let cid, let port):
            return try connectVsock(cid: cid, port: port)
        case .connectTcp(let host, let port):
            return try connectTCP(host: host, port: port)
        case .listenVsock, .listenTcp:
            throw TransportError.posix(op: "connect(listen-target)", code: EINVAL)
        }
    }

    public static func connectVsock(
        cid: UInt32 = DarwinVsockABI.vmAddrCIDHost,
        port: UInt32 = SeamlessProtocol.defaultPort
    ) throws -> SeamlessConnection {
        let fd = Darwin.socket(DarwinVsockABI.afVsock, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw TransportError.posix(op: "socket(AF_VSOCK)", code: errno)
        }
        configureCommonSocketOptions(fd: fd)

        let addr = SockAddrVmDarwin(cid: cid, port: port)
        let bytes = addr.toBytes()
        let rc: Int32 = bytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return -1 }
            let saPtr = base.assumingMemoryBound(to: sockaddr.self)
            return Darwin.connect(fd, saPtr, socklen_t(DarwinVsockABI.sockAddrSize))
        }
        if rc < 0 {
            let err = errno
            _ = Darwin.close(fd)
            throw TransportError.posix(op: "connect(AF_VSOCK cid=\(cid) port=\(port))", code: err)
        }
        return SeamlessConnection(fileDescriptor: fd, peerLabel: "vsock:cid=\(cid):port=\(port)")
    }

    public static func connectTCP(host: String, port: UInt16) throws -> SeamlessConnection {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP

        var res: UnsafeMutablePointer<addrinfo>?
        let gai = getaddrinfo(host, String(port), &hints, &res)
        guard gai == 0, let first = res else {
            throw TransportError.resolveFailed(host: host, port: port, code: gai)
        }
        defer { freeaddrinfo(first) }

        var lastErrno: Int32 = ECONNREFUSED
        var current: UnsafeMutablePointer<addrinfo>? = first
        while let info = current {
            let fd = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd >= 0 {
                configureCommonSocketOptions(fd: fd)
                var one: Int32 = 1
                _ = setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
                if Darwin.connect(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) == 0 {
                    return SeamlessConnection(fileDescriptor: fd, peerLabel: "tcp:\(host):\(port)")
                }
                lastErrno = errno
                _ = Darwin.close(fd)
            } else {
                lastErrno = errno
            }
            current = info.pointee.ai_next
        }
        throw TransportError.posix(op: "connect(tcp \(host):\(port))", code: lastErrno)
    }

    public func sendFrame(_ frame: WireFrame) throws {
        let encoded: Data
        do {
            encoded = try frame.encode()
        } catch let err as SeamlessProtocolError {
            throw TransportError.protocolError(err)
        }
        try writeAll(encoded)
    }

    /// Writes `data` completely under `writeLock`. On any short-write failure or socket error,
    /// closes the connection BEFORE releasing `writeLock` so no concurrent writer can interleave
    /// bytes onto a half-written stream.
    public func writeAll(_ data: Data) throws {
        try writeLock.withLock {
            do {
                guard let fd = beginIO() else { throw TransportError.closed }
                defer { endIO() }
                try data.withUnsafeBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return }
                    var written = 0
                    while written < rawBuf.count {
                        let n = Darwin.write(fd, base.advanced(by: written), rawBuf.count - written)
                        if n > 0 {
                            written += n
                        } else if n == 0 {
                            throw TransportError.closed
                        } else {
                            let code = errno
                            if code == EINTR { continue }
                            throw TransportError.posix(op: "write", code: code)
                        }
                    }
                }
            } catch {
                close()
                throw error
            }
        }
    }

    /// Blocks until the next complete framed packet arrives (or connection closes / errors).
    public func readFrame() throws -> WireFrame {
        try readLock.withLock {
            while true {
                do {
                    if let frame = try decoder.nextFrame() {
                        return frame
                    }
                } catch let err as SeamlessProtocolError {
                    close()
                    throw TransportError.protocolError(err)
                }

                guard let fd = beginIO() else { throw TransportError.closed }
                var chunk = [UInt8](repeating: 0, count: 8192)
                let n = Darwin.read(fd, &chunk, chunk.count)
                let code = errno
                endIO()

                if n > 0 {
                    decoder.append(Data(chunk.prefix(n)))
                } else if n == 0 {
                    throw TransportError.closed
                } else {
                    if code == EINTR { continue }
                    if !isOpen { throw TransportError.closed }
                    throw TransportError.posix(op: "read", code: code)
                }
            }
        }
    }

    private static func configureCommonSocketOptions(fd: Int32) {
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    }
}

/// Passive listener accepting host `kido-seamless` connections over Darwin `AF_VSOCK`
/// (enforcing `peer.cid == VMADDR_CID_HOST`) or IPv4/IPv6 TCP.
///
/// Uses a wakeup self-pipe + `poll()` + active-I/O refcounting so `close()` unblocks
/// `accept()` immediately and never closes the listening FD while a syscall is active.
public final class SeamlessListener: @unchecked Sendable {
    private struct FDState {
        var listenFD: Int32
        var wakeReadFD: Int32
        var wakeWriteFD: Int32
        var closing: Bool = false
        var activeOps: Int = 0
    }

    private let fdLock: OSAllocatedUnfairLock<FDState>
    public let isVsock: Bool
    public let localPort: UInt32
    public let listenLabel: String

    private init(fd: Int32, wakeReadFD: Int32, wakeWriteFD: Int32, isVsock: Bool, localPort: UInt32, label: String) {
        self.isVsock = isVsock
        self.localPort = localPort
        self.listenLabel = label
        self.fdLock = OSAllocatedUnfairLock(initialState: FDState(
            listenFD: fd,
            wakeReadFD: wakeReadFD,
            wakeWriteFD: wakeWriteFD
        ))
    }

    deinit {
        close()
    }

    public func close() {
        let wakeFDToSignal: Int32? = fdLock.withLock { state in
            guard !state.closing else { return nil }
            state.closing = true
            // Hold a temporary accept ref across wakeup write so endAccept() cannot close
            // wakeWriteFD concurrently and allow FD reuse.
            state.activeOps += 1
            return state.wakeWriteFD
        }
        guard let wfd = wakeFDToSignal else { return }
        if wfd >= 0 {
            var byte: UInt8 = 1
            _ = Darwin.write(wfd, &byte, 1)
        }
        endAccept()
    }

    private func beginAccept() -> (listenFD: Int32, wakeReadFD: Int32)? {
        fdLock.withLock { state in
            guard !state.closing, state.listenFD >= 0, state.wakeReadFD >= 0 else { return nil }
            state.activeOps += 1
            return (state.listenFD, state.wakeReadFD)
        }
    }

    private func endAccept() {
        let toClose: [Int32] = fdLock.withLock { state in
            state.activeOps -= 1
            if state.closing && state.activeOps == 0 {
                let fds = [state.listenFD, state.wakeReadFD, state.wakeWriteFD].filter { $0 >= 0 }
                state.listenFD = -1
                state.wakeReadFD = -1
                state.wakeWriteFD = -1
                return fds
            }
            return []
        }
        for fd in toClose {
            _ = Darwin.close(fd)
        }
    }

    private static func makeWakePipe() throws -> (readFD: Int32, writeFD: Int32) {
        var fds: [Int32] = [-1, -1]
        guard Darwin.pipe(&fds) == 0 else {
            throw TransportError.posix(op: "pipe", code: errno)
        }
        for fd in fds {
            _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
            let fl = fcntl(fd, F_GETFL)
            if fl >= 0 {
                _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK)
            }
        }
        _ = fcntl(fds[1], F_SETNOSIGPIPE, 1)
        return (fds[0], fds[1])
    }

    private static func configureListeningFD(_ fd: Int32) {
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        let fl = fcntl(fd, F_GETFL)
        if fl >= 0 {
            _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK)
        }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    }

    public static func bindVsock(port: UInt32 = SeamlessProtocol.defaultPort) throws -> SeamlessListener {
        let fd = Darwin.socket(DarwinVsockABI.afVsock, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw TransportError.posix(op: "socket(AF_VSOCK)", code: errno)
        }
        configureListeningFD(fd)

        let sa = SockAddrVmDarwin(cid: DarwinVsockABI.vmAddrCIDAny, port: port)
        let bytes = sa.toBytes()
        let rc: Int32 = bytes.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return -1 }
            return Darwin.bind(fd, base.assumingMemoryBound(to: sockaddr.self), socklen_t(DarwinVsockABI.sockAddrSize))
        }
        if rc < 0 {
            let err = errno
            _ = Darwin.close(fd)
            throw TransportError.posix(op: "bind(AF_VSOCK port=\(port))", code: err)
        }
        if Darwin.listen(fd, 16) < 0 {
            let err = errno
            _ = Darwin.close(fd)
            throw TransportError.posix(op: "listen(AF_VSOCK port=\(port))", code: err)
        }
        do {
            let pipe = try makeWakePipe()
            return SeamlessListener(
                fd: fd,
                wakeReadFD: pipe.readFD,
                wakeWriteFD: pipe.writeFD,
                isVsock: true,
                localPort: port,
                label: "vsock:any:\(port)"
            )
        } catch {
            _ = Darwin.close(fd)
            throw error
        }
    }

    public static func bindTCP(host: String = "127.0.0.1", port: UInt16 = UInt16(SeamlessProtocol.defaultPort)) throws -> SeamlessListener {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        hints.ai_protocol = IPPROTO_TCP
        hints.ai_flags = AI_PASSIVE

        var res: UnsafeMutablePointer<addrinfo>?
        let gai = getaddrinfo(host, String(port), &hints, &res)
        guard gai == 0, let first = res else {
            throw TransportError.resolveFailed(host: host, port: port, code: gai)
        }
        defer { freeaddrinfo(first) }

        var lastErrno: Int32 = EADDRNOTAVAIL
        var current: UnsafeMutablePointer<addrinfo>? = first
        while let info = current {
            let fd = Darwin.socket(info.pointee.ai_family, info.pointee.ai_socktype, info.pointee.ai_protocol)
            if fd < 0 {
                lastErrno = errno
                current = info.pointee.ai_next
                continue
            }
            configureListeningFD(fd)
            if info.pointee.ai_family == AF_INET6 {
                var one: Int32 = 1
                _ = setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, socklen_t(MemoryLayout<Int32>.size))
            }
            if Darwin.bind(fd, info.pointee.ai_addr, info.pointee.ai_addrlen) < 0 {
                lastErrno = errno
                _ = Darwin.close(fd)
                current = info.pointee.ai_next
                continue
            }
            if Darwin.listen(fd, 16) < 0 {
                lastErrno = errno
                _ = Darwin.close(fd)
                current = info.pointee.ai_next
                continue
            }

            let assignedPort = resolveBoundPort(fd: fd, fallback: UInt32(port))
            do {
                let pipe = try makeWakePipe()
                return SeamlessListener(
                    fd: fd,
                    wakeReadFD: pipe.readFD,
                    wakeWriteFD: pipe.writeFD,
                    isVsock: false,
                    localPort: assignedPort,
                    label: "tcp:\(host):\(assignedPort)"
                )
            } catch {
                _ = Darwin.close(fd)
                throw error
            }
        }
        throw TransportError.posix(op: "bind(tcp \(host):\(port))", code: lastErrno)
    }

    public func accept() throws -> SeamlessConnection {
        guard let fds = beginAccept() else { throw TransportError.closed }
        defer { endAccept() }

        while true {
            var pollFDs = [
                pollfd(fd: fds.listenFD, events: Int16(POLLIN), revents: 0),
                pollfd(fd: fds.wakeReadFD, events: Int16(POLLIN), revents: 0),
            ]
            let rc = Darwin.poll(&pollFDs, nfds_t(pollFDs.count), -1)
            if rc < 0 {
                let code = errno
                if code == EINTR { continue }
                throw TransportError.posix(op: "poll(accept)", code: code)
            }
            if (pollFDs[1].revents & Int16(POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0 {
                throw TransportError.closed
            }
            if (pollFDs[0].revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                throw TransportError.closed
            }
            guard (pollFDs[0].revents & Int16(POLLIN)) != 0 else { continue }

            if isVsock {
                var peerBytes = [UInt8](repeating: 0, count: DarwinVsockABI.sockAddrSize)
                var peerLen = socklen_t(DarwinVsockABI.sockAddrSize)
                let clientFD: Int32 = peerBytes.withUnsafeMutableBytes { rawBuf in
                    guard let base = rawBuf.baseAddress else { return -1 }
                    return Darwin.accept(fds.listenFD, base.assumingMemoryBound(to: sockaddr.self), &peerLen)
                }
                if clientFD < 0 {
                    let code = errno
                    if code == EINTR || code == EAGAIN || code == EWOULDBLOCK { continue }
                    throw TransportError.posix(op: "accept(AF_VSOCK)", code: code)
                }
                clearNonBlock(clientFD)
                guard Int(peerLen) >= DarwinVsockABI.sockAddrSize,
                      let peer = SockAddrVmDarwin.fromBytes(peerBytes),
                      peer.isValid,
                      peer.cid == DarwinVsockABI.vmAddrCIDHost else {
                    _ = Darwin.close(clientFD)
                    continue
                }
                return SeamlessConnection(fileDescriptor: clientFD, peerLabel: "vsock:cid=\(peer.cid):port=\(peer.port)")
            } else {
                var storage = sockaddr_storage()
                var storageLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let clientFD = withUnsafeMutablePointer(to: &storage) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                        Darwin.accept(fds.listenFD, saPtr, &storageLen)
                    }
                }
                if clientFD < 0 {
                    let code = errno
                    if code == EINTR || code == EAGAIN || code == EWOULDBLOCK { continue }
                    throw TransportError.posix(op: "accept(TCP)", code: code)
                }
                clearNonBlock(clientFD)
                var one: Int32 = 1
                _ = setsockopt(clientFD, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
                return SeamlessConnection(fileDescriptor: clientFD, peerLabel: "tcp:accepted:\(localPort)")
            }
        }
    }

    private func clearNonBlock(_ fd: Int32) {
        let fl = fcntl(fd, F_GETFL)
        if fl >= 0 {
            _ = fcntl(fd, F_SETFL, fl & ~O_NONBLOCK)
        }
    }

    private static func resolveBoundPort(fd: Int32, fallback: UInt32) -> UInt32 {
        var storage = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let rc = withUnsafeMutablePointer(to: &storage) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                getsockname(fd, saPtr, &len)
            }
        }
        guard rc == 0 else { return fallback }
        if Int32(storage.ss_family) == AF_INET {
            let sin = withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            }
            return UInt32(UInt16(bigEndian: sin.sin_port))
        } else if Int32(storage.ss_family) == AF_INET6 {
            let sin6 = withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
            }
            return UInt32(UInt16(bigEndian: sin6.sin6_port))
        }
        return fallback
    }
}
