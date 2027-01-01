import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import os
import ScreenCaptureKit

public struct AgentConfig: Equatable, Sendable {
    public var transport: TransportTarget
    public var vmID: String
    public var fps: Int
    public var mode: AgentCaptureMode
    public var enablePathALite: Bool
    public var tcpShmTest: Bool
    public var pollIntervalMs: UInt64
    public var verbose: Bool

    public init(
        transport: TransportTarget = .listenVsock(port: SeamlessProtocol.defaultPort),
        vmID: String = "kido-vm",
        fps: Int = 60,
        mode: AgentCaptureMode = .scStream,
        enablePathALite: Bool = false,
        tcpShmTest: Bool = false,
        pollIntervalMs: UInt64? = nil,
        verbose: Bool = false
    ) {
        self.transport = transport
        self.vmID = vmID
        self.fps = max(1, min(fps, 120))
        self.mode = mode
        self.enablePathALite = enablePathALite
        self.tcpShmTest = tcpShmTest
        let defaultPollMs: UInt64 = (mode == .vmmNative) ? 50 : 250
        self.pollIntervalMs = max(50, pollIntervalMs ?? defaultPollMs)
        self.verbose = verbose
    }
}

/// Top-level guest seamless daemon orchestrating transport, single-flight window synchronization,
/// per-(session, WID) monotonic surface pool ownership, zero-copy `SCStream -> MTLBlit -> IOSurface`
/// capture, async titlebar hit-test masks, input injection, and optional Path A-Lite lensing.
public final class SeamlessDaemon: @unchecked Sendable {
    private struct PathALiteBinding: Equatable {
        var wid: UInt32
        var streamGeneration: UInt64
        var displayID: CGDirectDisplayID
        var backdropWID: CGWindowID
    }

    private struct RuntimeState {
        var running = false
        var daemonGeneration: UInt64 = 0
        var activeSessionID: UInt64 = 0
        var listener: SeamlessListener?
        var connection: SeamlessConnection?
        var streams: [UInt32: WindowCaptureStream] = [:]
        /// Session-owned per-WID pools retaining monotonic seq and retired backings across restarts.
        var windowPools: [UInt32: DoubleBufferedSurfacePool] = [:]
        var startingWIDs: Set<UInt32> = []
        var announcedWIDs: Set<UInt32> = []
        var lastWindowList: [WindowDescriptor] = []
        var activePathALiteBinding: PathALiteBinding?
        var wallpaperActive = false
        var syncInFlight = false
        var syncDirty = false
        var syncForceRefresh = false
        var forceEmitWindowList = false
        var loggedSCContentError = false
        var pollTask: Task<Void, Never>?
        var sessionTask: Task<Void, Never>?
        var syncTask: Task<Void, Never>?
    }

    public let config: AgentConfig
    private let blitter: MetalFrameBlitter?
    private let titlebarEnumerator = AsyncTitlebarEnumerator()
    private let axPositioner = AXWindowPositioner()
    private let inputInjector = SeamlessInputInjector()
    private let state = OSAllocatedUnfairLock(initialState: RuntimeState())

    private var backdropController: ShapedBackdropWindowController?
    private var vmmCanvasBackdrop: VmmCanvasBackdropController?
    private var workspaceObserver: NSObjectProtocol?

    public init(config: AgentConfig, blitter: MetalFrameBlitter? = nil) throws {
        self.config = config
        if config.mode == .scStream {
            self.blitter = try blitter ?? MetalFrameBlitter()
        } else {
            self.blitter = nil
        }
        setupCallbacks()
    }

    public func start() {
        let daemonGen: UInt64? = state.withLock { s in
            if s.running { return nil }
            s.running = true
            s.daemonGeneration &+= 1
            if s.daemonGeneration == 0 { s.daemonGeneration = 1 }
            return s.daemonGeneration
        }
        guard let gen = daemonGen else { return }

        titlebarEnumerator.resumeObservers()

        Task { @MainActor [weak self] in
            guard let self, self.isDaemonActive(gen) else { return }
            if self.config.mode == .vmmNative {
                self.vmmCanvasBackdrop = VmmCanvasBackdropController()
            } else if self.config.enablePathALite {
                self.backdropController = ShapedBackdropWindowController()
            }
            if let frontPID = NSWorkspace.shared.frontmostApplication?.processIdentifier {
                self.inputInjector.updateFrontmostPID(frontPID)
            }
            if let oldObs = self.workspaceObserver {
                NSWorkspace.shared.notificationCenter.removeObserver(oldObs)
                self.workspaceObserver = nil
            }
            guard self.isDaemonActive(gen) else { return }
            self.workspaceObserver = NSWorkspace.shared.notificationCenter.addObserver(
                forName: NSWorkspace.didActivateApplicationNotification,
                object: nil,
                queue: .main
            ) { [weak self] note in
                guard let self, self.isDaemonActive(gen),
                      let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else {
                    return
                }
                self.inputInjector.updateFrontmostPID(app.processIdentifier)
            }
        }

        let task: Task<Void, Never> = Task.detached(priority: .userInitiated) { [weak self] in
            guard let self else { return }
            await self.runTransportLoop(daemonGen: gen)
        }
        let cancelled = state.withLock { s -> Bool in
            guard s.running, s.daemonGeneration == gen else { return true }
            s.sessionTask = task
            return false
        }
        if cancelled {
            task.cancel()
        }
    }

    public func stop() {
        let cleanup = state.withLock { s -> (
            listener: SeamlessListener?,
            conn: SeamlessConnection?,
            streams: [WindowCaptureStream],
            pools: [DoubleBufferedSurfacePool],
            tasks: [Task<Void, Never>],
            stoppedGen: UInt64
        ) in
            s.running = false
            s.daemonGeneration &+= 1
            if s.daemonGeneration == 0 { s.daemonGeneration = 1 }
            let stoppedGen = s.daemonGeneration
            s.activeSessionID &+= 1
            if s.activeSessionID == 0 { s.activeSessionID = 1 }
            let listener = s.listener
            s.listener = nil
            let conn = s.connection
            s.connection = nil
            let streams = Array(s.streams.values)
            s.streams.removeAll()
            let pools = Array(s.windowPools.values)
            s.windowPools.removeAll()
            s.startingWIDs.removeAll()
            s.announcedWIDs.removeAll()
            s.lastWindowList.removeAll()
            s.activePathALiteBinding = nil
            s.wallpaperActive = false
            s.syncInFlight = false
            s.syncDirty = false
            s.syncForceRefresh = false
            s.forceEmitWindowList = false
            var tasks: [Task<Void, Never>] = []
            if let t = s.pollTask { tasks.append(t) }
            if let t = s.syncTask { tasks.append(t) }
            if let t = s.sessionTask { tasks.append(t) }
            s.pollTask = nil
            s.syncTask = nil
            s.sessionTask = nil
            return (listener, conn, streams, pools, tasks, stoppedGen)
        }

        for t in cleanup.tasks {
            t.cancel()
        }
        for stream in cleanup.streams {
            stream.stop()
        }
        for pool in cleanup.pools {
            pool.reset()
        }
        inputInjector.resetSession()
        axPositioner.reset()
        cleanup.listener?.close()
        cleanup.conn?.close()
        titlebarEnumerator.stopAllObservers()

        let stoppedGen = cleanup.stoppedGen
        Task { @MainActor [weak self] in
            guard let self else { return }
            // Only dismantle UI resources if a newer start() has not superseded this stop().
            guard self.state.withLock({ $0.daemonGeneration == stoppedGen }) else { return }
            self.backdropController?.disable()
            self.backdropController = nil
            self.vmmCanvasBackdrop?.disable()
            self.vmmCanvasBackdrop = nil
            if let obs = self.workspaceObserver {
                NSWorkspace.shared.notificationCenter.removeObserver(obs)
                self.workspaceObserver = nil
            }
        }
    }

    /// Processes a single inbound host frame (public for direct integration and loopback tests).
    public func handleInboundFrame(_ frame: WireFrame, sessionID: UInt64? = nil) {
        guard let kind = frame.messageType else { return }
        if let sid = sessionID, !isSessionActive(sid) {
            return
        }
        do {
            switch kind {
            case .frameAck:
                let ack = try FrameAckMessage.decode(from: frame.payload)
                let target: (stream: WindowCaptureStream?, pool: DoubleBufferedSurfacePool?) = state.withLock { s in
                    if let sid = sessionID, s.activeSessionID != sid { return (nil, nil) }
                    return (s.streams[ack.wid], s.windowPools[ack.wid])
                }
                if let stream = target.stream {
                    stream.acknowledge(seq: ack.seq, status: ack.status)
                } else {
                    // Stream is closed or restarting; still acknowledge session pool to free retired backings.
                    _ = target.pool?.acknowledge(seq: ack.seq)
                }

            case .inputEvent:
                let input = try InputEventMessage.decode(from: frame.payload)
                inputInjector.inject(input)
                // Resize/close syncs are fired from inputInjector.onWindowGeometryActionCompleted
                // after the serial inputQueue executes the AX call so we never race ahead of it.
                if input.kind == .focus && input.a != 0 {
                    requestSync(forceRefresh: false, sessionID: sessionID)
                }

            case .setWallpaperBackdrop:
                let msg = try SetWallpaperBackdropMessage.decode(frame: frame)
                if config.mode == .vmmNative {
                    let capturedSessionID = sessionID ?? state.withLock { $0.activeSessionID }
                    Task { @MainActor [weak self] in
                        guard let self, self.isSessionActive(capturedSessionID) else { return }
                        if self.vmmCanvasBackdrop == nil {
                            self.vmmCanvasBackdrop = VmmCanvasBackdropController()
                        }
                        let enabled = self.vmmCanvasBackdrop?.applyWallpaper(msg) ?? false
                        if enabled {
                            self.log("vmm-native: wallpaper canvas backdrop enabled (\(msg.width)x\(msg.height))")
                        }
                        self.state.withLock { s in
                            guard s.activeSessionID == capturedSessionID else { return }
                            s.wallpaperActive = enabled
                        }
                        self.requestSync(forceRefresh: true, sessionID: capturedSessionID)
                    }
                    return
                }
                guard config.enablePathALite else { return }
                let capturedSessionID = sessionID ?? state.withLock { $0.activeSessionID }
                Task { @MainActor [weak self] in
                    guard let self, self.isSessionActive(capturedSessionID) else { return }
                    if self.backdropController == nil {
                        self.backdropController = ShapedBackdropWindowController()
                    }
                    let enabled = self.backdropController?.applyWallpaper(msg) ?? false
                    self.state.withLock { s in
                        guard s.activeSessionID == capturedSessionID else { return }
                        // Keep activePathALiteBinding intact so syncPathALiteBackdrop disables
                        // the SCStream filter cleanly before clearing the binding.
                        s.wallpaperActive = enabled
                    }
                    self.requestSync(forceRefresh: true, sessionID: capturedSessionID)
                }

            case .windowPosSync:
                let sync = try WindowPosSyncMessage.decode(from: frame.payload)
                if config.mode == .vmmNative {
                    let capturedSessionID = sessionID ?? state.withLock { $0.activeSessionID }
                    Task { @MainActor [weak self] in
                        guard let self, self.isSessionActive(capturedSessionID) else { return }
                        self.vmmCanvasBackdrop?.updateWindowPosition(sync)
                    }
                    return
                }
                guard config.enablePathALite else { return }
                let capturedSessionID = sessionID ?? state.withLock { $0.activeSessionID }
                Task { @MainActor [weak self] in
                    guard let self, self.isSessionActive(capturedSessionID) else { return }
                    self.backdropController?.updateWindowPosition(sync)
                }

            case .hello, .windowList, .frameReady:
                break
            }
        } catch {
            log("dropped malformed inbound \(kind): \(error)")
        }
    }

    // MARK: - Transport & Session Lifecycle

    private func runTransportLoop(daemonGen: UInt64) async {
        switch config.transport {
        case .listenVsock(let port):
            await runAcceptLoop(daemonGen: daemonGen) {
                try SeamlessListener.bindVsock(port: port)
            }
        case .listenTcp(let host, let port):
            await runAcceptLoop(daemonGen: daemonGen) {
                try SeamlessListener.bindTCP(host: host, port: port)
            }
        case .connectVsock, .connectTcp:
            var backoffMs: UInt64 = 100
            while isDaemonActive(daemonGen) {
                do {
                    let conn = try SeamlessConnection.connect(target: config.transport)
                    backoffMs = 100
                    log("connected to \(conn.peerLabel)")
                    try await runSession(on: conn, daemonGen: daemonGen)
                } catch {
                    if !isDaemonActive(daemonGen) { break }
                    log("transport disconnected (\(error)); reconnecting in \(backoffMs)ms")
                    try? await Task.sleep(nanoseconds: backoffMs * 1_000_000)
                    backoffMs = min(backoffMs * 2, 2000)
                }
            }
        }
    }

    private func runAcceptLoop(daemonGen: UInt64, _ bindListener: () throws -> SeamlessListener) async {
        var backoffMs: UInt64 = 100
        while isDaemonActive(daemonGen) {
            do {
                let listener = try bindListener()
                let installed = state.withLock { s -> Bool in
                    guard s.running, s.daemonGeneration == daemonGen else { return false }
                    s.listener = listener
                    return true
                }
                guard installed else {
                    listener.close()
                    return
                }
                backoffMs = 100
                log("listening on \(listener.listenLabel)")
                defer {
                    state.withLock { s in
                        if s.listener === listener { s.listener = nil }
                    }
                    listener.close()
                }
                while isDaemonActive(daemonGen) {
                    let conn = try listener.accept()
                    log("accepted host connection \(conn.peerLabel)")
                    do {
                        try await runSession(on: conn, daemonGen: daemonGen)
                    } catch {
                        log("session ended (\(error))")
                    }
                }
            } catch {
                if !isDaemonActive(daemonGen) { break }
                if let terr = error as? TransportError, terr.isVsockUnsupported {
                    log("AF_VSOCK unavailable on this host (\(error)); failing closed (use --listen-tcp or --tcp for explicit TCP)")
                    return
                }
                log("listener error (\(error)); retrying in \(backoffMs)ms")
                try? await Task.sleep(nanoseconds: backoffMs * 1_000_000)
                backoffMs = min(backoffMs * 2, 2000)
            }
        }
    }

    private func runSession(on conn: SeamlessConnection, daemonGen: UInt64) async throws {
        let maybeSessionID: UInt64? = state.withLock { s in
            guard s.running, s.daemonGeneration == daemonGen else { return nil }
            s.activeSessionID &+= 1
            if s.activeSessionID == 0 { s.activeSessionID = 1 }
            s.connection = conn
            s.windowPools.removeAll()
            s.lastWindowList.removeAll()
            s.announcedWIDs.removeAll()
            s.startingWIDs.removeAll()
            s.activePathALiteBinding = nil
            s.wallpaperActive = false
            return s.activeSessionID
        }
        guard let sessionID = maybeSessionID else {
            conn.close()
            return
        }
        defer {
            teardownSession(sessionID: sessionID, conn: conn)
        }

        let primaryScale: Double = await MainActor.run {
            Double(NSScreen.main?.backingScaleFactor ?? 2.0)
        }
        guard isSessionActive(sessionID) else { return }

        let hello = HelloMessage(
            version: SeamlessProtocol.version,
            vmID: config.vmID,
            scale: primaryScale,
            supportsPathALite: config.enablePathALite || config.mode == .vmmNative,
            mode: config.mode.rawValue,
            axTrusted: AXIsProcessTrusted()
        )
        try conn.sendFrame(try hello.encodeFrame())

        let pollInterval = config.pollIntervalMs
        let poll: Task<Void, Never> = Task.detached(priority: .utility) { [weak self] in
            while let self, self.isSessionActive(sessionID), conn.isOpen {
                self.requestSync(forceRefresh: false, sessionID: sessionID)
                try? await Task.sleep(nanoseconds: pollInterval * 1_000_000)
            }
        }
        let pollInstall: (installed: Bool, previous: Task<Void, Never>?) = state.withLock { s in
            guard s.running, s.activeSessionID == sessionID else {
                return (false, nil)
            }
            let prev = s.pollTask
            s.pollTask = poll
            return (true, prev)
        }
        pollInstall.previous?.cancel()
        if !pollInstall.installed {
            poll.cancel()
            return
        }

        while isSessionActive(sessionID) {
            let frame = try conn.readFrame()
            handleInboundFrame(frame, sessionID: sessionID)
        }
    }

    private func teardownSession(sessionID: UInt64, conn: SeamlessConnection) {
        // Guard all state mutations strictly on s.activeSessionID == sessionID so a stale
        // teardown can never dismantle a newer replacement session.
        let toClean: (
            streams: [WindowCaptureStream],
            pools: [DoubleBufferedSurfacePool],
            pollTask: Task<Void, Never>?,
            syncTask: Task<Void, Never>?,
            postTeardownSessionID: UInt64
        )? = state.withLock { s in
            guard s.activeSessionID == sessionID else {
                return nil
            }
            s.activeSessionID &+= 1
            if s.activeSessionID == 0 { s.activeSessionID = 1 }
            let postID = s.activeSessionID
            if s.connection === conn {
                s.connection = nil
            }
            let streams = Array(s.streams.values)
            s.streams.removeAll()
            let pools = Array(s.windowPools.values)
            s.windowPools.removeAll()
            s.startingWIDs.removeAll()
            s.announcedWIDs.removeAll()
            s.lastWindowList.removeAll()
            s.activePathALiteBinding = nil
            s.wallpaperActive = false
            s.syncInFlight = false
            s.syncDirty = false
            s.syncForceRefresh = false
            s.forceEmitWindowList = false
            let poll = s.pollTask
            s.pollTask = nil
            let sync = s.syncTask
            s.syncTask = nil
            return (streams, pools, poll, sync, postID)
        }

        guard let clean = toClean else {
            conn.close()
            return
        }

        clean.pollTask?.cancel()
        clean.syncTask?.cancel()
        for stream in clean.streams {
            stream.stop()
        }
        for pool in clean.pools {
            pool.reset()
        }
        inputInjector.resetSession()
        axPositioner.reset()
        if config.enablePathALite || config.mode == .vmmNative {
            let postTeardownSessionID = clean.postTeardownSessionID
            Task { @MainActor [weak self] in
                guard let self else { return }
                guard self.state.withLock({ $0.activeSessionID == postTeardownSessionID }) else { return }
                self.backdropController?.disable()
                self.vmmCanvasBackdrop?.disable()
            }
        }
        conn.close()
    }

    // MARK: - Single-Flight Window Synchronization & Capture Lifecycle

    private func setupCallbacks() {
        titlebarEnumerator.onMaskUpdated = { [weak self] _, _ in
            self?.requestSync(forceRefresh: false, sessionID: nil)
        }
        titlebarEnumerator.onStructureChanged = { [weak self] pid in
            guard let self else { return }
            self.titlebarEnumerator.invalidateMasks(forPID: pid)
            self.axPositioner.markPIDForMetadataRefresh(Int32(pid))
            self.requestSync(forceRefresh: true, sessionID: nil)
        }
        axPositioner.onWindowsMoved = { [weak self] in
            self?.requestSync(forceRefresh: true, sessionID: nil)
        }
        axPositioner.onLog = { [weak self] msg in
            self?.log(msg)
        }
        inputInjector.onWindowGeometryActionCompleted = { [weak self] _, wasResize, _ in
            guard let self else { return }
            if wasResize {
                self.state.withLock { $0.forceEmitWindowList = true }
            }
            self.requestSync(forceRefresh: true, sessionID: nil)
        }
    }

    private func requestSync(forceRefresh: Bool, sessionID: UInt64?) {
        let launch: UInt64? = state.withLock { s in
            guard s.running, s.connection != nil else { return nil }
            let activeID = s.activeSessionID
            if let sid = sessionID, sid != activeID { return nil }
            s.syncDirty = true
            if forceRefresh {
                s.syncForceRefresh = true
            }
            if s.syncInFlight {
                return nil
            }
            s.syncInFlight = true
            return activeID
        }
        guard let activeSessionID = launch else { return }

        let task: Task<Void, Never> = Task.detached(priority: .utility) { [weak self] in
            guard let self else { return }
            await self.runSyncDrainLoop(sessionID: activeSessionID)
        }
        let cancelled = state.withLock { s -> Bool in
            guard s.running, s.activeSessionID == activeSessionID else { return true }
            s.syncTask = task
            return false
        }
        if cancelled {
            task.cancel()
        }
    }

    private func runSyncDrainLoop(sessionID: UInt64) async {
        while true {
            let nextForce: Bool? = state.withLock { s in
                guard s.running, s.activeSessionID == sessionID, s.connection != nil, s.syncDirty else {
                    if s.activeSessionID == sessionID {
                        s.syncInFlight = false
                        s.syncDirty = false
                        s.syncForceRefresh = false
                    }
                    return nil
                }
                let force = s.syncForceRefresh
                s.syncDirty = false
                s.syncForceRefresh = false
                return force
            }
            guard let force = nextForce else { return }
            await syncWindows(forceRefresh: force, sessionID: sessionID)
        }
    }

    private func syncWindows(forceRefresh: Bool, sessionID: UInt64) async {
        guard isSessionActive(sessionID) else { return }
        if config.mode == .vmmNative {
            await syncWindowsVmmNative(sessionID: sessionID)
            return
        }
        let snap: ShareableContentCache.Snapshot
        do {
            snap = try await ShareableContentCache.shared.snapshot(forceRefresh: forceRefresh)
            state.withLock { $0.loggedSCContentError = false }
        } catch {
            let shouldLog = state.withLock { s -> Bool in
                if s.loggedSCContentError { return false }
                s.loggedSCContentError = true
                return true
            }
            if shouldLog {
                log("SCShareableContent snapshot failed (Screen Recording TCC denied or WindowServer busy): \(error.localizedDescription)")
            }
            return
        }
        guard isSessionActive(sessionID) else { return }

        let mainInfo: (frontPID: pid_t?, mainScale: Double, backdropWID: CGWindowID?) = await MainActor.run {
            let front = NSWorkspace.shared.frontmostApplication?.processIdentifier
            let scale = Double(NSScreen.main?.backingScaleFactor ?? 2.0)
            let bwid = self.config.enablePathALite ? self.backdropController?.backdropWindowID : nil
            return (front, scale, bwid)
        }
        guard isSessionActive(sessionID) else { return }

        if let front = mainInfo.frontPID {
            inputInjector.updateFrontmostPID(front)
        }

        let selfPID = Int32(getpid())
        var excludedWIDs = Set<UInt32>()
        if let bwid = mainInfo.backdropWID {
            excludedWIDs.insert(UInt32(bwid))
        }

        let candidates: [SeamlessWindowSelection.Candidate] = snap.windows.map { win in
            SeamlessWindowSelection.Candidate(
                wid: UInt32(win.windowID),
                pid: win.owningApplication?.processID ?? 0,
                appName: win.owningApplication?.applicationName ?? "",
                title: win.title ?? "",
                frame: win.frame,
                layer: Int32(win.windowLayer),
                isOnScreen: win.isOnScreen
            )
        }

        let selected = SeamlessWindowSelection.select(
            candidates: candidates,
            frontmostPID: mainInfo.frontPID.map { Int32($0) },
            selfPID: selfPID,
            excludedWIDs: excludedWIDs
        )

        let scByID = Dictionary(uniqueKeysWithValues: snap.windows.map { (UInt32($0.windowID), $0) })
        let activeWIDs = Set(selected.map { CGWindowID($0.candidate.wid) })
        let activePIDs = Set(selected.map { pid_t($0.candidate.pid) })

        titlebarEnumerator.pruneWindows(keeping: activeWIDs, activePIDs: activePIDs)

        var inputTargets: [SeamlessInputInjector.TargetWindow] = []
        var descriptors: [WindowDescriptor] = []
        descriptors.reserveCapacity(selected.count)

        for item in selected {
            guard isSessionActive(sessionID) else { return }
            let wid = item.candidate.wid
            let cgWID = CGWindowID(wid)
            let pid = pid_t(item.candidate.pid)
            let frame = item.candidate.frame

            inputTargets.append(SeamlessInputInjector.TargetWindow(wid: cgWID, pid: pid, frame: frame))
            titlebarEnumerator.scheduleEnumeration(
                pid: pid,
                wid: cgWID,
                windowFrame: frame,
                isPopup: item.isPopup,
                appName: item.candidate.appName
            )
            let mask = titlebarEnumerator.cachedMask(
                for: cgWID,
                windowFrame: frame,
                isPopup: item.isPopup,
                appName: item.candidate.appName
            )

            if let scWin = scByID[wid] {
                let dispBounds = snap.displays.first(where: { $0.frame.intersects(scWin.frame) })?.frame
                    ?? snap.displays.first?.frame
                await ensureStreamStarted(
                    wid: wid,
                    scWindow: scWin,
                    isPopup: item.isPopup,
                    displayBounds: dispBounds,
                    sessionID: sessionID
                )
            }

            let streamScale = state.withLock { $0.streams[wid]?.currentScale } ?? mainInfo.mainScale
            let role = WireWindowRole.resolve(rawRole: nil, isPopup: item.isPopup, layer: item.candidate.layer)
            let radius = UInt16(clamping: max(0, item.cornerRadius))
            descriptors.append(WindowDescriptor(
                wid: wid,
                appPID: item.candidate.pid,
                appName: item.candidate.appName,
                title: item.candidate.title,
                x: SeamlessMath.clampedInt32(frame.origin.x),
                y: SeamlessMath.clampedInt32(frame.origin.y),
                w: SeamlessMath.clampedNonNegativeInt32(frame.width),
                h: SeamlessMath.clampedNonNegativeInt32(frame.height),
                scale: streamScale,
                layer: item.candidate.layer,
                parentWID: item.parentWID,
                windowRole: role,
                isFocused: item.isFocused,
                cornerRadii: [radius, radius, radius, radius],
                dragRects: mask.dragRects,
                excludeRects: mask.excludeRects
            ))
        }

        guard isSessionActive(sessionID) else { return }
        inputInjector.syncWindows(inputTargets)

        // Stop streams for closed/off-screen windows (retiring in-flight pool slots until ACKed).
        let closedStreams: [WindowCaptureStream] = state.withLock { s in
            guard s.activeSessionID == sessionID else { return [] }
            var removed: [WindowCaptureStream] = []
            for (wid, stream) in s.streams where !activeWIDs.contains(CGWindowID(wid)) {
                removed.append(stream)
                s.streams.removeValue(forKey: wid)
                s.announcedWIDs.remove(wid)
                if s.activePathALiteBinding?.wid == wid {
                    s.activePathALiteBinding = nil
                }
            }
            return removed
        }
        for stream in closedStreams {
            stream.stop()
        }

        // Emit WINDOW_LIST strictly BEFORE enabling FRAME_READY delivery on newly registered streams.
        let finalDescriptors = descriptors
        let emitPlan: (conn: SeamlessConnection?, shouldEmit: Bool, streamsToEnable: [WindowCaptureStream]) = state.withLock { s in
            guard s.activeSessionID == sessionID, let c = s.connection else {
                return (nil, false, [])
            }
            let hasUnannounced = finalDescriptors.contains { !s.announcedWIDs.contains($0.wid) }
            let changed = s.lastWindowList != finalDescriptors || hasUnannounced
            let allStreams = Array(s.streams.values)
            return (c, changed, allStreams)
        }

        if emitPlan.shouldEmit, let conn = emitPlan.conn {
            do {
                let frame = try WindowDescriptor.encodeListFrame(finalDescriptors)
                try conn.sendFrame(frame)
                state.withLock { s in
                    guard s.activeSessionID == sessionID else { return }
                    s.lastWindowList = finalDescriptors
                    s.announcedWIDs = Set(finalDescriptors.map(\.wid))
                }
            } catch {
                log("failed to send WINDOW_LIST (\(error)); closing session transport")
                conn.close()
                return
            }
        }

        let announced = state.withLock { s -> Set<UInt32> in
            guard s.activeSessionID == sessionID else { return [] }
            return s.announcedWIDs
        }
        for stream in emitPlan.streamsToEnable where announced.contains(stream.wid) {
            stream.enableFrameDelivery()
        }

        if config.enablePathALite {
            await syncPathALiteBackdrop(
                selected: selected,
                snapshot: snap,
                scByID: scByID,
                sessionID: sessionID
            )
        }
    }

    /// Zero-ScreenCaptureKit window enumeration, non-overlapping display canvas tiling,
    /// multi-window Path A-Lite wallpaper backdrop sync, and `WINDOW_LIST` emission.
    private func syncWindowsVmmNative(sessionID: UInt64) async {
        guard isSessionActive(sessionID) else { return }

        struct DisplayMainInfo {
            let frontPID: pid_t?
            let displayBounds: CGRect
            let visibleFrameCG: CGRect?
            let pixelWidth: Int
            let pixelHeight: Int
            let scale: Double
            let backdropWID: CGWindowID?
        }

        let mainInfo: DisplayMainInfo = await MainActor.run {
            let front = NSWorkspace.shared.frontmostApplication?.processIdentifier
            let mainID = CGMainDisplayID()
            let bounds = CGDisplayBounds(mainID)
            let mode = CGDisplayCopyDisplayMode(mainID)
            let pixW = mode?.pixelWidth ?? Int(max(1, bounds.width.rounded()))
            let pixH = mode?.pixelHeight ?? Int(max(1, bounds.height.rounded()))
            let scale: Double
            if bounds.width > 0, pixW > 0 {
                scale = Double(pixW) / Double(bounds.width)
            } else {
                scale = Double(NSScreen.main?.backingScaleFactor ?? 1.0)
            }
            let visibleCG: CGRect?
            if let screen = NSScreen.main, bounds.height > 0 {
                let vf = screen.visibleFrame
                visibleCG = CGRect(
                    x: vf.minX,
                    y: bounds.height - vf.maxY,
                    width: vf.width,
                    height: vf.height
                )
            } else {
                visibleCG = nil
            }
            let bwid = self.vmmCanvasBackdrop?.backdropWindowID
            return DisplayMainInfo(
                frontPID: front,
                displayBounds: bounds,
                visibleFrameCG: visibleCG,
                pixelWidth: pixW,
                pixelHeight: pixH,
                scale: scale,
                backdropWID: bwid
            )
        }
        guard isSessionActive(sessionID) else { return }

        if let front = mainInfo.frontPID {
            inputInjector.updateFrontmostPID(front)
        }

        let selfPID = Int32(getpid())
        var excludedWIDs = Set<UInt32>()
        if let bwid = mainInfo.backdropWID {
            excludedWIDs.insert(UInt32(bwid))
        }

        let rawWindows = VmmWindowEnumeration.copyLiveRawWindows()
        let axTitles = axPositioner.cachedTitles()
        let axResizable = axPositioner.cachedResizable()
        let axAttachedSheets = axPositioner.cachedAttachedSheetWIDs()
        let selected = VmmWindowEnumeration.selectWindows(
            rawWindows: rawWindows,
            displayBounds: mainInfo.displayBounds,
            frontmostPID: mainInfo.frontPID.map { Int32($0) },
            selfPID: selfPID,
            excludedWIDs: excludedWIDs,
            axTitles: axTitles,
            attachedSheetWIDs: axAttachedSheets
        )

        let activeWIDs = Set(selected.map { $0.candidate.wid })
        let activePIDs = Set(selected.map { $0.candidate.pid })

        titlebarEnumerator.pruneWindows(keeping: activeWIDs, activePIDs: activePIDs)
        axPositioner.prune(keeping: activeWIDs, activePIDs: activePIDs)

        // Pack non-overlapping tiles on the hidden macOS virtual display with a 32 pt gutter.
        let usableRect = VmmCanvasTiler.usableCanvasRect(
            displayBounds: mainInfo.displayBounds,
            visibleFrameCG: mainInfo.visibleFrameCG
        )
        inputInjector.updateMaxWindowSize(usableRect.size)

        let tileInputs = selected.map { item in
            VmmCanvasTiler.TileWindow(
                wid: item.candidate.wid,
                pid: item.candidate.pid,
                frame: item.candidate.frame,
                isPopup: item.isPopup
            )
        }
        let pinnedImmovable = axPositioner.immovableWindowIDs()
        let placements = VmmCanvasTiler.pack(
            windows: tileInputs,
            usableRect: usableRect,
            pinnedWIDs: pinnedImmovable,
            displayBounds: mainInfo.displayBounds
        )
        let movingWIDs = Set(placements.filter(\.needsMove).map(\.wid))
        let pidsNeedingTitles = Set(
            selected.filter {
                !$0.isPopup && (axTitles[$0.candidate.wid] == nil || axResizable[$0.candidate.wid] == nil)
            }.map(\.candidate.pid)
        )
        axPositioner.applyPlacements(placements, pidsNeedingTitles: pidsNeedingTitles)

        var inputTargets: [SeamlessInputInjector.TargetWindow] = []
        var descriptors: [WindowDescriptor] = []
        var backdropTiles: [(wid: UInt32, frameCG: CGRect)] = []
        descriptors.reserveCapacity(selected.count)
        backdropTiles.reserveCapacity(selected.count)

        for item in selected {
            guard isSessionActive(sessionID) else { return }
            let wid = item.candidate.wid
            let cgWID = CGWindowID(wid)
            let pid = pid_t(item.candidate.pid)
            // Always report the window's live CGWindowBounds so display crops stay 100% aligned
            // with WindowServer's current scanout while any async AX reposition settles.
            let frame = item.candidate.frame

            inputTargets.append(SeamlessInputInjector.TargetWindow(wid: cgWID, pid: pid, frame: frame))
            if !item.isPopup {
                backdropTiles.append((wid: wid, frameCG: frame))
            }

            // Skip scheduling AX titlebar scans for windows actively being moved in this pass so
            // AX child queries do not race with AXWindowPositioner origin changes.
            if !movingWIDs.contains(wid) {
                titlebarEnumerator.scheduleEnumeration(
                    pid: pid,
                    wid: cgWID,
                    windowFrame: frame,
                    isPopup: item.isPopup,
                    appName: item.candidate.appName
                )
            }
            let mask = titlebarEnumerator.cachedMask(
                for: cgWID,
                windowFrame: frame,
                isPopup: item.isPopup,
                appName: item.candidate.appName
            )
            let cropPx = VmmCanvasTiler.displayCropRectPx(
                windowFramePt: frame,
                displayBoundsPt: mainInfo.displayBounds,
                displayPixelWidth: mainInfo.pixelWidth,
                displayPixelHeight: mainInfo.pixelHeight,
                scale: mainInfo.scale
            )

            let isFixedApp = VmmWindowEnumeration.tahoeConcentricCompactApps.contains(item.candidate.appName)
            let isResizable = item.isPopup ? false : (axResizable[wid] ?? !isFixedApp)
            let minDim = Int32(VmmWindowEnumeration.minimumWindowDimensionPt)
            let role = WireWindowRole.resolve(rawRole: nil, isPopup: item.isPopup, layer: item.candidate.layer)
            let radius = UInt16(clamping: max(0, item.cornerRadius))
            descriptors.append(WindowDescriptor(
                wid: wid,
                appPID: item.candidate.pid,
                appName: item.candidate.appName,
                title: item.candidate.title,
                x: SeamlessMath.clampedInt32(frame.origin.x),
                y: SeamlessMath.clampedInt32(frame.origin.y),
                w: SeamlessMath.clampedNonNegativeInt32(frame.width),
                h: SeamlessMath.clampedNonNegativeInt32(frame.height),
                scale: mainInfo.scale,
                layer: item.candidate.layer,
                parentWID: item.parentWID,
                windowRole: role,
                isFocused: item.isFocused,
                resizable: isResizable,
                minWidth: isResizable ? minDim : nil,
                minHeight: isResizable ? minDim : nil,
                cornerRadii: [radius, radius, radius, radius],
                cropX: cropPx?.x,
                cropY: cropPx?.y,
                cropW: cropPx?.w,
                cropH: cropPx?.h,
                dragRects: mask.dragRects,
                excludeRects: mask.excludeRects
            ))
        }

        guard isSessionActive(sessionID) else { return }
        inputInjector.syncWindows(inputTargets)

        let wallpaperActive = state.withLock { $0.activeSessionID == sessionID && $0.wallpaperActive }
        if wallpaperActive {
            let finalTiles = backdropTiles
            let bounds = mainInfo.displayBounds
            let scale = mainInfo.scale
            await MainActor.run {
                guard self.isSessionActive(sessionID) else { return }
                self.vmmCanvasBackdrop?.syncTiles(finalTiles, displayBoundsCG: bounds, scale: scale)
            }
        }

        let finalDescriptors = descriptors
        let emitPlan: (conn: SeamlessConnection?, shouldEmit: Bool) = state.withLock { s in
            guard s.activeSessionID == sessionID, let c = s.connection else {
                return (nil, false)
            }
            let hasUnannounced = finalDescriptors.contains { !s.announcedWIDs.contains($0.wid) }
            let changed = s.lastWindowList != finalDescriptors || hasUnannounced || s.forceEmitWindowList
            return (c, changed)
        }

        if emitPlan.shouldEmit, let conn = emitPlan.conn {
            do {
                let frame = try WindowDescriptor.encodeListFrame(finalDescriptors)
                try conn.sendFrame(frame)
                state.withLock { s in
                    guard s.activeSessionID == sessionID else { return }
                    s.lastWindowList = finalDescriptors
                    s.announcedWIDs = Set(finalDescriptors.map(\.wid))
                    s.forceEmitWindowList = false
                }
            } catch {
                log("failed to send WINDOW_LIST (\(error)); closing session transport")
                conn.close()
            }
        }
    }

    private func ensureStreamStarted(
        wid: UInt32,
        scWindow: SCWindow,
        isPopup: Bool,
        displayBounds: CGRect?,
        sessionID: UInt64
    ) async {
        guard let blitter else { return }
        enum StartReservation {
            case existing(WindowCaptureStream)
            case skip
            case reserved(DoubleBufferedSurfacePool)
        }
        let reservation: StartReservation = state.withLock { s in
            guard s.running, s.activeSessionID == sessionID, s.connection != nil else { return .skip }
            if let existing = s.streams[wid] {
                return .existing(existing)
            }
            if s.startingWIDs.contains(wid) {
                return .skip
            }
            s.startingWIDs.insert(wid)
            // Reuse session-scoped pool for this WID so seq stays strictly monotonic across restarts
            // and un-ACKed backings remain owned until host ACKs them.
            let pool: DoubleBufferedSurfacePool
            if let existingPool = s.windowPools[wid] {
                pool = existingPool
            } else {
                let factory = MetalIOSurfaceBackingFactory(
                    device: blitter.device,
                    allowFallbackToken: config.tcpShmTest
                )
                pool = DoubleBufferedSurfacePool(wid: wid, factory: factory)
                s.windowPools[wid] = pool
            }
            return .reserved(pool)
        }

        switch reservation {
        case .existing(let existing):
            existing.updateDimensionsIfNeeded(windowFrame: scWindow.frame, displayBounds: displayBounds)
            return
        case .skip:
            return
        case .reserved(let sharedPool):
            defer {
                state.withLock { _ = $0.startingWIDs.remove(wid) }
            }

            let stream = WindowCaptureStream(
                windowID: scWindow.windowID,
                isPopup: isPopup,
                fps: config.fps,
                blitter: blitter,
                pool: sharedPool,
                allowFallbackToken: config.tcpShmTest
            )
            stream.onFrameReady = { [weak self, weak stream] msg in
                guard let self, let stream else { return false }
                guard let conn = self.state.withLock({ s -> SeamlessConnection? in
                    guard s.running, s.activeSessionID == sessionID, s.streams[msg.wid] === stream else {
                        return nil
                    }
                    return s.connection
                }) else { return false }
                do {
                    try conn.sendFrame(msg.encodeFrame())
                    return true
                } catch {
                    self.log("failed to send FRAME_READY wid=\(msg.wid) seq=\(msg.seq) (\(error)); closing transport")
                    conn.close()
                    return false
                }
            }
            stream.onClosed = { [weak self] closedStream, closedWID, reason in
                guard let self else { return }
                self.log("stream wid=\(closedWID) closed: \(reason)")
                let removed = self.state.withLock { s -> Bool in
                    guard s.activeSessionID == sessionID, s.streams[closedWID] === closedStream else {
                        return false
                    }
                    s.streams.removeValue(forKey: closedWID)
                    s.announcedWIDs.remove(closedWID)
                    if s.activePathALiteBinding?.wid == closedWID {
                        s.activePathALiteBinding = nil
                    }
                    return true
                }
                if removed {
                    self.requestSync(forceRefresh: true, sessionID: sessionID)
                }
            }

            do {
                try await stream.start(window: scWindow)
                let loser: WindowCaptureStream? = state.withLock { s in
                    guard s.running, s.activeSessionID == sessionID, s.connection != nil else {
                        return stream
                    }
                    if s.streams[wid] != nil {
                        return stream
                    }
                    s.streams[wid] = stream
                    return nil
                }
                loser?.stop()
            } catch {
                stream.stop()
                log("failed to start capture wid=\(wid): \(error.localizedDescription)")
            }
        }
    }

    private func syncPathALiteBackdrop(
        selected: [SeamlessWindowSelection.SelectedWindow],
        snapshot: ShareableContentCache.Snapshot,
        scByID: [UInt32: SCWindow],
        sessionID: UInt64
    ) async {
        let (wallpaperActive, initialBinding) = state.withLock { s -> (Bool, PathALiteBinding?) in
            guard s.activeSessionID == sessionID else { return (false, nil) }
            return (s.wallpaperActive, s.activePathALiteBinding)
        }
        var previousBinding = initialBinding
        let focused = selected.first(where: { !$0.isPopup && $0.isFocused })
            ?? selected.first(where: { !$0.isPopup })

        let targetDisplay: SCDisplay? = focused.flatMap { target in
            guard let scWin = scByID[target.candidate.wid] else { return nil }
            return snapshot.displays.first(where: { $0.frame.intersects(scWin.frame) }) ?? snapshot.displays.first
        }

        // Fall back to independent-window capture if wallpaper disabled, no target, or target extends off-edge.
        let canUsePathALite: Bool
        if wallpaperActive, let target = focused, let scWin = scByID[target.candidate.wid], let disp = targetDisplay {
            canUsePathALite = BackdropCropMath.displayContainsWindow(scWin.frame, displayBounds: disp.frame)
        } else {
            canUsePathALite = false
        }

        // Collect any streams needing independent-window filter revert (either active binding
        // or a stream whose previous Path A-Lite filter update failed mid-transition).
        let activeStreams: [(wid: UInt32, stream: WindowCaptureStream)] = state.withLock { s in
            guard s.activeSessionID == sessionID else { return [] }
            return s.streams.map { ($0.key, $0.value) }
        }
        let revertCandidates = activeStreams.filter {
            $0.stream.needsIndependentFilterRevert || previousBinding?.wid == $0.wid
        }

        guard canUsePathALite, let target = focused, let targetSCWin = scByID[target.candidate.wid], let display = targetDisplay else {
            var cleared = true
            for entry in revertCandidates {
                if let scWin = scByID[entry.wid] {
                    let ok = (try? await entry.stream.disablePathALite(targetWindow: scWin)) ?? false
                    if !ok { cleared = false }
                }
            }
            if cleared {
                state.withLock { s in
                    if s.activeSessionID == sessionID {
                        s.activePathALiteBinding = nil
                    }
                }
                await MainActor.run {
                    if self.isSessionActive(sessionID) {
                        self.backdropController?.detachTarget()
                    }
                }
            }
            return
        }

        // Disable any previous or dirty-filter streams FIRST before relocating/rebinding the shared backdrop.
        for entry in revertCandidates where entry.wid != target.candidate.wid || entry.stream.needsIndependentFilterRevert {
            var disabled = true
            if let scWin = scByID[entry.wid] {
                disabled = (try? await entry.stream.disablePathALite(targetWindow: scWin)) ?? false
            }
            guard disabled else { return }
            if previousBinding?.wid == entry.wid {
                state.withLock { s in
                    if s.activeSessionID == sessionID, s.activePathALiteBinding?.wid == entry.wid {
                        s.activePathALiteBinding = nil
                    }
                }
                previousBinding = nil
            }
        }
        guard isSessionActive(sessionID) else { return }

        guard let targetStream = state.withLock({ s in s.activeSessionID == sessionID ? s.streams[target.candidate.wid] : nil }) else {
            return
        }
        let targetScale = targetStream.currentScale
        let streamGen = targetStream.lifecycleGeneration

        let backdropWID: CGWindowID? = await MainActor.run {
            guard self.isSessionActive(sessionID) else { return nil }
            self.backdropController?.attach(
                behind: CGWindowID(target.candidate.wid),
                frame: target.candidate.frame,
                scale: targetScale,
                cornerRadius: CGFloat(target.cornerRadius)
            )
            return self.backdropController?.backdropWindowID
        }
        guard isSessionActive(sessionID), let backdropWID else { return }

        let desiredBinding = PathALiteBinding(
            wid: target.candidate.wid,
            streamGeneration: streamGen,
            displayID: display.displayID,
            backdropWID: backdropWID
        )
        if previousBinding == desiredBinding {
            return
        }

        guard let refreshed = try? await ShareableContentCache.shared.snapshot(forceRefresh: true),
              isSessionActive(sessionID),
              let backdropSCWin = refreshed.windows.first(where: { $0.windowID == backdropWID }),
              let refreshedDisplay = refreshed.displays.first(where: { $0.displayID == display.displayID })
                ?? refreshed.displays.first else {
            await MainActor.run {
                if self.isSessionActive(sessionID) {
                    self.backdropController?.detachTarget()
                }
            }
            return
        }

        do {
            let committed = try await targetStream.enablePathALite(
                display: refreshedDisplay,
                backdropWindow: backdropSCWin,
                targetWindow: targetSCWin
            )
            guard committed else {
                await MainActor.run {
                    if self.isSessionActive(sessionID) {
                        self.backdropController?.detachTarget()
                    }
                }
                return
            }
            let updatedScale = targetStream.currentScale
            state.withLock { s in
                guard s.activeSessionID == sessionID else { return }
                s.activePathALiteBinding = PathALiteBinding(
                    wid: target.candidate.wid,
                    streamGeneration: targetStream.lifecycleGeneration,
                    displayID: refreshedDisplay.displayID,
                    backdropWID: backdropWID
                )
            }
            // Refresh backdrop layer scale if destination display scale differed from old display.
            if updatedScale != targetScale {
                await MainActor.run {
                    guard self.isSessionActive(sessionID) else { return }
                    self.backdropController?.attach(
                        behind: CGWindowID(target.candidate.wid),
                        frame: target.candidate.frame,
                        scale: updatedScale,
                        cornerRadius: CGFloat(target.cornerRadius)
                    )
                }
            }
        } catch {
            await MainActor.run {
                if self.isSessionActive(sessionID) {
                    self.backdropController?.detachTarget()
                }
            }
            log("failed to enable Path A-Lite on wid=\(target.candidate.wid): \(error.localizedDescription)")
        }
    }

    private func isDaemonActive(_ daemonGen: UInt64) -> Bool {
        state.withLock { $0.running && $0.daemonGeneration == daemonGen }
    }

    private func isSessionActive(_ sessionID: UInt64) -> Bool {
        state.withLock { $0.running && $0.activeSessionID == sessionID && $0.connection != nil }
    }

    private func log(_ msg: String) {
        if config.verbose {
            fputs("kido-seamless-agent: \(msg)\n", stderr)
        }
    }
}
