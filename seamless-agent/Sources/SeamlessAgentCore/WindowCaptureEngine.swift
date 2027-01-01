import AppKit
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import Metal
import os
import ScreenCaptureKit

/// Serialized `SCShareableContent` cache preventing concurrent `-3805` races.
public actor ShareableContentCache {
    public struct Snapshot: @unchecked Sendable {
        public let windows: [SCWindow]
        public let displays: [SCDisplay]
    }

    public static let shared = ShareableContentCache()

    private var cached: Snapshot?
    private var fetchedAtMs: UInt64 = 0
    private var inFlight: Task<Snapshot, Error>?
    private let ttlMs: UInt64

    public init(ttlMs: UInt64 = 750) {
        self.ttlMs = ttlMs
    }

    public func snapshot(forceRefresh: Bool = false) async throws -> Snapshot {
        let nowMs = MonotonicClock.nowMs()
        if !forceRefresh, let cached, nowMs >= fetchedAtMs, (nowMs - fetchedAtMs) < ttlMs {
            return cached
        }
        if let inFlight {
            return try await inFlight.value
        }

        let task = Task {
            let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: true)
            return Snapshot(windows: content.windows, displays: content.displays)
        }
        inFlight = task
        defer { inFlight = nil }

        let result = try await task.value
        cached = result
        fetchedAtMs = MonotonicClock.nowMs()
        return result
    }
}

/// Pure window selection logic separating visible normal macOS windows (`layer == 0`) and
/// overflowing popups/menus (`layer == 101`) / tooltips (`layer == 103`).
public enum SeamlessWindowSelection {
    public static let menuLayer: Int32 = 101
    public static let tooltipLayer: Int32 = 103
    public static let defaultWindowCornerRadius: Int32 = 26
    public static let defaultPopupCornerRadius: Int32 = 10

    public static let excludedSystemOwners: Set<String> = [
        "WindowManager",
        "Window Server",
        "Dock",
        "Control Center",
        "Notification Center",
        "Spotlight",
        "loginwindow",
        "CursorUIViewService",
        "Open and Save Panel Service",
        "LocalAuthenticationRemote",
        "universalaccessd",
    ]

    public struct Candidate: Equatable, Sendable {
        public var wid: UInt32
        public var pid: Int32
        public var appName: String
        public var title: String
        public var frame: CGRect
        public var layer: Int32
        public var isOnScreen: Bool

        public init(
            wid: UInt32,
            pid: Int32,
            appName: String,
            title: String,
            frame: CGRect,
            layer: Int32,
            isOnScreen: Bool = true
        ) {
            self.wid = wid
            self.pid = pid
            self.appName = appName
            self.title = title
            self.frame = frame
            self.layer = layer
            self.isOnScreen = isOnScreen
        }
    }

    public struct SelectedWindow: Equatable, Sendable {
        public var candidate: Candidate
        public var parentWID: UInt32
        public var isPopup: Bool
        public var isFocused: Bool
        public var cornerRadius: Int32
    }

    /// Selects visible on-screen user windows (`layer == 0`) and associated on-screen popups
    /// (`layer == 101 / 103`), preserving SCShareableContent front-to-back order for parent lookup.
    public static func select(
        candidates: [Candidate],
        frontmostPID: Int32?,
        selfPID: Int32,
        excludedWIDs: Set<UInt32> = []
    ) -> [SelectedWindow] {
        var normalWindows: [Candidate] = []
        var firstNormalWIDByPID: [Int32: UInt32] = [:]

        for item in candidates {
            guard item.isOnScreen, item.pid != selfPID, !excludedWIDs.contains(item.wid) else { continue }
            guard item.layer == 0,
                  !excludedSystemOwners.contains(item.appName),
                  item.frame.width.isFinite, item.frame.height.isFinite,
                  item.frame.width >= 80,
                  item.frame.height >= 80,
                  !item.title.isEmpty else {
                continue
            }
            normalWindows.append(item)
            if firstNormalWIDByPID[item.pid] == nil {
                firstNormalWIDByPID[item.pid] = item.wid
            }
        }

        let focusedWID: UInt32? = frontmostPID.flatMap { firstNormalWIDByPID[$0] }
        var selected: [SelectedWindow] = normalWindows.map { item in
            SelectedWindow(
                candidate: item,
                parentWID: 0,
                isPopup: false,
                isFocused: item.wid == focusedWID,
                cornerRadius: defaultWindowCornerRadius
            )
        }

        for item in candidates {
            guard item.isOnScreen, item.pid != selfPID, !excludedWIDs.contains(item.wid) else { continue }
            guard item.layer == menuLayer || item.layer == tooltipLayer,
                  item.frame.width.isFinite, item.frame.height.isFinite,
                  item.frame.width > 1,
                  item.frame.height > 1,
                  let parentWID = firstNormalWIDByPID[item.pid] else {
                continue
            }
            selected.append(SelectedWindow(
                candidate: item,
                parentWID: parentWID,
                isPopup: true,
                isFocused: false,
                cornerRadius: defaultPopupCornerRadius
            ))
        }

        return selected
    }
}

/// Pure helper computing exact `FRAME_READY` dimensions, flags, and crop coordinates so both
/// standard 1:1 capture and Path A-Lite padded backdrop capture never stretch or go out-of-bounds.
public enum FrameReadyGeometryBuilder {
    public static func build(
        wid: UInt32,
        seq: UInt32,
        srcWidth: Int,
        srcHeight: Int,
        scale: Double,
        token: [UInt8],
        pathALiteGeometry: PathALiteCaptureGeometry?,
        pendingPathALiteGeometry: PathALiteCaptureGeometry? = nil
    ) -> FrameReadyMessage {
        let safeScale = (scale.isFinite && scale >= 1.0) ? scale : 1.0
        let scale120 = UInt32(SeamlessMath.clampedInt(safeScale * 120.0, min: 30, max: 960))

        let matchedGeom: PathALiteCaptureGeometry? = [pendingPathALiteGeometry, pathALiteGeometry]
            .compactMap { $0 }
            .first { geom in
                srcWidth == geom.surfaceWidthPx
                    && srcHeight == geom.surfaceHeightPx
                    && geom.cropW > 0
                    && geom.cropH > 0
                    && Int(geom.cropX) + Int(geom.cropW) <= srcWidth
                    && Int(geom.cropY) + Int(geom.cropH) <= srcHeight
            }

        if let geom = matchedGeom {
            let effectiveScale = (geom.scale.isFinite && geom.scale >= 1.0) ? geom.scale : safeScale
            let geomScale120 = UInt32(SeamlessMath.clampedInt(effectiveScale * 120.0, min: 30, max: 960))
            return FrameReadyMessage(
                wid: wid,
                seq: seq,
                width: UInt32(geom.cropW),
                height: UInt32(geom.cropH),
                scale120: geomScale120,
                flags: [.pathALite],
                iosurfaceToken: token,
                cropX: geom.cropX,
                cropY: geom.cropY,
                cropW: geom.cropW,
                cropH: geom.cropH,
                reserved: 0
            )
        }

        return FrameReadyMessage(
            wid: wid,
            seq: seq,
            width: UInt32(max(1, srcWidth)),
            height: UInt32(max(1, srcHeight)),
            scale120: scale120,
            flags: [],
            iosurfaceToken: token,
            cropX: 0,
            cropY: 0,
            cropW: 0,
            cropH: 0,
            reserved: 0
        )
    }
}

/// Pure serial capture-queue frame pacer and restart generation helper (unit-testable without SCStream).
public struct CaptureDeliveryPacer<FramePayload>: Sendable where FramePayload: Sendable {
    public struct BufferedFrame: Sendable {
        public let slotIndex: Int
        public let frame: FrameReadyMessage
    }

    public struct SlotRef: Equatable, Sendable {
        public let slotIndex: Int
        public let seq: UInt32

        public init(slotIndex: Int, seq: UInt32) {
            self.slotIndex = slotIndex
            self.seq = seq
        }
    }

    public enum EnableDeliveryOutcome: Sendable {
        case none
        case emitBuffered(BufferedFrame)
        case replayPending(FramePayload)
    }

    public struct ResetSlots: Equatable, Sendable {
        public let buffered: SlotRef?
        public let pinnedRetry: SlotRef?
    }

    public private(set) var deliveryEnabled: Bool = false
    public private(set) var bufferedPreAnnounce: BufferedFrame?
    public private(set) var lastSentSlotIndex: Int?
    public private(set) var lastSentFrame: FrameReadyMessage?
    public private(set) var pinnedRetrySlot: SlotRef?
    public private(set) var pendingBackpressurePayload: FramePayload?
    public private(set) var nonZeroAckRetries: Int = 0
    public let maxNonZeroAckRetries: Int

    public init(maxNonZeroAckRetries: Int = 5) {
        self.maxNonZeroAckRetries = maxNonZeroAckRetries
    }

    /// Enables delivery strictly on the capture queue, returning any buffered pre-announce frame
    /// so it always flushes BEFORE any subsequently arriving live frame, or replaying a pending
    /// backpressure payload if no pre-announce frame was buffered.
    public mutating func enableDelivery() -> EnableDeliveryOutcome {
        deliveryEnabled = true
        if let buffered = bufferedPreAnnounce {
            bufferedPreAnnounce = nil
            lastSentSlotIndex = buffered.slotIndex
            lastSentFrame = buffered.frame
            pinnedRetrySlot = nil
            nonZeroAckRetries = 0
            return .emitBuffered(buffered)
        }
        if let pending = pendingBackpressurePayload {
            pendingBackpressurePayload = nil
            return .replayPending(pending)
        }
        return .none
    }

    /// Records a newly acquired/blitted frame on the capture queue, superseding any stale
    /// backpressured pending payload and cancelling any replaced unsent or rejected-retry slot.
    public mutating func recordBlittedFrame(
        slotIndex: Int,
        frame: FrameReadyMessage
    ) -> (emitNow: FrameReadyMessage?, cancelledSlots: [SlotRef]) {
        // A newer capture acquired a slot; discard any stale older pending payload.
        pendingBackpressurePayload = nil
        var cancelled: [SlotRef] = []
        if let pinned = pinnedRetrySlot {
            pinnedRetrySlot = nil
            cancelled.append(pinned)
        }
        if deliveryEnabled {
            lastSentSlotIndex = slotIndex
            lastSentFrame = frame
            nonZeroAckRetries = 0
            return (frame, cancelled)
        }
        if let prev = bufferedPreAnnounce {
            cancelled.append(SlotRef(slotIndex: prev.slotIndex, seq: prev.frame.seq))
        }
        bufferedPreAnnounce = BufferedFrame(slotIndex: slotIndex, frame: frame)
        return (nil, cancelled)
    }

    /// Stores only the single latest payload under pool backpressure.
    public mutating func recordBackpressurePayload(_ payload: FramePayload) {
        pendingBackpressurePayload = payload
    }

    public enum AckOutcome: Sendable {
        case releaseOnly
        case releaseAndReplay(FramePayload)
        case keepPinnedAndRetry(FrameReadyMessage)
    }

    /// Processes an ACK strictly on the capture queue.
    public mutating func handleAck(seq: UInt32, status: UInt32) -> AckOutcome {
        if let pending = pendingBackpressurePayload {
            pendingBackpressurePayload = nil
            pinnedRetrySlot = nil
            nonZeroAckRetries = 0
            return .releaseAndReplay(pending)
        }
        if status == 0 {
            pinnedRetrySlot = nil
            nonZeroAckRetries = 0
            return .releaseOnly
        }
        if deliveryEnabled,
           let last = lastSentFrame,
           let lastSlot = lastSentSlotIndex,
           last.seq == seq,
           nonZeroAckRetries < maxNonZeroAckRetries {
            nonZeroAckRetries += 1
            pinnedRetrySlot = SlotRef(slotIndex: lastSlot, seq: last.seq)
            return .keepPinnedAndRetry(last)
        }
        pinnedRetrySlot = nil
        nonZeroAckRetries = 0
        return .releaseOnly
    }

    /// Releases and returns a pinned retry slot (for example when a stream restarts and
    /// invalidates the scheduled retry callback, or right before re-emitting on retry).
    public mutating func clearPinnedRetry(
        matchingSeq: UInt32? = nil,
        resetRetryCount: Bool = true
    ) -> SlotRef? {
        guard let pinned = pinnedRetrySlot else { return nil }
        if let matchingSeq, pinned.seq != matchingSeq {
            return nil
        }
        pinnedRetrySlot = nil
        if resetRetryCount {
            nonZeroAckRetries = 0
        }
        return pinned
    }

    /// Clears `lastSentFrame` tracking when `onFrameReady` rejected/skipped sending a frame.
    public mutating func discardUnsentLastFrame(matchingSeq seq: UInt32) {
        if lastSentFrame?.seq == seq {
            lastSentFrame = nil
            lastSentSlotIndex = nil
            pinnedRetrySlot = nil
            nonZeroAckRetries = 0
        }
    }

    /// Resets pacer state and returns any unsent pre-announce or host-rejected retry slots so
    /// the caller cancels them BEFORE calling `pool.retireActiveSlots()`.
    @discardableResult
    public mutating func reset() -> ResetSlots {
        let buffered = bufferedPreAnnounce.map { SlotRef(slotIndex: $0.slotIndex, seq: $0.frame.seq) }
        let pinned = pinnedRetrySlot
        deliveryEnabled = false
        bufferedPreAnnounce = nil
        lastSentSlotIndex = nil
        lastSentFrame = nil
        pinnedRetrySlot = nil
        pendingBackpressurePayload = nil
        nonZeroAckRetries = 0
        return ResetSlots(buffered: buffered, pinnedRetry: pinned)
    }
}

/// Pure lifecycle generation coordinator ensuring a failed automatic restart reserves its
/// generation once and reliably signals `onClosed` when `start()` fails.
public struct StreamRestartCoordinator: Sendable {
    public private(set) var stopped: Bool = false
    public private(set) var generation: UInt64 = 0
    public private(set) var restartAttempts: Int = 0
    public private(set) var lastRestartMs: UInt64 = 0
    public let maxRestarts: Int

    public init(maxRestarts: Int = 5) {
        self.maxRestarts = maxRestarts
    }

    public mutating func reserveFreshStart() -> UInt64? {
        guard !stopped else { return nil }
        generation &+= 1
        return generation
    }

    public func canInstall(reservedGeneration: UInt64) -> Bool {
        !stopped && generation == reservedGeneration
    }

    public mutating func recordHealthyFrame(nowMs: UInt64) {
        if restartAttempts > 0, nowMs >= lastRestartMs, (nowMs - lastRestartMs) > 15_000 {
            restartAttempts = 0
        }
    }

    public enum ErrorDecision: Equatable, Sendable {
        case ignore
        case restart(attempt: Int, reservedGeneration: UInt64)
        case closeTerminal
    }

    public mutating func handleStreamError(recoverable: Bool, nowMs: UInt64) -> ErrorDecision {
        guard !stopped else { return .ignore }
        guard recoverable, restartAttempts < maxRestarts else {
            stopped = true
            generation &+= 1
            return .closeTerminal
        }
        restartAttempts += 1
        lastRestartMs = nowMs
        // Reserve the restart generation ONCE here; start(reservedGeneration:) and catch both match it.
        generation &+= 1
        return .restart(attempt: restartAttempts, reservedGeneration: generation)
    }

    /// Marks the stream closed if `reservedGeneration` is still active after a failed restart.
    public mutating func finishFailedRestart(reservedGeneration: UInt64) -> Bool {
        guard !stopped, generation == reservedGeneration else { return false }
        stopped = true
        generation &+= 1
        return true
    }

    public mutating func markStopped() {
        stopped = true
        generation &+= 1
    }
}

/// Captures one macOS window or popup via `SCStream`, blits each frame with a single
/// `MTLBlitCommandEncoder` command into a session-owned double-buffered `IOSurface` pool,
/// and emits strictly ordered `FRAME_READY` notifications.
///
/// Concurrency invariants:
/// - All pool acquisitions, backpressure replays, pre-announce flushes, live emissions, and ACKs
///   execute serially on `self.queue` (zero out-of-order frames, zero missed wakeups).
/// - All resize and Path A-Lite filter/configuration updates execute under one serialized config
///   owner inside `state` (atomically released only when the queue is empty).
public final class WindowCaptureStream: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private final class SendablePixelBufferBox: @unchecked Sendable {
        let buffer: CVPixelBuffer
        init(_ buffer: CVPixelBuffer) {
            self.buffer = buffer
        }
    }

    private enum ConfigOperation {
        case enablePathALite(
            display: SCDisplay,
            backdropWindow: SCWindow,
            targetWindow: SCWindow,
            shadowPadPt: CGFloat,
            continuation: CheckedContinuation<Bool, Error>
        )
        case disablePathALite(
            targetWindow: SCWindow,
            continuation: CheckedContinuation<Bool, Error>
        )
        case resize(windowFrame: CGRect, displayBounds: CGRect?)
    }

    private struct StreamState {
        var lifecycle = StreamRestartCoordinator()
        var stream: SCStream?
        var configuration: SCStreamConfiguration = SCStreamConfiguration()
        var pointPixelScale: Double = 2.0
        var pathALiteActive: Bool = false
        var filterNeedsIndependentRevert: Bool = false
        var pathALiteGeometry: PathALiteCaptureGeometry?
        var pendingPathALiteGeometry: PathALiteCaptureGeometry?
        var configUpdateInFlight: Bool = false
        var pendingConfigOps: [ConfigOperation] = []
    }

    public let wid: UInt32
    public let windowID: CGWindowID
    public let isPopup: Bool

    private let fps: Int
    private let blitter: MetalFrameBlitter
    private let pool: DoubleBufferedSurfacePool
    private let queue: DispatchQueue
    private let state = OSAllocatedUnfairLock(initialState: StreamState())

    /// Accessed exclusively on the serial capture `queue`.
    private var pacer = CaptureDeliveryPacer<SendablePixelBufferBox>()

    private static let recoverableCodes = Set([-3805, -3804])

    public var onFrameReady: (@Sendable (FrameReadyMessage) -> Bool)?
    public var onClosed: (@Sendable (WindowCaptureStream, UInt32, String) -> Void)?

    public init(
        windowID: CGWindowID,
        isPopup: Bool,
        fps: Int,
        blitter: MetalFrameBlitter,
        pool: DoubleBufferedSurfacePool? = nil,
        allowFallbackToken: Bool = false
    ) {
        self.wid = UInt32(windowID)
        self.windowID = windowID
        self.isPopup = isPopup
        self.fps = max(1, min(fps, 120))
        self.blitter = blitter
        if let sharedPool = pool {
            self.pool = sharedPool
        } else {
            let factory = MetalIOSurfaceBackingFactory(device: blitter.device, allowFallbackToken: allowFallbackToken)
            self.pool = DoubleBufferedSurfacePool(wid: UInt32(windowID), factory: factory)
        }
        self.queue = DispatchQueue(label: "sh.kido.seamless.capture.\(windowID)", qos: .userInteractive)
        super.init()
    }

    public var currentScale: Double {
        state.withLock { $0.pointPixelScale }
    }

    public var lifecycleGeneration: UInt64 {
        state.withLock { $0.lifecycle.generation }
    }

    public var needsIndependentFilterRevert: Bool {
        state.withLock { $0.filterNeedsIndependentRevert }
    }

    /// Enables `FRAME_READY` emission strictly on the serial capture `queue`, guaranteeing any
    /// buffered pre-announcement frame flushes before any subsequent live frame (`seq=N` before `N+1`),
    /// or replaying a pending backpressure payload when no pre-announce frame was buffered.
    public func enableFrameDelivery() {
        queue.async { [weak self] in
            guard let self else { return }
            guard self.state.withLock({ !$0.lifecycle.stopped }) else { return }
            switch self.pacer.enableDelivery() {
            case .none:
                break
            case .emitBuffered(let buffered):
                let sent = self.onFrameReady?(buffered.frame) ?? false
                if !sent {
                    self.pacer.discardUnsentLastFrame(matchingSeq: buffered.frame.seq)
                    self.pool.cancelSlot(slotIndex: buffered.slotIndex, seq: buffered.frame.seq)
                }
            case .replayPending(let pendingBox):
                self.processPixelBufferOnQueue(pendingBox.buffer, nowMs: MonotonicClock.nowMs())
            }
        }
    }

    /// Serializes host `FRAME_ACK` processing onto the capture `queue` so ACK slot release,
    /// backpressure replay, and non-zero ACK retries never race capture emission.
    public func acknowledge(seq: UInt32, status: UInt32 = 0) {
        // Strongly capture `self` in this single-execution block so a retiring stream always delivers
        // the ACK to the session-owned surface pool even if removed from daemon maps first.
        queue.async { [self] in
            let stopped = self.state.withLock { $0.lifecycle.stopped }
            if stopped {
                _ = self.pool.acknowledge(seq: seq)
                return
            }

            let outcome = self.pacer.handleAck(seq: seq, status: status)
            switch outcome {
            case .releaseOnly:
                _ = self.pool.acknowledge(seq: seq)

            case .releaseAndReplay(let pendingBox):
                _ = self.pool.acknowledge(seq: seq)
                self.processPixelBufferOnQueue(pendingBox.buffer, nowMs: MonotonicClock.nowMs())

            case .keepPinnedAndRetry(let retryFrame):
                let expectedGen = self.state.withLock { $0.lifecycle.generation }
                self.queue.asyncAfter(deadline: .now() + .milliseconds(100)) { [weak self] in
                    guard let self else { return }
                    let valid = self.state.withLock { !$0.lifecycle.stopped && $0.lifecycle.generation == expectedGen }
                    guard valid, self.pacer.deliveryEnabled, self.pacer.lastSentFrame?.seq == retryFrame.seq else {
                        if let pinned = self.pacer.clearPinnedRetry(matchingSeq: retryFrame.seq) {
                            self.pool.cancelSlot(slotIndex: pinned.slotIndex, seq: pinned.seq)
                        }
                        return
                    }
                    // Clear pinned retry ownership BEFORE re-emitting (preserving retry counter)
                    // so subsequent captures, restarts, or teardown treat the reissued frame as host-owned.
                    guard let reissuedSlot = self.pacer.clearPinnedRetry(
                        matchingSeq: retryFrame.seq,
                        resetRetryCount: false
                    ) else {
                        return
                    }
                    let sent = self.onFrameReady?(retryFrame) ?? false
                    if !sent {
                        self.pacer.discardUnsentLastFrame(matchingSeq: retryFrame.seq)
                        self.pool.cancelSlot(slotIndex: reissuedSlot.slotIndex, seq: reissuedSlot.seq)
                    }
                }
            }
        }
    }

    public func start(window: SCWindow) async throws {
        try await start(window: window, reservedGeneration: nil)
    }

    private func start(window: SCWindow, reservedGeneration: UInt64?) async throws {
        let expectedGen: UInt64? = state.withLock { s in
            if let reserved = reservedGeneration {
                return s.lifecycle.canInstall(reservedGeneration: reserved) ? reserved : nil
            }
            return s.lifecycle.reserveFreshStart()
        }
        guard let gen = expectedGen else { return }

        let filter = SCContentFilter(desktopIndependentWindow: window)
        let scale = max(Double(filter.pointPixelScale), 1.0)
        let cfg = makeBaseConfiguration(
            widthPx: evenPixelSize(window.frame.width, scale: scale),
            heightPx: evenPixelSize(window.frame.height, scale: scale),
            pathALite: false
        )

        let scStream = SCStream(filter: filter, configuration: cfg, delegate: self)
        try scStream.addStreamOutput(self, type: .screen, sampleHandlerQueue: queue)
        try await scStream.startCapture()

        let toStop: SCStream? = state.withLock { s in
            guard s.lifecycle.canInstall(reservedGeneration: gen) else {
                return scStream
            }
            let previous = s.stream
            s.stream = scStream
            s.pointPixelScale = scale
            s.configuration = cfg
            s.pathALiteActive = false
            s.filterNeedsIndependentRevert = false
            s.pathALiteGeometry = nil
            s.pendingPathALiteGeometry = nil
            return previous
        }
        if let toStop {
            try? toStop.removeStreamOutput(self, type: .screen)
            try? await toStop.stopCapture()
        }
    }

    /// Switches an active normal window stream to Path A-Lite single-pass display capture on the
    /// unified configuration serializer. Returns `true` strictly when committed to an active stream.
    public func enablePathALite(
        display: SCDisplay,
        backdropWindow: SCWindow,
        targetWindow: SCWindow,
        shadowPadPt: CGFloat = BackdropCropMath.defaultShadowPadPt
    ) async throws -> Bool {
        guard !isPopup else { return false }
        return try await withCheckedThrowingContinuation { continuation in
            enqueueConfigOp(.enablePathALite(
                display: display,
                backdropWindow: backdropWindow,
                targetWindow: targetWindow,
                shadowPadPt: shadowPadPt,
                continuation: continuation
            ))
        }
    }

    /// Reverts a stream from Path A-Lite back to `SCContentFilter(desktopIndependentWindow:)` on
    /// the unified configuration serializer. Returns `true` when reverted or already inactive.
    public func disablePathALite(targetWindow: SCWindow) async throws -> Bool {
        try await withCheckedThrowingContinuation { continuation in
            enqueueConfigOp(.disablePathALite(
                targetWindow: targetWindow,
                continuation: continuation
            ))
        }
    }

    /// Enqueues a resize/crop update on the unified configuration serializer.
    public func updateDimensionsIfNeeded(windowFrame: CGRect, displayBounds: CGRect? = nil) {
        enqueueConfigOp(.resize(windowFrame: windowFrame, displayBounds: displayBounds))
    }

    private func enqueueConfigOp(_ op: ConfigOperation) {
        let decision: (startDrain: Bool, immediateResult: (CheckedContinuation<Bool, Error>, Bool)?) = state.withLock { s in
            guard !s.lifecycle.stopped else {
                switch op {
                case .enablePathALite(_, _, _, _, let c):
                    return (false, (c, false))
                case .disablePathALite(_, let c):
                    // A stopped stream is already no longer capturing Path A-Lite.
                    return (false, (c, true))
                case .resize:
                    return (false, nil)
                }
            }
            if case .resize = op, let last = s.pendingConfigOps.last, case .resize = last {
                // Coalesce consecutive pending resizes into the latest frame/display bounds.
                s.pendingConfigOps[s.pendingConfigOps.count - 1] = op
            } else {
                s.pendingConfigOps.append(op)
            }
            if s.configUpdateInFlight {
                return (false, nil)
            }
            s.configUpdateInFlight = true
            return (true, nil)
        }
        if let (c, value) = decision.immediateResult {
            c.resume(returning: value)
            return
        }
        guard decision.startDrain else { return }

        Task.detached(priority: .utility) { [weak self] in
            await self?.drainConfigOperations()
        }
    }

    private func resumeCancelledConfigOps(_ ops: [ConfigOperation]) {
        for op in ops {
            switch op {
            case .enablePathALite(_, _, _, _, let c):
                c.resume(returning: false)
            case .disablePathALite(_, let c):
                c.resume(returning: true)
            case .resize:
                break
            }
        }
    }

    private func drainConfigOperations() async {
        while true {
            // Atomically dequeue next operation OR release configUpdateInFlight ownership when empty.
            let batch: (nextOp: ConfigOperation?, cancelled: [ConfigOperation]) = state.withLock { s in
                if s.lifecycle.stopped {
                    s.configUpdateInFlight = false
                    let leftover = s.pendingConfigOps
                    s.pendingConfigOps.removeAll()
                    return (nil, leftover)
                }
                guard !s.pendingConfigOps.isEmpty else {
                    s.configUpdateInFlight = false
                    return (nil, [])
                }
                return (s.pendingConfigOps.removeFirst(), [])
            }
            if !batch.cancelled.isEmpty {
                resumeCancelledConfigOps(batch.cancelled)
            }
            guard let op = batch.nextOp else { return }

            switch op {
            case .enablePathALite(let display, let backdropWindow, let targetWindow, let shadowPadPt, let continuation):
                do {
                    let committed = try await executeEnablePathALite(
                        display: display,
                        backdropWindow: backdropWindow,
                        targetWindow: targetWindow,
                        shadowPadPt: shadowPadPt
                    )
                    continuation.resume(returning: committed)
                } catch {
                    continuation.resume(throwing: error)
                }

            case .disablePathALite(let targetWindow, let continuation):
                do {
                    let committed = try await executeDisablePathALite(targetWindow: targetWindow)
                    continuation.resume(returning: committed)
                } catch {
                    continuation.resume(throwing: error)
                }

            case .resize(let windowFrame, let displayBounds):
                await executeResize(windowFrame: windowFrame, displayBounds: displayBounds)
            }
        }
    }

    private func executeEnablePathALite(
        display: SCDisplay,
        backdropWindow: SCWindow,
        targetWindow: SCWindow,
        shadowPadPt: CGFloat
    ) async throws -> Bool {
        let filter = SCContentFilter(display: display, including: [backdropWindow, targetWindow])
        // Read destination display scale directly from the new filter (fixes cross-DPI migration).
        let destScale = max(Double(filter.pointPixelScale), 1.0)
        let geom = BackdropCropMath.paddedCaptureGeometry(
            windowFrame: targetWindow.frame,
            displayBounds: display.frame,
            shadowPadPt: shadowPadPt,
            scale: destScale
        )
        let cfg = makeBaseConfiguration(
            widthPx: geom.surfaceWidthPx,
            heightPx: geom.surfaceHeightPx,
            pathALite: true
        )
        cfg.sourceRect = geom.sourceRectInDisplayPt

        let snapshot: (stream: SCStream, gen: UInt64)? = state.withLock { s in
            guard !s.lifecycle.stopped, let active = s.stream else { return nil }
            // Publish pending geometry BEFORE awaiting so the first new-filter frame crops cleanly.
            s.pendingPathALiteGeometry = geom
            return (active, s.lifecycle.generation)
        }
        guard let snap = snapshot else { return false }

        var filterUpdated = false
        do {
            try await snap.stream.updateContentFilter(filter)
            filterUpdated = true
            state.withLock { s in
                if s.stream === snap.stream {
                    s.filterNeedsIndependentRevert = true
                }
            }
            try await snap.stream.updateConfiguration(cfg)
            return state.withLock { s in
                s.pendingPathALiteGeometry = nil
                guard s.lifecycle.canInstall(reservedGeneration: snap.gen), s.stream === snap.stream else {
                    return false
                }
                s.pointPixelScale = destScale
                s.configuration = cfg
                s.pathALiteActive = true
                s.filterNeedsIndependentRevert = false
                s.pathALiteGeometry = geom
                return true
            }
        } catch {
            state.withLock { $0.pendingPathALiteGeometry = nil }
            if filterUpdated {
                let revertFilter = SCContentFilter(desktopIndependentWindow: targetWindow)
                if (try? await snap.stream.updateContentFilter(revertFilter)) != nil {
                    state.withLock { s in
                        if s.stream === snap.stream && !s.pathALiteActive {
                            s.filterNeedsIndependentRevert = false
                        }
                    }
                }
            }
            throw error
        }
    }

    private func executeDisablePathALite(targetWindow: SCWindow) async throws -> Bool {
        let snapshot: (stream: SCStream?, gen: UInt64, needsDisable: Bool) = state.withLock { s in
            guard !s.lifecycle.stopped else { return (nil, s.lifecycle.generation, false) }
            return (s.stream, s.lifecycle.generation, s.pathALiteActive || s.filterNeedsIndependentRevert)
        }
        guard snapshot.needsDisable else { return true }
        guard let active = snapshot.stream else { return false }

        let filter = SCContentFilter(desktopIndependentWindow: targetWindow)
        let scale = max(Double(filter.pointPixelScale), 1.0)
        let cfg = makeBaseConfiguration(
            widthPx: evenPixelSize(targetWindow.frame.width, scale: scale),
            heightPx: evenPixelSize(targetWindow.frame.height, scale: scale),
            pathALite: false
        )
        try await active.updateContentFilter(filter)
        try await active.updateConfiguration(cfg)

        return state.withLock { s in
            guard s.lifecycle.canInstall(reservedGeneration: snapshot.gen), s.stream === active else {
                return false
            }
            s.pointPixelScale = scale
            s.configuration = cfg
            s.pathALiteActive = false
            s.filterNeedsIndependentRevert = false
            s.pathALiteGeometry = nil
            s.pendingPathALiteGeometry = nil
            return true
        }
    }

    private func executeResize(windowFrame: CGRect, displayBounds: CGRect?) async {
        let plan: (
            stream: SCStream,
            gen: UInt64,
            cfg: SCStreamConfiguration,
            geom: PathALiteCaptureGeometry?
        )? = state.withLock { s in
            guard !s.lifecycle.stopped, let active = s.stream else { return nil }

            let targetW: Int
            let targetH: Int
            var newSourceRect: CGRect?
            var newGeom: PathALiteCaptureGeometry?

            if s.pathALiteActive {
                // Skip committing a Path A-Lite crop when the window extends off-edge so
                // syncPathALiteBackdrop reverts to independent-window capture without clipping.
                guard let dispBounds = displayBounds,
                      BackdropCropMath.displayContainsWindow(windowFrame, displayBounds: dispBounds) else {
                    return nil
                }
                let geom = BackdropCropMath.paddedCaptureGeometry(
                    windowFrame: windowFrame,
                    displayBounds: dispBounds,
                    scale: s.pointPixelScale
                )
                targetW = geom.surfaceWidthPx
                targetH = geom.surfaceHeightPx
                newSourceRect = geom.sourceRectInDisplayPt
                newGeom = geom
            } else {
                targetW = evenPixelSize(windowFrame.width, scale: s.pointPixelScale)
                targetH = evenPixelSize(windowFrame.height, scale: s.pointPixelScale)
            }

            let sameSize = targetW == s.configuration.width && targetH == s.configuration.height
            let sameRect = (newSourceRect == nil || newSourceRect == s.configuration.sourceRect)
            if sameSize && sameRect {
                // Commit crop-only shifts near display edges even when sourceRect/size stay unchanged.
                if s.pathALiteActive, let geom = newGeom, geom != s.pathALiteGeometry {
                    s.pathALiteGeometry = geom
                }
                return nil
            }

            let cfg = makeBaseConfiguration(widthPx: targetW, heightPx: targetH, pathALite: s.pathALiteActive)
            if let rect = newSourceRect {
                cfg.sourceRect = rect
            }
            if s.pathALiteActive {
                s.pendingPathALiteGeometry = newGeom
            }
            return (active, s.lifecycle.generation, cfg, newGeom)
        }
        guard let work = plan else { return }

        do {
            try await work.stream.updateConfiguration(work.cfg)
            state.withLock { s in
                s.pendingPathALiteGeometry = nil
                guard s.lifecycle.canInstall(reservedGeneration: work.gen), s.stream === work.stream else { return }
                s.configuration = work.cfg
                if s.pathALiteActive {
                    s.pathALiteGeometry = work.geom
                }
            }
        } catch {
            state.withLock { $0.pendingPathALiteGeometry = nil }
        }
    }

    public func stop() {
        let cleanup: (stream: SCStream?, pendingOps: [ConfigOperation]) = state.withLock { s in
            s.lifecycle.markStopped()
            let active = s.stream
            s.stream = nil
            s.pathALiteActive = false
            s.filterNeedsIndependentRevert = false
            s.pathALiteGeometry = nil
            s.pendingPathALiteGeometry = nil
            let ops = s.pendingConfigOps
            s.pendingConfigOps.removeAll()
            return (active, ops)
        }
        resumeCancelledConfigOps(cleanup.pendingOps)
        if let activeStream = cleanup.stream {
            try? activeStream.removeStreamOutput(self, type: .screen)
            Task.detached(priority: .utility) {
                try? await activeStream.stopCapture()
            }
        }
        // Strongly capture `self` in this single-execution teardown block so dropping the stream from
        // daemon maps never skips cancelling unsent slots and retiring active host-owned slots.
        queue.async { [self] in
            self.teardownPacerAndRetireOnQueue()
        }
    }

    private func teardownPacerAndRetireOnQueue() {
        let toCancel = pacer.reset()
        if let buffered = toCancel.buffered {
            pool.cancelSlot(slotIndex: buffered.slotIndex, seq: buffered.seq)
        }
        if let pinned = toCancel.pinnedRetry {
            pool.cancelSlot(slotIndex: pinned.slotIndex, seq: pinned.seq)
        }
        pool.retireActiveSlots()
    }

    // MARK: - SCStreamOutput (always called on serial `self.queue`)

    public func stream(
        _ stream: SCStream,
        didOutputSampleBuffer sampleBuffer: CMSampleBuffer,
        of type: SCStreamOutputType
    ) {
        guard type == .screen, sampleBuffer.isValid,
              let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let info = attachments.first,
              let rawStatus = info[.status] as? Int,
              SCFrameStatus(rawValue: rawStatus) == .complete,
              let pixelBuffer = sampleBuffer.imageBuffer else {
            return
        }

        let nowMs = MonotonicClock.nowMs()
        let active = state.withLock { s -> Bool in
            guard !s.lifecycle.stopped else { return false }
            s.lifecycle.recordHealthyFrame(nowMs: nowMs)
            return true
        }
        guard active else { return }

        processPixelBufferOnQueue(pixelBuffer, nowMs: nowMs)
    }

    private func processPixelBufferOnQueue(_ pixelBuffer: CVPixelBuffer, nowMs: UInt64) {
        let srcW = CVPixelBufferGetWidth(pixelBuffer)
        let srcH = CVPixelBufferGetHeight(pixelBuffer)
        guard srcW > 0, srcH > 0 else { return }

        let acquired: AcquiredSurfaceSlot?
        do {
            acquired = try pool.acquireSlot(width: srcW, height: srcH, nowMs: nowMs)
        } catch {
            return
        }
        guard let slot = acquired,
              let metalBacking = slot.backing as? MetalIOSurfaceBacking else {
            pacer.recordBackpressurePayload(SendablePixelBufferBox(pixelBuffer))
            return
        }

        do {
            try blitter.blit(pixelBuffer: pixelBuffer, into: metalBacking)
        } catch {
            pool.cancelSlot(slotIndex: slot.slotIndex, seq: slot.seq)
            return
        }

        let snap: (
            stopped: Bool,
            scale: Double,
            geom: PathALiteCaptureGeometry?,
            pendingGeom: PathALiteCaptureGeometry?
        ) = state.withLock { s in
            (
                s.lifecycle.stopped,
                s.pointPixelScale,
                s.pathALiteActive ? s.pathALiteGeometry : nil,
                s.pendingPathALiteGeometry
            )
        }
        guard !snap.stopped else {
            pool.cancelSlot(slotIndex: slot.slotIndex, seq: slot.seq)
            return
        }

        let msg = FrameReadyGeometryBuilder.build(
            wid: wid,
            seq: slot.seq,
            srcWidth: srcW,
            srcHeight: srcH,
            scale: snap.scale,
            token: metalBacking.token,
            pathALiteGeometry: snap.geom,
            pendingPathALiteGeometry: snap.pendingGeom
        )

        let result = pacer.recordBlittedFrame(slotIndex: slot.slotIndex, frame: msg)
        for cancelled in result.cancelledSlots {
            pool.cancelSlot(slotIndex: cancelled.slotIndex, seq: cancelled.seq)
        }
        if let toEmit = result.emitNow {
            let sent = onFrameReady?(toEmit) ?? false
            if !sent {
                pacer.discardUnsentLastFrame(matchingSeq: toEmit.seq)
                pool.cancelSlot(slotIndex: slot.slotIndex, seq: slot.seq)
            }
        }
    }

    // MARK: - SCStreamDelegate

    public func stream(_ stream: SCStream, didStopWithError error: Error) {
        let code = (error as NSError).code
        let outcome: (decision: StreamRestartCoordinator.ErrorDecision, cancelledOps: [ConfigOperation]) = state.withLock { s in
            guard s.stream === stream else { return (.ignore, []) }
            let d = s.lifecycle.handleStreamError(
                recoverable: Self.recoverableCodes.contains(code),
                nowMs: MonotonicClock.nowMs()
            )
            var cancelled: [ConfigOperation] = []
            if d != .ignore {
                s.stream = nil
                s.pathALiteActive = false
                s.filterNeedsIndependentRevert = false
                s.pathALiteGeometry = nil
                s.pendingPathALiteGeometry = nil
                if d == .closeTerminal {
                    cancelled = s.pendingConfigOps
                    s.pendingConfigOps.removeAll()
                }
            }
            return (d, cancelled)
        }
        resumeCancelledConfigOps(outcome.cancelledOps)

        switch outcome.decision {
        case .ignore:
            return
        case .closeTerminal:
            queue.async { [self] in
                self.teardownPacerAndRetireOnQueue()
            }
            onClosed?(self, wid, "\(error.localizedDescription) [\(code)]")

        case .restart(let attempt, let reservedGen):
            // Release any pinned non-zero-ACK retry slot whose scheduled retry was invalidated by the gen bump.
            queue.async { [self] in
                if let pinned = self.pacer.clearPinnedRetry() {
                    self.pool.cancelSlot(slotIndex: pinned.slotIndex, seq: pinned.seq)
                }
            }
            Task.detached(priority: .utility) { [weak self] in
                guard let self else { return }
                try? await Task.sleep(nanoseconds: UInt64(attempt) * 500_000_000)
                guard self.state.withLock({ $0.lifecycle.canInstall(reservedGeneration: reservedGen) }) else { return }
                do {
                    let snap = try await ShareableContentCache.shared.snapshot(forceRefresh: true)
                    guard self.state.withLock({ $0.lifecycle.canInstall(reservedGeneration: reservedGen) }) else { return }
                    guard let win = snap.windows.first(where: { $0.windowID == self.windowID }) else {
                        let failCleanup: (shouldClose: Bool, ops: [ConfigOperation]) = self.state.withLock { s in
                            guard s.lifecycle.finishFailedRestart(reservedGeneration: reservedGen) else {
                                return (false, [])
                            }
                            let ops = s.pendingConfigOps
                            s.pendingConfigOps.removeAll()
                            return (true, ops)
                        }
                        self.resumeCancelledConfigOps(failCleanup.ops)
                        if failCleanup.shouldClose {
                            self.queue.async {
                                self.teardownPacerAndRetireOnQueue()
                            }
                            self.onClosed?(self, self.wid, "window closed")
                        }
                        return
                    }
                    try await self.start(window: win, reservedGeneration: reservedGen)
                } catch {
                    let failCleanup: (shouldClose: Bool, ops: [ConfigOperation]) = self.state.withLock { s in
                        guard s.lifecycle.finishFailedRestart(reservedGeneration: reservedGen) else {
                            return (false, [])
                        }
                        let ops = s.pendingConfigOps
                        s.pendingConfigOps.removeAll()
                        return (true, ops)
                    }
                    self.resumeCancelledConfigOps(failCleanup.ops)
                    if failCleanup.shouldClose {
                        self.queue.async {
                            self.teardownPacerAndRetireOnQueue()
                        }
                        self.onClosed?(self, self.wid, "restart failed: \(error.localizedDescription)")
                    }
                }
            }
        }
    }

    // MARK: - Helpers

    private func makeBaseConfiguration(widthPx: Int, heightPx: Int, pathALite: Bool) -> SCStreamConfiguration {
        let cfg = SCStreamConfiguration()
        cfg.width = max(2, min(widthPx, SeamlessProtocol.maxSurfaceDimension))
        cfg.height = max(2, min(heightPx, SeamlessProtocol.maxSurfaceDimension))
        cfg.pixelFormat = kCVPixelFormatType_32BGRA
        cfg.backgroundColor = CGColor.clear
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(fps))
        cfg.queueDepth = 4
        cfg.showsCursor = false
        cfg.scalesToFit = false
        cfg.capturesAudio = false
        cfg.ignoreShadowsSingleWindow = !pathALite
        if #available(macOS 14.2, *) {
            cfg.includeChildWindows = !isPopup
        }
        return cfg
    }

    private func evenPixelSize(_ points: CGFloat, scale: Double) -> Int {
        let safeScale = (scale.isFinite && scale >= 1.0) ? scale : 1.0
        let px = SeamlessMath.clampedInt(
            Double(points) * safeScale,
            min: 2,
            max: SeamlessProtocol.maxSurfaceDimension
        )
        return px - (px % 2)
    }
}
