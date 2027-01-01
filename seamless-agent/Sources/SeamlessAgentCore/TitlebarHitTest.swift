import ApplicationServices
import CoreGraphics
import Foundation
import os

@_silgen_name("_AXUIElementGetWindow")
private func _AXUIElementGetWindowForHitTest(
    _ element: AXUIElement,
    _ windowID: UnsafeMutablePointer<CGWindowID>
) -> AXError

/// Lightweight Accessibility tree node snapshot used for pure titlebar hit-test calculation and tests.
public struct AXNodeSnapshot: Equatable, Sendable {
    public var role: String
    public var subrole: String?
    /// Frame in global screen points (top-left origin, same coordinate space as `SCWindow.frame`).
    public var frame: CGRect
    public var children: [AXNodeSnapshot]

    public init(role: String, subrole: String? = nil, frame: CGRect, children: [AXNodeSnapshot] = []) {
        self.role = role
        self.subrole = subrole
        self.frame = frame
        self.children = children
    }
}

/// Pre-enumerated titlebar drag mask emitted inside `WINDOW_LIST` for local `< 0.01 ms` Wayland drags.
public struct TitlebarMask: Equatable, Sendable {
    public var dragRects: [WireRect]
    public var excludeRects: [WireRect]

    public init(dragRects: [WireRect] = [], excludeRects: [WireRect] = []) {
        self.dragRects = dragRects
        self.excludeRects = excludeRects
    }

    public static let empty = TitlebarMask()
}

/// Pure titlebar drag/exclude rectangle geometry engine.
public enum TitlebarHitTest {
    public static let defaultTitlebarHeight: Int32 = 28
    public static let tahoeToolbarTitlebarHeight: Int32 = 56
    public static let defaultTrafficLightExclusionWidth: Int32 = 78
    public static let maxTitlebarBandHeight: Int32 = 96
    public static let maxTraversalDepth: Int = 6
    public static let maxNodeBudget: Int = 256

    /// Safe fallback titlebar mask used before AX enumeration completes, when Accessibility TCC
    /// is not granted, or after transient AX errors. Reserves the left-anchored traffic-light zone
    /// (`0..<78 pt`) in `excludeRects` while adapting drag bands for macOS Tahoe toolbar apps
    /// (`56 pt`) and whole-window background-draggable compact apps like Calculator.
    public static func fallbackMask(windowFrame: CGRect, appName: String = "") -> TitlebarMask {
        guard !windowFrame.isNull, !windowFrame.isInfinite,
              windowFrame.width.isFinite, windowFrame.height.isFinite else {
            return .empty
        }
        let winW = SeamlessMath.clampedNonNegativeInt32(windowFrame.width)
        let winH = SeamlessMath.clampedNonNegativeInt32(windowFrame.height)
        guard winW > 0, winH > 0 else { return .empty }

        let topH = min(defaultTitlebarHeight, winH)
        let tlW = min(defaultTrafficLightExclusionWidth, winW)
        let exclude = tlW > 0 && topH > 0 ? [WireRect(x: 0, y: 0, w: tlW, h: topH)] : []

        if VmmWindowEnumeration.tahoeConcentricCompactApps.contains(appName) {
            var drags = [WireRect(x: 0, y: 0, w: winW, h: topH)]
            if winH > topH {
                drags.append(WireRect(x: 0, y: topH, w: winW, h: winH - topH))
            }
            return TitlebarMask(dragRects: drags, excludeRects: exclude)
        }

        let targetBand = VmmWindowEnumeration.tahoeChromeApps.contains(appName)
            ? tahoeToolbarTitlebarHeight
            : defaultTitlebarHeight
        let h = min(targetBand, winH)
        guard h > 0 else { return .empty }
        return TitlebarMask(dragRects: [WireRect(x: 0, y: 0, w: winW, h: h)], excludeRects: exclude)
    }

    /// Accessibility roles representing interactive controls that must never start a window drag.
    public static let interactiveRoles: Set<String> = [
        "AXButton",
        "AXMenuButton",
        "AXRadioButton",
        "AXPopUpButton",
        "AXCheckBox",
        "AXTextField",
        "AXSearchField",
        "AXComboBox",
        "AXTabGroup",
        "AXSegmentedControl",
        "AXSlider",
        "AXDisclosureTriangle",
    ]

    /// Accessibility subroles representing interactive titlebar/toolbar controls.
    public static let interactiveSubroles: Set<String> = [
        "AXCloseButton",
        "AXMinimizeButton",
        "AXZoomButton",
        "AXFullScreenButton",
        "AXSegment",
    ]

    /// Returns true if a node with `(role, subrole)` is an interactive control.
    public static func isInteractive(role: String, subrole: String?) -> Bool {
        if let subrole, interactiveSubroles.contains(subrole) {
            return true
        }
        return interactiveRoles.contains(role)
    }

    /// Computes window-local `drag_rects` and `exclude_rects` from a snapshot of AX children.
    public static func buildMask(
        windowFrame: CGRect,
        isPopup: Bool,
        nodes: [AXNodeSnapshot]
    ) -> TitlebarMask {
        guard !isPopup,
              !windowFrame.isNull, !windowFrame.isInfinite,
              windowFrame.origin.x.isFinite, windowFrame.origin.y.isFinite,
              windowFrame.width.isFinite, windowFrame.height.isFinite else {
            return .empty
        }
        let winW = SeamlessMath.clampedNonNegativeInt32(windowFrame.width)
        let winH = SeamlessMath.clampedNonNegativeInt32(windowFrame.height)
        guard winW > 0, winH > 0 else {
            return .empty
        }

        let windowBounds = WireRect(x: 0, y: 0, w: winW, h: winH)
        var bandHeight: Int32 = min(defaultTitlebarHeight, winH)

        // First pass: detect AXToolbar and traffic-light buttons to size the draggable band accurately.
        func inspectBand(_ node: AXNodeSnapshot, depth: Int) {
            guard depth <= maxTraversalDepth else { return }
            let local = toWindowLocal(node.frame, windowOrigin: windowFrame.origin)
            if node.role == "AXToolbar", !local.isEmpty, local.minY <= 36 {
                let clampedBottom = min(max(local.maxY, defaultTitlebarHeight), min(winH, maxTitlebarBandHeight))
                bandHeight = max(bandHeight, clampedBottom)
            }
            if let sub = node.subrole,
               sub == "AXCloseButton" || sub == "AXMinimizeButton" || sub == "AXZoomButton" || sub == "AXFullScreenButton",
               !local.isEmpty, local.minY <= 36 {
                let bottomPlusPad = Int32(clamping: Int64(local.maxY) + 8)
                let clampedBottom = min(max(bottomPlusPad, defaultTitlebarHeight), min(winH, maxTitlebarBandHeight))
                bandHeight = max(bandHeight, clampedBottom)
            }
            for child in node.children {
                inspectBand(child, depth: depth + 1)
            }
        }
        for root in nodes {
            inspectBand(root, depth: 0)
        }

        let dragBand = WireRect(x: 0, y: 0, w: winW, h: min(bandHeight, winH))
        guard !dragBand.isEmpty else { return .empty }

        // Second pass: collect all interactive control rects overlapping the drag band.
        var rawExcludes: [WireRect] = []
        var visited = 0

        func collectExcludes(_ node: AXNodeSnapshot, depth: Int) {
            guard depth <= maxTraversalDepth, visited < maxNodeBudget else { return }
            visited += 1

            let local = toWindowLocal(node.frame, windowOrigin: windowFrame.origin)
            // Skip entire subtrees positioned completely below the titlebar band.
            if !local.isEmpty && Int64(local.minY) > Int64(dragBand.maxY) + 8 {
                return
            }

            if isInteractive(role: node.role, subrole: node.subrole) {
                if let clipped = local.intersection(dragBand)?.intersection(windowBounds), !clipped.isEmpty {
                    rawExcludes.append(clipped)
                }
                // Interactive controls themselves block dragging; no need to descend into their labels.
                return
            }

            for child in node.children {
                collectExcludes(child, depth: depth + 1)
            }
        }

        for root in nodes {
            collectExcludes(root, depth: 0)
        }

        let deduped = deduplicateRects(rawExcludes)
        return TitlebarMask(dragRects: [dragBand], excludeRects: deduped)
    }

    /// Evaluates `< 0.01 ms` local drag hit-test matching host `kido-seamless`:
    /// point must lie inside at least one `dragRect` and outside every `excludeRect`.
    public static func isDraggable(
        x: Double,
        y: Double,
        dragRects: [WireRect],
        excludeRects: [WireRect]
    ) -> Bool {
        guard x.isFinite, y.isFinite else { return false }
        guard dragRects.contains(where: { $0.contains(x: x, y: y) }) else {
            return false
        }
        return !excludeRects.contains(where: { $0.contains(x: x, y: y) })
    }

    /// Exact rectilinear subtraction `dragRects \ excludeRects` yielding non-overlapping draggable strips.
    public static func subtractExcludeRects(
        dragRects: [WireRect],
        excludeRects: [WireRect]
    ) -> [WireRect] {
        var current = dragRects.filter { !$0.isEmpty }
        for cut in excludeRects where !cut.isEmpty {
            var next: [WireRect] = []
            next.reserveCapacity(current.count)
            for rect in current {
                guard let overlap = rect.intersection(cut) else {
                    next.append(rect)
                    continue
                }
                if overlap.minY > rect.minY {
                    next.append(WireRect(x: rect.minX, y: rect.minY, w: rect.w, h: overlap.minY - rect.minY))
                }
                if overlap.maxY < rect.maxY {
                    next.append(WireRect(x: rect.minX, y: overlap.maxY, w: rect.w, h: rect.maxY - overlap.maxY))
                }
                if overlap.minX > rect.minX {
                    next.append(WireRect(x: rect.minX, y: overlap.minY, w: overlap.minX - rect.minX, h: overlap.h))
                }
                if overlap.maxX < rect.maxX {
                    next.append(WireRect(x: overlap.maxX, y: overlap.minY, w: rect.maxX - overlap.maxX, h: overlap.h))
                }
            }
            current = next
        }
        return current
            .filter { !$0.isEmpty }
            .sorted { ($0.y, $0.x, $0.w, $0.h) < ($1.y, $1.x, $1.w, $1.h) }
    }

    public static func toWindowLocal(_ globalFrame: CGRect, windowOrigin: CGPoint) -> WireRect {
        guard !globalFrame.isNull, !globalFrame.isInfinite,
              globalFrame.origin.x.isFinite, globalFrame.origin.y.isFinite,
              globalFrame.size.width.isFinite, globalFrame.size.height.isFinite,
              windowOrigin.x.isFinite, windowOrigin.y.isFinite else {
            return WireRect(x: 0, y: 0, w: 0, h: 0)
        }
        return WireRect(
            x: SeamlessMath.clampedInt32(Double(globalFrame.origin.x) - Double(windowOrigin.x)),
            y: SeamlessMath.clampedInt32(Double(globalFrame.origin.y) - Double(windowOrigin.y)),
            w: SeamlessMath.clampedNonNegativeInt32(globalFrame.size.width),
            h: SeamlessMath.clampedNonNegativeInt32(globalFrame.size.height)
        )
    }

    private static func deduplicateRects(_ rects: [WireRect]) -> [WireRect] {
        var unique: [WireRect] = []
        unique.reserveCapacity(rects.count)
        var seen = Set<WireRect>()
        for r in rects where !r.isEmpty {
            if seen.insert(r).inserted {
                unique.append(r)
            }
        }
        return unique.sorted { ($0.y, $0.x, $0.w, $0.h) < ($1.y, $1.x, $1.w, $1.h) }
    }
}

/// Heap-allocated weak wrapper passed as `AXObserver` refcon and released on the main thread
/// strictly after `CFRunLoopRemoveSource`, eliminating any use-after-free on `deinit`.
private final class AXObserverContext {
    weak var owner: AsyncTitlebarEnumerator?
    let pid: pid_t

    init(owner: AsyncTitlebarEnumerator, pid: pid_t) {
        self.owner = owner
        self.pid = pid
    }
}

/// Main-thread-owned registry for `AXObserver` runloop sources and their retained `AXObserverContext`s.
private final class MainThreadObserverRegistry: @unchecked Sendable {
    struct Entry {
        let observer: AXObserver
        let context: Unmanaged<AXObserverContext>
    }

    private var entries: [pid_t: Entry] = [:]

    func contains(_ pid: pid_t) -> Bool {
        entries[pid] != nil
    }

    func install(pid: pid_t, observer: AXObserver, context: Unmanaged<AXObserverContext>) {
        if let existing = entries.removeValue(forKey: pid) {
            removeEntryOnMainThread(existing)
        }
        CFRunLoopAddSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(observer), .defaultMode)
        entries[pid] = Entry(observer: observer, context: context)
    }

    func remove(pid: pid_t) {
        if let existing = entries.removeValue(forKey: pid) {
            removeEntryOnMainThread(existing)
        }
    }

    func removeAll() {
        let all = Array(entries.values)
        entries.removeAll()
        for entry in all {
            removeEntryOnMainThread(entry)
        }
    }

    private func removeEntryOnMainThread(_ entry: Entry) {
        // Detach from CFRunLoopGetMain() FIRST so no further C callback can read refcon,
        // then balance the retained Unmanaged context.
        CFRunLoopRemoveSource(CFRunLoopGetMain(), AXObserverGetRunLoopSource(entry.observer), .defaultMode)
        entry.context.release()
    }
}

/// Asynchronous Accessibility enumerator + `AXObserver` cache so `mouseDown` never performs
/// synchronous `AXUIElementCopyElementAtPosition` calls.
public final class AsyncTitlebarEnumerator: @unchecked Sendable {
    public struct EnumerationResult: Sendable {
        public let mask: TitlebarMask
        public let authoritative: Bool

        public init(mask: TitlebarMask, authoritative: Bool) {
            self.mask = mask
            self.authoritative = authoritative
        }
    }

    private struct CachedMaskEntry {
        var pid: pid_t
        var appName: String
        var mask: TitlebarMask
        var frame: CGRect
        var authoritative: Bool
    }

    private struct CacheState {
        var stopped: Bool = false
        var entries: [CGWindowID: CachedMaskEntry] = [:]
        var desiredPIDs: Set<pid_t> = []
        var pendingPIDs: Set<pid_t> = []
        var inFlightWIDs: Set<CGWindowID> = []
    }

    private let workQueue = DispatchQueue(label: "sh.kido.seamless.ax-titlebar", qos: .utility)
    private let state = OSAllocatedUnfairLock(initialState: CacheState())
    private let mainRegistry = MainThreadObserverRegistry()
    private var pendingRefresh: DispatchWorkItem?
    private var dirtyPIDsForDebounce: Set<pid_t> = []

    /// Invoked asynchronously when a window's titlebar drag/exclude mask changes.
    public var onMaskUpdated: (@Sendable (CGWindowID, TitlebarMask) -> Void)?
    /// Invoked asynchronously when an `AXObserver` reports structural window/toolbar changes.
    public var onStructureChanged: (@Sendable (pid_t) -> Void)?

    public init() {}

    deinit {
        state.withLock { s in
            s.stopped = true
            s.desiredPIDs.removeAll()
            s.pendingPIDs.removeAll()
        }
        let registry = mainRegistry
        if Thread.isMainThread {
            registry.removeAll()
        } else {
            DispatchQueue.main.async {
                registry.removeAll()
            }
        }
    }

    /// Returns the latest cached mask immediately (or an app-aware titlebar fallback if enumeration is pending).
    public func cachedMask(
        for wid: CGWindowID,
        windowFrame: CGRect,
        isPopup: Bool,
        appName: String = ""
    ) -> TitlebarMask {
        if isPopup { return .empty }
        if let entry = state.withLock({ $0.entries[wid] }) {
            let effectiveApp = appName.isEmpty ? entry.appName : appName
            if entry.frame.size == windowFrame.size {
                return entry.mask
            }
            return Self.resizedPreservedMask(
                from: entry.mask,
                newWindowFrame: windowFrame,
                appName: effectiveApp
            )
        }
        return TitlebarHitTest.fallbackMask(windowFrame: windowFrame, appName: appName)
    }

    /// Marks cached masks for `pid` as non-authoritative so the next refresh re-enumerates them
    /// while preserving existing `excludeRects` in the interim (preventing titlebar drag flicker).
    public func invalidateMasks(forPID pid: pid_t) {
        state.withLock { s in
            for (wid, var entry) in s.entries where entry.pid == pid {
                entry.authoritative = false
                s.entries[wid] = entry
            }
        }
    }

    /// Schedules asynchronous titlebar enumeration for a window (skips only when frame is unchanged
    /// and the previous AX enumeration succeeded authoritatively).
    public func scheduleEnumeration(
        pid: pid_t,
        wid: CGWindowID,
        windowFrame: CGRect,
        isPopup: Bool,
        appName: String = "",
        force: Bool = false
    ) {
        if isPopup {
            state.withLock { s in
                s.entries[wid] = CachedMaskEntry(
                    pid: pid,
                    appName: appName,
                    mask: .empty,
                    frame: windowFrame,
                    authoritative: true
                )
            }
            return
        }
        let shouldRun = state.withLock { s -> Bool in
            guard !s.stopped else { return false }
            if pid > 0 {
                s.desiredPIDs.insert(pid)
            }
            if !force,
               let prev = s.entries[wid],
               prev.authoritative,
               prev.frame == windowFrame {
                return false
            }
            if s.inFlightWIDs.contains(wid) {
                return false
            }
            s.inFlightWIDs.insert(wid)
            return true
        }
        ensureObserver(for: pid)
        guard shouldRun else { return }

        workQueue.async { [weak self] in
            guard let self else { return }
            let result = Self.enumerateSync(
                pid: pid,
                wid: wid,
                windowFrame: windowFrame,
                appName: appName
            )
            let changed = self.applyEnumerationResult(
                pid: pid,
                wid: wid,
                windowFrame: windowFrame,
                result: result,
                appName: appName
            )
            if changed {
                self.onMaskUpdated?(wid, result.mask)
            }
        }
    }

    /// Commits an AX enumeration result into the cache while preserving prior `excludeRects` on
    /// transient AX failures at the same window frame.
    @discardableResult
    public func applyEnumerationResult(
        pid: pid_t,
        wid: CGWindowID,
        windowFrame: CGRect,
        result: EnumerationResult,
        appName: String = ""
    ) -> Bool {
        state.withLock { s -> Bool in
            s.inFlightWIDs.remove(wid)
            guard !s.stopped else { return false }
            let prev = s.entries[wid]
            let resolvedApp = appName.isEmpty ? (prev?.appName ?? "") : appName
            if result.authoritative {
                s.entries[wid] = CachedMaskEntry(
                    pid: pid,
                    appName: resolvedApp,
                    mask: result.mask,
                    frame: windowFrame,
                    authoritative: true
                )
                return prev?.mask != result.mask
            }
            // Do not permanently cache a fallback mask on transient AX failure,
            // never downgrade an already-authoritative mask at the same window size,
            // and preserve left-anchored excludeRects (traffic lights / leading controls)
            // even across size changes when AX fails transiently right after a resize.
            if let prev {
                if prev.frame.size == windowFrame.size {
                    if prev.authoritative {
                        s.entries[wid] = CachedMaskEntry(
                            pid: pid,
                            appName: resolvedApp,
                            mask: prev.mask,
                            frame: windowFrame,
                            authoritative: true
                        )
                        return false
                    }
                    if !prev.mask.excludeRects.isEmpty
                        && result.mask.excludeRects.count < prev.mask.excludeRects.count
                    {
                        s.entries[wid] = CachedMaskEntry(
                            pid: pid,
                            appName: resolvedApp,
                            mask: prev.mask,
                            frame: windowFrame,
                            authoritative: false
                        )
                        return false
                    }
                } else if !prev.mask.excludeRects.isEmpty {
                    let preserved = Self.resizedPreservedMask(
                        from: prev.mask,
                        newWindowFrame: windowFrame,
                        appName: resolvedApp
                    )
                    s.entries[wid] = CachedMaskEntry(
                        pid: pid,
                        appName: resolvedApp,
                        mask: preserved,
                        frame: windowFrame,
                        authoritative: false
                    )
                    return prev.mask != preserved
                }
            }
            s.entries[wid] = CachedMaskEntry(
                pid: pid,
                appName: resolvedApp,
                mask: result.mask,
                frame: windowFrame,
                authoritative: false
            )
            return prev?.mask != result.mask
        }
    }

    public func pruneWindows(keeping activeIDs: Set<CGWindowID>, activePIDs: Set<pid_t>) {
        let removedPIDs: [pid_t] = state.withLock { s in
            for wid in Array(s.entries.keys) where !activeIDs.contains(wid) {
                s.entries.removeValue(forKey: wid)
            }
            let stalePIDs = s.desiredPIDs.subtracting(activePIDs)
            s.desiredPIDs.formIntersection(activePIDs)
            s.pendingPIDs.formIntersection(activePIDs)
            return Array(stalePIDs)
        }
        guard !removedPIDs.isEmpty else { return }
        let registry = mainRegistry
        DispatchQueue.main.async {
            for pid in removedPIDs {
                registry.remove(pid: pid)
            }
        }
    }

    public func stopAllObservers() {
        state.withLock { s in
            s.stopped = true
            s.desiredPIDs.removeAll()
            s.pendingPIDs.removeAll()
            s.entries.removeAll()
            s.inFlightWIDs.removeAll()
        }
        workQueue.async { [weak self] in
            self?.pendingRefresh?.cancel()
            self?.pendingRefresh = nil
            self?.dirtyPIDsForDebounce.removeAll()
        }
        let registry = mainRegistry
        if Thread.isMainThread {
            registry.removeAll()
        } else {
            DispatchQueue.main.async {
                registry.removeAll()
            }
        }
    }

    public func resumeObservers() {
        state.withLock { $0.stopped = false }
    }

    // MARK: - AXObserver Structural Notifications

    private func ensureObserver(for pid: pid_t) {
        guard pid > 0, AXIsProcessTrusted() else { return }
        let shouldSchedule = state.withLock { s -> Bool in
            guard !s.stopped, s.desiredPIDs.contains(pid), !s.pendingPIDs.contains(pid) else {
                return false
            }
            s.pendingPIDs.insert(pid)
            return true
        }
        guard shouldSchedule else { return }

        let registry = mainRegistry
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let stillDesired = self.state.withLock { s -> Bool in
                s.pendingPIDs.remove(pid)
                return !s.stopped && s.desiredPIDs.contains(pid)
            }
            guard stillDesired, !registry.contains(pid) else { return }

            var created: AXObserver?
            let callback: AXObserverCallback = { _, _, _, refcon in
                guard let refcon else { return }
                let ctx = Unmanaged<AXObserverContext>.fromOpaque(refcon).takeUnretainedValue()
                ctx.owner?.handleObserverNotification(pid: ctx.pid)
            }
            guard AXObserverCreate(pid, callback, &created) == .success, let observer = created else {
                return
            }

            let appElement = AXUIElementCreateApplication(pid)
            _ = AXUIElementSetMessagingTimeout(appElement, 0.25)
            let retainedContext = Unmanaged.passRetained(AXObserverContext(owner: self, pid: pid))
            let refcon = retainedContext.toOpaque()
            let notifications: [CFString] = [
                kAXWindowCreatedNotification as CFString,
                kAXUIElementDestroyedNotification as CFString,
                kAXWindowResizedNotification as CFString,
                kAXWindowMovedNotification as CFString,
                kAXFocusedWindowChangedNotification as CFString,
                kAXMainWindowChangedNotification as CFString,
                kAXLayoutChangedNotification as CFString,
                kAXTitleChangedNotification as CFString,
            ]
            for name in notifications {
                _ = AXObserverAddNotification(observer, appElement, name, refcon)
            }

            // Re-verify desired/active state immediately before attaching to CFRunLoopGetMain().
            let attachAllowed = self.state.withLock { !$0.stopped && $0.desiredPIDs.contains(pid) }
            guard attachAllowed else {
                retainedContext.release()
                return
            }
            registry.install(pid: pid, observer: observer, context: retainedContext)
        }
    }

    private func handleObserverNotification(pid: pid_t) {
        invalidateMasks(forPID: pid)
        workQueue.async { [weak self] in
            guard let self else { return }
            self.dirtyPIDsForDebounce.insert(pid)
            self.pendingRefresh?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                let pids = Array(self.dirtyPIDsForDebounce)
                self.dirtyPIDsForDebounce.removeAll()
                for changedPID in pids {
                    self.onStructureChanged?(changedPID)
                }
            }
            self.pendingRefresh = work
            self.workQueue.asyncAfter(deadline: .now() + .milliseconds(50), execute: work)
        }
    }

    // MARK: - Live Accessibility Tree Snapshot

    /// Re-projects left-anchored `excludeRects` (such as traffic lights) onto a resized window
    /// frame while always preserving the default traffic-light exclusion zone.
    private static func resizedPreservedMask(
        from prev: TitlebarMask,
        newWindowFrame: CGRect,
        appName: String = ""
    ) -> TitlebarMask {
        let base = TitlebarHitTest.fallbackMask(windowFrame: newWindowFrame, appName: appName)
        let winW = SeamlessMath.clampedNonNegativeInt32(newWindowFrame.width)
        let winH = SeamlessMath.clampedNonNegativeInt32(newWindowFrame.height)
        guard winW > 0, winH > 0 else { return .empty }
        let bandH = min(TitlebarHitTest.maxTitlebarBandHeight, winH)
        var excludes = base.excludeRects
        for r in prev.excludeRects {
            // Preserve leading/left-anchored controls that stay fixed on the left edge across resizes.
            guard r.x >= 0, r.x < 120, r.w > 0, r.h > 0 else { continue }
            let clampedX = min(r.x, winW)
            let clampedY = max(0, min(r.y, bandH))
            let clampedW = min(r.w, winW - clampedX)
            let clampedH = min(r.h, bandH - clampedY)
            if clampedW > 0 && clampedH > 0 {
                let rect = WireRect(x: clampedX, y: clampedY, w: clampedW, h: clampedH)
                if !excludes.contains(rect) {
                    excludes.append(rect)
                }
            }
        }
        return TitlebarMask(dragRects: base.dragRects, excludeRects: excludes)
    }

    private static func enumerateSync(
        pid: pid_t,
        wid: CGWindowID,
        windowFrame: CGRect,
        appName: String = ""
    ) -> EnumerationResult {
        guard AXIsProcessTrusted(), let axWindow = findAXWindow(pid: pid, wid: wid) else {
            return EnumerationResult(
                mask: TitlebarHitTest.fallbackMask(windowFrame: windowFrame, appName: appName),
                authoritative: false
            )
        }
        // Read the AX window's live position/size right before traversing its children so a
        // concurrent move never shifts child rects out of the titlebar coordinate frame.
        let (liveAXFrameOpt, liveAXFrameErr) = copyFrame(axWindow)
        var hadTransientError = isTransientAXError(liveAXFrameErr)
        let effectiveFrame: CGRect
        if let liveAXFrame = liveAXFrameOpt,
           !liveAXFrame.isNull, !liveAXFrame.isInfinite,
           liveAXFrame.width >= 1, liveAXFrame.height >= 1 {
            effectiveFrame = liveAXFrame
        } else {
            effectiveFrame = windowFrame
        }
        var budget = TitlebarHitTest.maxNodeBudget
        let maxScanY = effectiveFrame.origin.y + CGFloat(TitlebarHitTest.maxTitlebarBandHeight + 16)
        var roots: [AXNodeSnapshot] = []

        let directAttrs: [String] = [
            kAXCloseButtonAttribute,
            kAXMinimizeButtonAttribute,
            kAXZoomButtonAttribute,
            "AXFullScreenButton",
            kAXToolbarButtonAttribute,
            "AXToolbar",
        ]
        for attr in directAttrs {
            let (child, err) = copyElementAttribute(axWindow, attr)
            if isTransientAXError(err) { hadTransientError = true }
            if let child {
                if let snap = snapshotElement(
                    child,
                    depth: 0,
                    maxY: maxScanY,
                    budget: &budget,
                    hadTransientError: &hadTransientError
                ) {
                    roots.append(snap)
                }
            }
        }

        let (children, childrenErr) = copyElementArrayAttribute(axWindow, kAXChildrenAttribute)
        if isTransientAXError(childrenErr) { hadTransientError = true }
        for child in children {
            guard budget > 0 else { break }
            if let snap = snapshotElement(
                child,
                depth: 0,
                maxY: maxScanY,
                budget: &budget,
                hadTransientError: &hadTransientError
            ) {
                roots.append(snap)
            }
        }

        let mask = TitlebarHitTest.buildMask(windowFrame: effectiveFrame, isPopup: false, nodes: roots)
        return EnumerationResult(mask: mask, authoritative: !hadTransientError)
    }

    private static func snapshotElement(
        _ element: AXUIElement,
        depth: Int,
        maxY: CGFloat,
        budget: inout Int,
        hadTransientError: inout Bool
    ) -> AXNodeSnapshot? {
        guard depth <= TitlebarHitTest.maxTraversalDepth, budget > 0 else { return nil }
        budget -= 1

        let (roleOpt, roleErr) = copyStringAttribute(element, kAXRoleAttribute)
        if isTransientAXError(roleErr) { hadTransientError = true }
        let role = roleOpt ?? ""

        let (subrole, subroleErr) = copyStringAttribute(element, kAXSubroleAttribute)
        if isTransientAXError(subroleErr) { hadTransientError = true }

        let (frameOpt, frameErr) = copyFrame(element)
        if isTransientAXError(frameErr) { hadTransientError = true }
        let frame = frameOpt ?? .zero

        if !frame.isNull, !frame.isInfinite, !frame.isEmpty, frame.minY.isFinite, frame.minY > maxY {
            return nil
        }

        var children: [AXNodeSnapshot] = []
        if !TitlebarHitTest.isInteractive(role: role, subrole: subrole) && depth < TitlebarHitTest.maxTraversalDepth {
            let (rawChildren, childErr) = copyElementArrayAttribute(element, kAXChildrenAttribute)
            if isTransientAXError(childErr) { hadTransientError = true }
            for child in rawChildren {
                guard budget > 0 else { break }
                if let snap = snapshotElement(
                    child,
                    depth: depth + 1,
                    maxY: maxY,
                    budget: &budget,
                    hadTransientError: &hadTransientError
                ) {
                    children.append(snap)
                }
            }
        }
        return AXNodeSnapshot(role: role, subrole: subrole, frame: frame, children: children)
    }

    static func findAXWindow(pid: pid_t, wid: CGWindowID) -> AXUIElement? {
        let app = AXUIElementCreateApplication(pid)
        _ = AXUIElementSetMessagingTimeout(app, 0.25)
        let (windows, _) = copyElementArrayAttribute(app, kAXWindowsAttribute)
        for window in windows {
            var candidate: CGWindowID = 0
            if _AXUIElementGetWindowForHitTest(window, &candidate) == .success, candidate == wid {
                _ = AXUIElementSetMessagingTimeout(window, 0.25)
                return window
            }
        }
        return nil
    }

    private static func isTransientAXError(_ err: AXError) -> Bool {
        switch err {
        case .success, .attributeUnsupported, .noValue, .parameterizedAttributeUnsupported, .notImplemented:
            return false
        default:
            return true
        }
    }

    private static func copyStringAttribute(_ element: AXUIElement, _ attr: String) -> (String?, AXError) {
        var value: CFTypeRef?
        let err = AXUIElementCopyAttributeValue(element, attr as CFString, &value)
        guard err == .success else { return (nil, err) }
        return (value as? String, .success)
    }

    private static func copyElementAttribute(_ element: AXUIElement, _ attr: String) -> (AXUIElement?, AXError) {
        var value: CFTypeRef?
        let err = AXUIElementCopyAttributeValue(element, attr as CFString, &value)
        guard err == .success,
              let value, CFGetTypeID(value) == AXUIElementGetTypeID() else { return (nil, err) }
        return (unsafeBitCast(value, to: AXUIElement.self), .success)
    }

    private static func copyElementArrayAttribute(_ element: AXUIElement, _ attr: String) -> ([AXUIElement], AXError) {
        var value: CFTypeRef?
        let err = AXUIElementCopyAttributeValue(element, attr as CFString, &value)
        guard err == .success, let arr = value as? [AXUIElement] else { return ([], err) }
        return (arr, .success)
    }

    private static func copyFrame(_ element: AXUIElement) -> (CGRect?, AXError) {
        var posVal: CFTypeRef?
        var sizeVal: CFTypeRef?
        let posErr = AXUIElementCopyAttributeValue(element, kAXPositionAttribute as CFString, &posVal)
        guard posErr == .success else { return (nil, posErr) }
        let sizeErr = AXUIElementCopyAttributeValue(element, kAXSizeAttribute as CFString, &sizeVal)
        guard sizeErr == .success else { return (nil, sizeErr) }
        guard let posVal, let sizeVal,
              CFGetTypeID(posVal) == AXValueGetTypeID(),
              CFGetTypeID(sizeVal) == AXValueGetTypeID() else { return (nil, .noValue) }

        var origin = CGPoint.zero
        var size = CGSize.zero
        let posAX = unsafeBitCast(posVal, to: AXValue.self)
        let sizeAX = unsafeBitCast(sizeVal, to: AXValue.self)
        guard AXValueGetValue(posAX, .cgPoint, &origin),
              AXValueGetValue(sizeAX, .cgSize, &size),
              origin.x.isFinite, origin.y.isFinite,
              size.width.isFinite, size.height.isFinite else { return (nil, .noValue) }
        return (CGRect(origin: origin, size: size), .success)
    }
}
