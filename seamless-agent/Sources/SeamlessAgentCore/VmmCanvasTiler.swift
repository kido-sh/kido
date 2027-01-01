import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import os

@_silgen_name("_AXUIElementGetWindow")
private func _AXUIElementGetWindowForTiler(
    _ element: AXUIElement,
    _ windowID: UnsafeMutablePointer<CGWindowID>
) -> AXError

/// Raw window metadata returned by `CGWindowListCopyWindowInfo` (requires zero Screen Recording TCC).
public struct RawCGWindowInfo: Equatable, Sendable {
    public var wid: UInt32
    public var pid: Int32
    public var appName: String
    public var title: String
    public var frame: CGRect
    public var layer: Int32
    public var alpha: Double
    public var isOnScreen: Bool
    public var isRegularApp: Bool

    public init(
        wid: UInt32,
        pid: Int32,
        appName: String,
        title: String = "",
        frame: CGRect,
        layer: Int32 = 0,
        alpha: Double = 1.0,
        isOnScreen: Bool = true,
        isRegularApp: Bool = true
    ) {
        self.wid = wid
        self.pid = pid
        self.appName = appName
        self.title = title
        self.frame = frame
        self.layer = layer
        self.alpha = alpha
        self.isOnScreen = isOnScreen
        self.isRegularApp = isRegularApp
    }
}

/// Screen-Recording-free window enumeration using `CGWindowListCopyWindowInfo`.
public enum VmmWindowEnumeration {
    /// Minimum top-level window dimension shared across selection and interactive resize.
    public static let minimumWindowDimensionPt: CGFloat = 80.0
    /// `kCGModalPanelWindowLevel` (NSAlert, Open/Save dialogs) and `kCGUtilityWindowLevel`.
    public static let modalPanelLayer: Int32 = 8
    public static let utilityPanelLayer: Int32 = 19

    public static let standardCornerRadiusPt: Int32 = 16
    public static let tahoeChromeCornerRadiusPt: Int32 = 22
    public static let tahoeConcentricCompactRadiusPt: Int32 = 24
    public static let compactCornerRadiusPt: Int32 = 12
    public static let popupCornerRadiusPt: Int32 = 8
    public static let tooltipCornerRadiusPt: Int32 = 6

    public static let tahoeChromeApps: Set<String> = [
        "Finder",
        "System Settings",
        "Safari",
        "Notes",
        "Mail",
        "Messages",
        "Calendar",
        "Reminders",
        "Maps",
        "Music",
        "Photos",
        "Preview",
        "Activity Monitor",
    ]

    public static let tahoeConcentricCompactApps: Set<String> = [
        "Calculator",
    ]

    public static let excludedSystemOwners: Set<String> = SeamlessWindowSelection.excludedSystemOwners.union([
        "SystemUIServer",
        "Wallpaper",
        "WallpaperAgent",
        "TextInputMenuAgent",
        "TextInputSwitcher",
        "CoreServicesUIAgent",
        "OSDUIHelper",
        "AutoFill",
        "screencaptureui",
        "StatusBar",
        "NotificationCenter",
        "ControlCenter",
        "UniversalControl",
        "AirPlayUIAgent",
        "ViewBridgeAuxiliary",
        "DockHelper",
    ])

    /// Returns the window corner radius in points for macOS 27 Tahoe windows in VMM-Native mode.
    public static func cornerRadiusPt(
        for frame: CGRect,
        isPopup: Bool,
        layer: Int32,
        appName: String = ""
    ) -> Int32 {
        guard frame.width.isFinite, frame.height.isFinite, frame.width > 0, frame.height > 0 else {
            return 0
        }
        let minSide = min(frame.width, frame.height)
        if isPopup {
            if minSide < 40 { return 0 }
            return layer == SeamlessWindowSelection.tooltipLayer ? tooltipCornerRadiusPt : popupCornerRadiusPt
        }
        if tahoeConcentricCompactApps.contains(appName) {
            return tahoeConcentricCompactRadiusPt
        }
        if minSide < 280 {
            return compactCornerRadiusPt
        }
        if tahoeChromeApps.contains(appName) {
            return tahoeChromeCornerRadiusPt
        }
        return standardCornerRadiusPt
    }

    /// Pure filtering/selection over `CGWindowListCopyWindowInfo` records.
    /// Does not require `kCGWindowName` (which macOS omits without Screen Recording TCC);
    /// resolves title from `kCGWindowName` -> `axTitles[wid]` -> `appName`.
    public static func selectWindows(
        rawWindows: [RawCGWindowInfo],
        displayBounds: CGRect,
        frontmostPID: Int32?,
        selfPID: Int32,
        excludedWIDs: Set<UInt32> = [],
        axTitles: [UInt32: String] = [:],
        attachedSheetWIDs: Set<UInt32> = []
    ) -> [SeamlessWindowSelection.SelectedWindow] {
        var normalWindows: [SeamlessWindowSelection.Candidate] = []
        var firstNormalWIDByPID: [Int32: UInt32] = [:]

        for item in rawWindows {
            let isSelectableNormalLayer =
                item.layer == 0 || item.layer == modalPanelLayer || item.layer == utilityPanelLayer
            guard item.isOnScreen,
                  item.alpha > 0.01,
                  item.pid > 0,
                  item.pid != selfPID,
                  !excludedWIDs.contains(item.wid),
                  isSelectableNormalLayer,
                  item.isRegularApp,
                  !excludedSystemOwners.contains(item.appName),
                  item.frame.origin.x.isFinite, item.frame.origin.y.isFinite,
                  item.frame.width.isFinite, item.frame.height.isFinite,
                  item.frame.width >= minimumWindowDimensionPt,
                  item.frame.height >= minimumWindowDimensionPt else {
                continue
            }
            if !displayBounds.isEmpty && !item.frame.intersects(displayBounds) {
                continue
            }
            // Exclude Finder's desktop backdrop window if WindowServer surfaces it at layer 0.
            if item.appName == "Finder",
               !displayBounds.isEmpty,
               item.frame.width >= displayBounds.width - 2.0,
               item.frame.height >= displayBounds.height - 2.0 {
                continue
            }

            let resolvedTitle: String
            if !item.title.isEmpty {
                resolvedTitle = item.title
            } else if let ax = axTitles[item.wid], !ax.isEmpty {
                resolvedTitle = ax
            } else {
                resolvedTitle = item.appName
            }

            let candidate = SeamlessWindowSelection.Candidate(
                wid: item.wid,
                pid: item.pid,
                appName: item.appName,
                title: resolvedTitle,
                frame: item.frame,
                layer: item.layer,
                isOnScreen: true
            )
            normalWindows.append(candidate)
            if firstNormalWIDByPID[item.pid] == nil {
                firstNormalWIDByPID[item.pid] = item.wid
            }
        }

        // Classify attached document-modal sheets and contained modal/utility panels as children
        // of their containing normal (layer 0) window so the tiler never separates them.
        // Normal layer 0 windows require AX corroboration (AXSheets / AXSheet / AXDialog) so opening
        // a smaller standard window (e.g. Cmd+N) centered inside a maximized window stays independent.
        var sheetParentByWID: [UInt32: UInt32] = [:]
        for i in 0..<normalWindows.count {
            let child = normalWindows[i]
            if child.layer == 0 && !attachedSheetWIDs.contains(child.wid) {
                continue
            }
            for j in (i + 1)..<normalWindows.count {
                let container = normalWindows[j]
                guard container.pid == child.pid,
                      container.layer == 0,
                      !attachedSheetWIDs.contains(container.wid) else { continue }
                let tol: CGFloat = 2.0
                let contained = child.frame.minX >= container.frame.minX - tol
                    && child.frame.minY >= container.frame.minY - tol
                    && child.frame.maxX <= container.frame.maxX + tol
                    && child.frame.maxY <= container.frame.maxY + tol
                guard contained else { continue }
                sheetParentByWID[child.wid] = container.wid
                break
            }
        }

        // Map each PID's primary top-level window (preferring non-sheet normal windows).
        firstNormalWIDByPID.removeAll(keepingCapacity: true)
        for item in normalWindows where sheetParentByWID[item.wid] == nil {
            if firstNormalWIDByPID[item.pid] == nil {
                firstNormalWIDByPID[item.pid] = item.wid
            }
        }

        let focusedWID: UInt32? = frontmostPID.flatMap { firstNormalWIDByPID[$0] }
        var selected: [SeamlessWindowSelection.SelectedWindow] = normalWindows.map { item in
            let sheetParent = sheetParentByWID[item.wid]
            let isAttachedChild = sheetParent != nil
            return SeamlessWindowSelection.SelectedWindow(
                candidate: item,
                parentWID: sheetParent ?? 0,
                isPopup: isAttachedChild,
                isFocused: !isAttachedChild && item.wid == focusedWID,
                cornerRadius: cornerRadiusPt(
                    for: item.frame,
                    isPopup: isAttachedChild,
                    layer: item.layer,
                    appName: item.appName
                )
            )
        }

        for item in rawWindows {
            guard item.isOnScreen,
                  item.alpha > 0.01,
                  item.pid > 0,
                  item.pid != selfPID,
                  !excludedWIDs.contains(item.wid),
                  item.layer == SeamlessWindowSelection.menuLayer || item.layer == SeamlessWindowSelection.tooltipLayer,
                  item.frame.origin.x.isFinite, item.frame.origin.y.isFinite,
                  item.frame.width.isFinite, item.frame.height.isFinite,
                  item.frame.width > 1, item.frame.height > 1,
                  let parentWID = firstNormalWIDByPID[item.pid] else {
                continue
            }
            if !displayBounds.isEmpty && !item.frame.intersects(displayBounds) {
                continue
            }
            let title = item.title.isEmpty ? item.appName : item.title
            let candidate = SeamlessWindowSelection.Candidate(
                wid: item.wid,
                pid: item.pid,
                appName: item.appName,
                title: title,
                frame: item.frame,
                layer: item.layer,
                isOnScreen: true
            )
            selected.append(SeamlessWindowSelection.SelectedWindow(
                candidate: candidate,
                parentWID: parentWID,
                isPopup: true,
                isFocused: false,
                cornerRadius: cornerRadiusPt(
                    for: item.frame,
                    isPopup: true,
                    layer: item.layer,
                    appName: item.appName
                )
            ))
        }

        return selected
    }

    /// Queries live on-screen windows via `CGWindowListCopyWindowInfo` (zero Screen Recording TCC).
    public static func copyLiveRawWindows() -> [RawCGWindowInfo] {
        guard let rawList = CGWindowListCopyWindowInfo(
            [.optionOnScreenOnly, .excludeDesktopElements],
            kCGNullWindowID
        ) as? [[String: Any]] else {
            return []
        }

        var policyCache: [Int32: Bool] = [:]
        var out: [RawCGWindowInfo] = []
        out.reserveCapacity(rawList.count)

        for dict in rawList {
            guard let widNum = dict[kCGWindowNumber as String] as? NSNumber,
                  let pidNum = dict[kCGWindowOwnerPID as String] as? NSNumber,
                  let boundsDict = dict[kCGWindowBounds as String] as? NSDictionary else {
                continue
            }
            var rect = CGRect.zero
            guard CGRectMakeWithDictionaryRepresentation(boundsDict, &rect) else { continue }

            let wid = widNum.uint32Value
            let pid = pidNum.int32Value
            let ownerName = (dict[kCGWindowOwnerName as String] as? String) ?? ""
            let title = (dict[kCGWindowName as String] as? String) ?? ""
            let layer = (dict[kCGWindowLayer as String] as? NSNumber)?.int32Value ?? 0
            let alpha = (dict[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1.0
            let onScreen = (dict[kCGWindowIsOnscreen as String] as? NSNumber)?.boolValue ?? true

            let isRegular: Bool
            if let cached = policyCache[pid] {
                isRegular = cached
            } else if let app = NSRunningApplication(processIdentifier: pid_t(pid)) {
                isRegular = (app.activationPolicy != .prohibited)
                policyCache[pid] = isRegular
            } else {
                isRegular = false
                policyCache[pid] = false
            }

            out.append(RawCGWindowInfo(
                wid: wid,
                pid: pid,
                appName: ownerName,
                title: title,
                frame: rect,
                layer: layer,
                alpha: alpha,
                isOnScreen: onScreen,
                isRegularApp: isRegular
            ))
        }
        return out
    }
}

/// Pure non-overlapping shelf/bin packer arranging top-level macOS windows on the hidden virtual
/// display with a configurable gutter so `kido-vk-worker` can crop every window cleanly from
/// `WindowServer`'s display scanout with zero overlap and zero ScreenCaptureKit.
public enum VmmCanvasTiler {
    public static let defaultGutterPt: CGFloat = 32.0
    public static let defaultTopMarginPt: CGFloat = 44.0
    public static let defaultEdgeMarginPt: CGFloat = 16.0
    public static let moveTolerancePt: CGFloat = 2.0

    public struct TileWindow: Equatable, Sendable {
        public var wid: UInt32
        public var pid: Int32
        public var frame: CGRect
        public var isPopup: Bool

        public init(wid: UInt32, pid: Int32 = 0, frame: CGRect, isPopup: Bool = false) {
            self.wid = wid
            self.pid = pid
            self.frame = frame
            self.isPopup = isPopup
        }
    }

    public struct TilePlacement: Equatable, Sendable {
        public var wid: UInt32
        public var pid: Int32
        public var currentFrame: CGRect
        public var targetFrame: CGRect
        public var needsMove: Bool

        public init(wid: UInt32, pid: Int32, currentFrame: CGRect, targetFrame: CGRect, needsMove: Bool) {
            self.wid = wid
            self.pid = pid
            self.currentFrame = currentFrame
            self.targetFrame = targetFrame
            self.needsMove = needsMove
        }
    }

    public struct PixelCropRect: Equatable, Sendable {
        public var x: UInt16
        public var y: UInt16
        public var w: UInt16
        public var h: UInt16

        public init(x: UInt16, y: UInt16, w: UInt16, h: UInt16) {
            self.x = x
            self.y = y
            self.w = w
            self.h = h
        }
    }

    /// Computes the usable virtual canvas rect in top-left CoreGraphics display points,
    /// avoiding the macOS menu bar at the top and Dock / edge shadow clipping at margins.
    public static func usableCanvasRect(
        displayBounds: CGRect,
        visibleFrameCG: CGRect? = nil,
        topMarginPt: CGFloat = defaultTopMarginPt,
        edgeMarginPt: CGFloat = defaultEdgeMarginPt
    ) -> CGRect {
        guard !displayBounds.isNull, !displayBounds.isInfinite,
              displayBounds.width > 0, displayBounds.height > 0 else {
            return CGRect(x: 16, y: 44, width: 1248, height: 740)
        }
        let base = visibleFrameCG.flatMap { vf -> CGRect? in
            guard !vf.isNull, !vf.isInfinite, !vf.isEmpty else { return nil }
            let inter = vf.intersection(displayBounds)
            return inter.isEmpty ? nil : inter
        } ?? displayBounds

        let minX = max(base.minX, displayBounds.minX + edgeMarginPt)
        let minY = max(base.minY, displayBounds.minY + topMarginPt)
        let maxX = min(base.maxX, displayBounds.maxX - edgeMarginPt)
        let maxY = min(base.maxY, displayBounds.maxY - edgeMarginPt)
        if maxX <= minX + 80 || maxY <= minY + 80 {
            return displayBounds
        }
        return CGRect(x: minX.rounded(), y: minY.rounded(), width: (maxX - minX).rounded(), height: (maxY - minY).rounded())
    }

    /// Computes non-overlapping tile positions for all windows while preserving window sizes and
    /// minimizing movement (already-separated on-canvas windows and pinned/immovable windows stay anchored).
    public static func pack(
        windows: [TileWindow],
        usableRect: CGRect,
        gutterPt: CGFloat = defaultGutterPt,
        pinnedWIDs: Set<UInt32> = [],
        displayBounds: CGRect? = nil
    ) -> [TilePlacement] {
        let safeGutter = max(0, gutterPt.isFinite ? gutterPt : defaultGutterPt)
        let normals = windows.filter { !$0.isPopup }
        let oversizeBounds = (displayBounds.map { !$0.isEmpty ? $0 : usableRect }) ?? usableRect

        // Fast path: if every normal window is already inside usableRect (or oversize inside displayBounds
        // / pinned) and separated by gutter, move nothing (zero jitter).
        if allNormalWindowsValid(
            normals,
            usableRect: usableRect,
            oversizeBounds: oversizeBounds,
            gutterPt: safeGutter,
            pinnedWIDs: pinnedWIDs
        ) {
            return windows.map { w in
                TilePlacement(wid: w.wid, pid: w.pid, currentFrame: w.frame, targetFrame: w.frame, needsMove: false)
            }
        }

        // Pass 1: Anchor pinned/immovable AND oversize windows first so movable windows pack cleanly
        // around zoomed/maximized windows without pushing oversize windows off the display edge.
        var placedByWID: [UInt32: CGRect] = [:]
        var placedRects: [CGRect] = []
        var unplaced: [TileWindow] = []

        for w in normals {
            if pinnedWIDs.contains(w.wid) {
                placedByWID[w.wid] = w.frame
                placedRects.append(w.frame)
            } else if isOversize(w.frame, usableRect: usableRect) {
                let anchored = clampOversize(w.frame, oversizeBounds: oversizeBounds)
                placedByWID[w.wid] = anchored
                placedRects.append(anchored)
            }
        }

        // Pass 2: Keep already-valid non-overlapping movable windows anchored; queue collisions.
        for w in normals where placedByWID[w.wid] == nil {
            if fitsInside(w.frame, usableRect: usableRect, tolerance: moveTolerancePt),
               !overlapsAny(w.frame, placed: placedRects, gutterPt: max(0, safeGutter - moveTolerancePt)) {
                placedByWID[w.wid] = w.frame
                placedRects.append(w.frame)
            } else {
                unplaced.append(w)
            }
        }

        var incrementalSucceeded = true
        for w in unplaced {
            if let spot = findFreeSlot(
                size: w.frame.size,
                usableRect: usableRect,
                placed: placedRects,
                gutterPt: safeGutter
            ) {
                placedByWID[w.wid] = spot
                placedRects.append(spot)
            } else {
                incrementalSucceeded = false
                break
            }
        }

        // If incremental placement hit fragmentation, try full shelf/slot repacks across multiple
        // sort orders (height-desc, width-desc, area-desc) and graceful gutter reduction before
        // ever accepting any window overlap.
        if !incrementalSucceeded {
            placedByWID = bestRepack(
                normals: normals,
                usableRect: usableRect,
                oversizeBounds: oversizeBounds,
                preferredGutterPt: safeGutter,
                pinnedWIDs: pinnedWIDs
            )
        }

        return windows.map { w in
            if w.isPopup || pinnedWIDs.contains(w.wid) {
                return TilePlacement(wid: w.wid, pid: w.pid, currentFrame: w.frame, targetFrame: w.frame, needsMove: false)
            }
            let target = placedByWID[w.wid] ?? clampInside(w.frame, usableRect: usableRect)
            let dx = abs(target.origin.x - w.frame.origin.x)
            let dy = abs(target.origin.y - w.frame.origin.y)
            let needsMove = dx >= moveTolerancePt || dy >= moveTolerancePt
            return TilePlacement(
                wid: w.wid,
                pid: w.pid,
                currentFrame: w.frame,
                targetFrame: needsMove ? target : w.frame,
                needsMove: needsMove
            )
        }
    }

    /// Converts a window's display-space rect (points) into exact clamped scanout crop coordinates (pixels).
    /// Returns `nil` when the window lies completely outside the display bounds.
    public static func displayCropRectPx(
        windowFramePt: CGRect,
        displayBoundsPt: CGRect,
        displayPixelWidth: Int,
        displayPixelHeight: Int,
        scale: Double
    ) -> PixelCropRect? {
        guard displayPixelWidth > 0, displayPixelHeight > 0,
              scale.isFinite, scale > 0,
              !windowFramePt.isNull, !windowFramePt.isInfinite,
              !displayBoundsPt.isNull, !displayBoundsPt.isInfinite,
              windowFramePt.width > 0, windowFramePt.height > 0,
              displayBoundsPt.width > 0, displayBoundsPt.height > 0 else {
            return nil
        }

        // Reject wholly offscreen rects before pixel conversion so right/bottom-offscreen windows
        // never collapse into a bogus 1px edge strip.
        let visiblePt = windowFramePt.intersection(displayBoundsPt)
        guard !visiblePt.isNull, !visiblePt.isEmpty, visiblePt.width > 0, visiblePt.height > 0 else {
            return nil
        }

        let rawX0 = Double(visiblePt.minX - displayBoundsPt.minX) * scale
        let rawY0 = Double(visiblePt.minY - displayBoundsPt.minY) * scale
        let rawX1 = Double(visiblePt.maxX - displayBoundsPt.minX) * scale
        let rawY1 = Double(visiblePt.maxY - displayBoundsPt.minY) * scale
        guard rawX0.isFinite, rawY0.isFinite, rawX1.isFinite, rawY1.isFinite else { return nil }

        let x0 = SeamlessMath.clampedInt(rawX0, min: 0, max: displayPixelWidth)
        let y0 = SeamlessMath.clampedInt(rawY0, min: 0, max: displayPixelHeight)
        let x1 = SeamlessMath.clampedInt(rawX1, min: 0, max: displayPixelWidth)
        let y1 = SeamlessMath.clampedInt(rawY1, min: 0, max: displayPixelHeight)
        let cw = x1 - x0
        let ch = y1 - y0
        guard cw > 0, ch > 0,
              x0 <= Int(UInt16.max), y0 <= Int(UInt16.max),
              cw <= Int(UInt16.max), ch <= Int(UInt16.max) else {
            return nil
        }
        return PixelCropRect(x: UInt16(x0), y: UInt16(y0), w: UInt16(cw), h: UInt16(ch))
    }

    private static func isOversize(_ frame: CGRect, usableRect: CGRect) -> Bool {
        frame.width > usableRect.width + moveTolerancePt ||
            frame.height > usableRect.height + moveTolerancePt
    }

    private static func clampOversize(_ frame: CGRect, oversizeBounds: CGRect) -> CGRect {
        if fitsInside(frame, usableRect: oversizeBounds, tolerance: moveTolerancePt) {
            return frame
        }
        return clampInside(frame, usableRect: oversizeBounds)
    }

    private static func allNormalWindowsValid(
        _ normals: [TileWindow],
        usableRect: CGRect,
        oversizeBounds: CGRect,
        gutterPt: CGFloat,
        pinnedWIDs: Set<UInt32>
    ) -> Bool {
        let minSep = max(0, gutterPt - moveTolerancePt)
        for i in 0..<normals.count {
            let a = normals[i]
            if !pinnedWIDs.contains(a.wid) {
                let bounds = isOversize(a.frame, usableRect: usableRect) ? oversizeBounds : usableRect
                if !fitsInside(a.frame, usableRect: bounds, tolerance: moveTolerancePt) {
                    return false
                }
            }
            for j in (i + 1)..<normals.count {
                let b = normals[j]
                if pinnedWIDs.contains(a.wid) && pinnedWIDs.contains(b.wid) {
                    continue
                }
                if rectsCollideWithGutter(a.frame, b.frame, gutterPt: minSep) {
                    return false
                }
            }
        }
        return true
    }

    private static func fitsInside(_ rect: CGRect, usableRect: CGRect, tolerance: CGFloat) -> Bool {
        guard !rect.isNull, !rect.isInfinite, rect.width > 0, rect.height > 0 else { return false }
        return rect.minX >= usableRect.minX - tolerance
            && rect.minY >= usableRect.minY - tolerance
            && rect.maxX <= usableRect.maxX + tolerance
            && rect.maxY <= usableRect.maxY + tolerance
    }

    private static func rectsCollideWithGutter(_ a: CGRect, _ b: CGRect, gutterPt: CGFloat) -> Bool {
        let sepX = max(b.minX - a.maxX, a.minX - b.maxX)
        let sepY = max(b.minY - a.maxY, a.minY - b.maxY)
        return sepX < gutterPt && sepY < gutterPt
    }

    private static func overlapsAny(_ rect: CGRect, placed: [CGRect], gutterPt: CGFloat) -> Bool {
        for other in placed {
            if rectsCollideWithGutter(rect, other, gutterPt: gutterPt) {
                return true
            }
        }
        return false
    }

    private static func findFreeSlot(
        size: CGSize,
        usableRect: CGRect,
        placed: [CGRect],
        gutterPt: CGFloat
    ) -> CGRect? {
        guard size.width <= usableRect.width + 0.5, size.height <= usableRect.height + 0.5 else {
            return nil
        }

        var ys: [CGFloat] = [usableRect.minY]
        var xs: [CGFloat] = [usableRect.minX]
        ys.reserveCapacity(placed.count + 1)
        xs.reserveCapacity(placed.count + 1)
        for p in placed {
            ys.append((p.maxY + gutterPt).rounded())
            xs.append((p.maxX + gutterPt).rounded())
        }
        ys = Array(Set(ys)).sorted()
        xs = Array(Set(xs)).sorted()

        for y in ys {
            if y + size.height > usableRect.maxY + 0.5 { continue }
            for x in xs {
                if x + size.width > usableRect.maxX + 0.5 { continue }
                let cand = CGRect(x: x, y: y, width: size.width, height: size.height)
                if !overlapsAny(cand, placed: placed, gutterPt: gutterPt) {
                    return cand
                }
            }
        }
        return nil
    }

    private static func bestRepack(
        normals: [TileWindow],
        usableRect: CGRect,
        oversizeBounds: CGRect,
        preferredGutterPt: CGFloat,
        pinnedWIDs: Set<UInt32>
    ) -> [UInt32: CGRect] {
        let gutters: [CGFloat] = {
            var candidates: [CGFloat] = [preferredGutterPt]
            if preferredGutterPt > 16 { candidates.append(16) }
            if preferredGutterPt > 4 { candidates.append(4) }
            if preferredGutterPt > 0 { candidates.append(0) }
            return candidates
        }()

        let byHeight = normals.sorted { a, b in
            if a.frame.height != b.frame.height { return a.frame.height > b.frame.height }
            if a.frame.width != b.frame.width { return a.frame.width > b.frame.width }
            return a.wid < b.wid
        }
        let byWidth = normals.sorted { a, b in
            if a.frame.width != b.frame.width { return a.frame.width > b.frame.width }
            if a.frame.height != b.frame.height { return a.frame.height > b.frame.height }
            return a.wid < b.wid
        }
        let byArea = normals.sorted { a, b in
            let aa = a.frame.width * a.frame.height
            let ab = b.frame.width * b.frame.height
            if aa != ab { return aa > ab }
            return a.wid < b.wid
        }

        var bestLayout: [UInt32: CGRect] = [:]
        var bestOverlaps = Int.max
        for g in gutters {
            for ordered in [byHeight, byWidth, byArea] {
                let candidate = slotRepack(
                    orderedNormals: ordered,
                    usableRect: usableRect,
                    oversizeBounds: oversizeBounds,
                    gutterPt: g,
                    pinnedWIDs: pinnedWIDs
                )
                let overlaps = countPairwiseOverlaps(candidate)
                if overlaps == 0 {
                    return candidate
                }
                if overlaps < bestOverlaps {
                    bestOverlaps = overlaps
                    bestLayout = candidate
                }
            }
        }
        return bestLayout
    }

    private static func slotRepack(
        orderedNormals: [TileWindow],
        usableRect: CGRect,
        oversizeBounds: CGRect,
        gutterPt: CGFloat,
        pinnedWIDs: Set<UInt32>
    ) -> [UInt32: CGRect] {
        var out: [UInt32: CGRect] = [:]
        var placed: [CGRect] = []

        // Anchor pinned/immovable and oversize windows first so movable tiles pack cleanly around them.
        var movable: [TileWindow] = []
        for w in orderedNormals {
            if pinnedWIDs.contains(w.wid) {
                out[w.wid] = w.frame
                placed.append(w.frame)
            } else if isOversize(w.frame, usableRect: usableRect) {
                let anchored = clampOversize(w.frame, oversizeBounds: oversizeBounds)
                out[w.wid] = anchored
                placed.append(anchored)
            } else {
                movable.append(w)
            }
        }

        for w in movable {
            if let free = findFreeSlot(size: w.frame.size, usableRect: usableRect, placed: placed, gutterPt: gutterPt) {
                out[w.wid] = free
                placed.append(free)
            } else {
                let clamped = clampInside(w.frame, usableRect: usableRect)
                out[w.wid] = clamped
                placed.append(clamped)
            }
        }
        return out
    }

    private static func countPairwiseOverlaps(_ layout: [UInt32: CGRect]) -> Int {
        let rects = Array(layout.values)
        var overlaps = 0
        for i in 0..<rects.count {
            for j in (i + 1)..<rects.count {
                if rects[i].intersects(rects[j]) {
                    overlaps += 1
                }
            }
        }
        return overlaps
    }

    private static func clampInside(_ frame: CGRect, usableRect: CGRect) -> CGRect {
        let maxX = max(usableRect.minX, usableRect.maxX - frame.width)
        let maxY = max(usableRect.minY, usableRect.maxY - frame.height)
        let x = min(max(frame.origin.x, usableRect.minX), maxX).rounded()
        let y = min(max(frame.origin.y, usableRect.minY), maxY).rounded()
        return CGRect(x: x, y: y, width: frame.width, height: frame.height)
    }
}

/// Asynchronous Accessibility helper moving overlapping/off-canvas windows to their tiled origins
/// and caching AX window titles (so titles remain populated with zero Screen Recording TCC).
public final class AXWindowPositioner: @unchecked Sendable {
    private struct MoveRecord {
        var targetOrigin: CGPoint
        var attemptedAtMs: UInt64
    }

    private struct State {
        var generation: UInt64 = 0
        var titles: [UInt32: String] = [:]
        var resizableByWID: [UInt32: Bool] = [:]
        var attachedSheetWIDs: Set<UInt32> = []
        var lastMoveAttempt: [UInt32: MoveRecord] = [:]
        var consecutiveMoveFailures: [UInt32: Int] = [:]
        var immovableWIDs: Set<UInt32> = []
        var pendingMoveWIDs: Set<UInt32> = []
        var pendingTitlePIDs: Set<Int32> = []
        var forceMetadataRefreshPIDs: Set<Int32> = []
        var lastTitleAttemptByPID: [Int32: UInt64] = [:]
        var loggedAXUnavailable = false
    }

    private let queue = DispatchQueue(label: "sh.kido.seamless.vmm-tiler", qos: .userInitiated)
    private let state = OSAllocatedUnfairLock(initialState: State())
    private static let retryCooldownMs: UInt64 = 400
    public static let titleRetryCooldownMs: UInt64 = 2000
    private static let maxConsecutiveMoveFailures: Int = 4
    private static let axTimeoutSec: Float = 0.25

    public var onWindowsMoved: (@Sendable () -> Void)?
    public var onLog: (@Sendable (String) -> Void)?

    public init() {}

    public func cachedTitles() -> [UInt32: String] {
        state.withLock { $0.titles }
    }

    public func cachedResizable() -> [UInt32: Bool] {
        state.withLock { $0.resizableByWID }
    }

    public func cachedAttachedSheetWIDs() -> Set<UInt32> {
        state.withLock { $0.attachedSheetWIDs }
    }

    public func immovableWindowIDs() -> Set<UInt32> {
        state.withLock { $0.immovableWIDs }
    }

    public func currentGeneration() -> UInt64 {
        state.withLock { $0.generation }
    }

    /// Marks `pid` for an immediate AX title/resizable metadata refresh while retaining
    /// existing cached titles in-place until refreshed (preventing title flicker).
    public func markPIDForMetadataRefresh(_ pid: Int32) {
        guard pid > 0 else { return }
        state.withLock { s in
            s.forceMetadataRefreshPIDs.insert(pid)
            s.lastTitleAttemptByPID.removeValue(forKey: pid)
        }
    }

    public func pendingMetadataRefreshPIDs() -> Set<Int32> {
        state.withLock { $0.forceMetadataRefreshPIDs }
    }

    /// Pure selection filter for title fetch deduping and negative-cache cooldown (also unit-tested).
    public static func selectTitlePIDsToQuery(
        requestedPIDs: Set<Int32>,
        pendingPIDs: Set<Int32>,
        lastAttemptByPID: [Int32: UInt64],
        nowMs: UInt64,
        cooldownMs: UInt64 = titleRetryCooldownMs
    ) -> Set<Int32> {
        var out: Set<Int32> = []
        for pid in requestedPIDs where pid > 0 {
            if pendingPIDs.contains(pid) { continue }
            if let prev = lastAttemptByPID[pid],
               nowMs >= prev,
               (nowMs - prev) < cooldownMs {
                continue
            }
            out.insert(pid)
        }
        return out
    }

    public func prune(keeping activeWIDs: Set<UInt32>, activePIDs: Set<Int32> = []) {
        state.withLock { s in
            for wid in Array(s.titles.keys) where !activeWIDs.contains(wid) {
                s.titles.removeValue(forKey: wid)
            }
            for wid in Array(s.resizableByWID.keys) where !activeWIDs.contains(wid) {
                s.resizableByWID.removeValue(forKey: wid)
            }
            for wid in Array(s.lastMoveAttempt.keys) where !activeWIDs.contains(wid) {
                s.lastMoveAttempt.removeValue(forKey: wid)
            }
            for wid in Array(s.consecutiveMoveFailures.keys) where !activeWIDs.contains(wid) {
                s.consecutiveMoveFailures.removeValue(forKey: wid)
            }
            s.immovableWIDs.formIntersection(activeWIDs)
            s.attachedSheetWIDs.formIntersection(activeWIDs)
            if !activePIDs.isEmpty {
                for pid in Array(s.lastTitleAttemptByPID.keys) where !activePIDs.contains(pid) {
                    s.lastTitleAttemptByPID.removeValue(forKey: pid)
                }
                s.forceMetadataRefreshPIDs.formIntersection(activePIDs)
            }
        }
    }

    public func reset() {
        state.withLock { s in
            s.generation &+= 1
            if s.generation == 0 { s.generation = 1 }
            s.titles.removeAll()
            s.resizableByWID.removeAll()
            s.attachedSheetWIDs.removeAll()
            s.lastMoveAttempt.removeAll()
            s.consecutiveMoveFailures.removeAll()
            s.immovableWIDs.removeAll()
            s.pendingMoveWIDs.removeAll()
            s.pendingTitlePIDs.removeAll()
            s.forceMetadataRefreshPIDs.removeAll()
            s.lastTitleAttemptByPID.removeAll()
        }
    }

    /// Moves any windows flagged `needsMove` using `AXUIElementSetAttributeValue(kAXPositionAttribute)`
    /// and opportunistically refreshes missing AX window titles for active PIDs (with in-flight dedupe,
    /// negative-cache cooldown, immovable-window detection, and monotonic generation fencing).
    public func applyPlacements(
        _ placements: [VmmCanvasTiler.TilePlacement],
        pidsNeedingTitles: Set<Int32>
    ) {
        guard AXIsProcessTrusted() else {
            let shouldLog = state.withLock { s -> Bool in
                if s.loggedAXUnavailable { return false }
                s.loggedAXUnavailable = true
                return true
            }
            if shouldLog {
                onLog?("vmm-native: Accessibility permission not granted; window auto-tiling and AX titles unavailable")
            }
            return
        }

        let nowMs = MonotonicClock.nowMs()
        let plan: (
            generation: UInt64,
            moves: [VmmCanvasTiler.TilePlacement],
            titlePIDs: Set<Int32>
        ) = state.withLock { s in
            s.loggedAXUnavailable = false
            var selected: [VmmCanvasTiler.TilePlacement] = []
            for p in placements {
                if !p.needsMove {
                    s.consecutiveMoveFailures.removeValue(forKey: p.wid)
                    s.lastMoveAttempt.removeValue(forKey: p.wid)
                    continue
                }
                if let prev = s.lastMoveAttempt[p.wid],
                   abs(p.currentFrame.origin.x - prev.targetOrigin.x) < VmmCanvasTiler.moveTolerancePt,
                   abs(p.currentFrame.origin.y - prev.targetOrigin.y) < VmmCanvasTiler.moveTolerancePt {
                    s.consecutiveMoveFailures.removeValue(forKey: p.wid)
                }
                if s.immovableWIDs.contains(p.wid) || s.pendingMoveWIDs.contains(p.wid) { continue }
                if let prev = s.lastMoveAttempt[p.wid],
                   abs(prev.targetOrigin.x - p.targetFrame.origin.x) < 2.0,
                   abs(prev.targetOrigin.y - p.targetFrame.origin.y) < 2.0,
                   nowMs >= prev.attemptedAtMs,
                   (nowMs - prev.attemptedAtMs) < Self.retryCooldownMs {
                    continue
                }
                s.pendingMoveWIDs.insert(p.wid)
                s.lastMoveAttempt[p.wid] = MoveRecord(targetOrigin: p.targetFrame.origin, attemptedAtMs: nowMs)
                selected.append(p)
            }
            let combinedTitlePIDs = pidsNeedingTitles.union(s.forceMetadataRefreshPIDs)
            let titlePIDs = Self.selectTitlePIDsToQuery(
                requestedPIDs: combinedTitlePIDs,
                pendingPIDs: s.pendingTitlePIDs,
                lastAttemptByPID: s.lastTitleAttemptByPID,
                nowMs: nowMs
            )
            for pid in titlePIDs {
                s.pendingTitlePIDs.insert(pid)
                s.forceMetadataRefreshPIDs.remove(pid)
                s.lastTitleAttemptByPID[pid] = nowMs
            }
            return (s.generation, selected, titlePIDs)
        }

        guard !plan.moves.isEmpty || !plan.titlePIDs.isEmpty else { return }
        let capturedGen = plan.generation
        let movesToRun = plan.moves
        let titlePIDsToRun = plan.titlePIDs

        queue.async { [weak self] in
            guard let self else { return }
            defer {
                self.state.withLock { s in
                    guard s.generation == capturedGen else { return }
                    for m in movesToRun {
                        s.pendingMoveWIDs.remove(m.wid)
                    }
                    for pid in titlePIDsToRun {
                        s.pendingTitlePIDs.remove(pid)
                    }
                }
            }
            guard self.state.withLock({ $0.generation == capturedGen }) else { return }

            var movedAny = false
            var needsSlowCommitRecheck = false
            var failedMoveWIDs: Set<UInt32> = []
            var succeededMoveWIDs: Set<UInt32> = []
            var updatedTitles: [UInt32: String] = [:]
            var updatedResizable: [UInt32: Bool] = [:]
            var discoveredSheets: Set<UInt32> = []
            var inspectedWIDs: Set<UInt32> = []
            let allPIDs = Set(movesToRun.map(\.pid)).union(titlePIDsToRun)
            let movesByPID = Dictionary(grouping: movesToRun, by: \.pid)

            for pid in allPIDs where pid > 0 {
                guard self.state.withLock({ $0.generation == capturedGen }) else { return }
                let appEl = AXUIElementCreateApplication(pid_t(pid))
                AXUIElementSetMessagingTimeout(appEl, Self.axTimeoutSec)
                var rawWins: CFTypeRef?
                guard AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute as CFString, &rawWins) == .success,
                      let axWins = rawWins as? [AXUIElement] else {
                    for m in movesByPID[pid] ?? [] {
                        failedMoveWIDs.insert(m.wid)
                    }
                    continue
                }

                let pidMoves = movesByPID[pid] ?? []
                let movesByWID = Dictionary(uniqueKeysWithValues: pidMoves.map { ($0.wid, $0) })
                var seenMoveWIDs: Set<UInt32> = []

                for axWin in axWins {
                    guard self.state.withLock({ $0.generation == capturedGen }) else { return }
                    AXUIElementSetMessagingTimeout(axWin, Self.axTimeoutSec)
                    var cgWID: CGWindowID = 0
                    guard _AXUIElementGetWindowForTiler(axWin, &cgWID) == .success, cgWID != 0 else {
                        continue
                    }
                    let wid = UInt32(cgWID)
                    inspectedWIDs.insert(wid)

                    var rawTitle: CFTypeRef?
                    if AXUIElementCopyAttributeValue(axWin, kAXTitleAttribute as CFString, &rawTitle) == .success,
                       let titleStr = rawTitle as? String, !titleStr.isEmpty {
                        updatedTitles[wid] = titleStr
                    }

                    var sizeSettable = DarwinBoolean(false)
                    if AXUIElementIsAttributeSettable(axWin, kAXSizeAttribute as CFString, &sizeSettable) == .success {
                        updatedResizable[wid] = sizeSettable.boolValue
                    }

                    var rawRole: CFTypeRef?
                    let axRole = (AXUIElementCopyAttributeValue(axWin, kAXRoleAttribute as CFString, &rawRole) == .success)
                        ? (rawRole as? String) : nil
                    var rawSubrole: CFTypeRef?
                    let axSubrole = (AXUIElementCopyAttributeValue(axWin, kAXSubroleAttribute as CFString, &rawSubrole) == .success)
                        ? (rawSubrole as? String) : nil
                    if axRole == "AXSheet" || axSubrole == "AXSheet" || axSubrole == "AXDialog" {
                        discoveredSheets.insert(wid)
                    }
                    var rawSheets: CFTypeRef?
                    if AXUIElementCopyAttributeValue(axWin, "AXSheets" as CFString, &rawSheets) == .success,
                       let sheetEls = rawSheets as? [AXUIElement] {
                        for sheetEl in sheetEls {
                            var sheetWID: CGWindowID = 0
                            if _AXUIElementGetWindowForTiler(sheetEl, &sheetWID) == .success, sheetWID != 0 {
                                discoveredSheets.insert(UInt32(sheetWID))
                            }
                        }
                    }

                    if let move = movesByWID[wid] {
                        seenMoveWIDs.insert(wid)
                        var settable = DarwinBoolean(false)
                        if AXUIElementIsAttributeSettable(axWin, kAXPositionAttribute as CFString, &settable) == .success,
                           !settable.boolValue {
                            failedMoveWIDs.insert(wid)
                            continue
                        }
                        var pt = move.targetFrame.origin
                        guard let posVal = AXValueCreate(.cgPoint, &pt) else {
                            failedMoveWIDs.insert(wid)
                            continue
                        }
                        let err = AXUIElementSetAttributeValue(axWin, kAXPositionAttribute as CFString, posVal)
                        if err == .success {
                            movedAny = true
                            // Read back AX position to detect app-clamped or immovable windows.
                            var checkVal: CFTypeRef?
                            if AXUIElementCopyAttributeValue(axWin, kAXPositionAttribute as CFString, &checkVal) == .success,
                               let checkVal,
                               CFGetTypeID(checkVal) == AXValueGetTypeID() {
                                let axVal = unsafeBitCast(checkVal, to: AXValue.self)
                                var actualPt = CGPoint.zero
                                if AXValueGetValue(axVal, .cgPoint, &actualPt) {
                                    let dist = max(abs(actualPt.x - move.targetFrame.origin.x),
                                                   abs(actualPt.y - move.targetFrame.origin.y))
                                    let movedFromOrig = max(abs(actualPt.x - move.currentFrame.origin.x),
                                                            abs(actualPt.y - move.currentFrame.origin.y))
                                    if dist <= VmmCanvasTiler.moveTolerancePt {
                                        succeededMoveWIDs.insert(wid)
                                    } else if movedFromOrig < VmmCanvasTiler.moveTolerancePt {
                                        failedMoveWIDs.insert(wid)
                                    } else {
                                        needsSlowCommitRecheck = true
                                    }
                                }
                            } else {
                                needsSlowCommitRecheck = true
                            }
                        } else {
                            failedMoveWIDs.insert(wid)
                        }
                    }
                }
                for m in pidMoves where !seenMoveWIDs.contains(m.wid) {
                    failedMoveWIDs.insert(m.wid)
                }
            }

            let finalTitles = updatedTitles
            let finalResizable = updatedResizable
            let finalSheets = discoveredSheets
            let finalInspected = inspectedWIDs
            let finalSucceeded = succeededMoveWIDs
            let finalFailed = failedMoveWIDs
            let commitResult: (active: Bool, titleChanged: Bool, pinnedAny: Bool) = self.state.withLock { s in
                guard s.generation == capturedGen else { return (false, false, false) }
                var titleChanged = false
                for (wid, title) in finalTitles where s.titles[wid] != title {
                    s.titles[wid] = title
                    titleChanged = true
                }
                for (wid, isResizable) in finalResizable where s.resizableByWID[wid] != isResizable {
                    s.resizableByWID[wid] = isResizable
                    titleChanged = true
                }
                let prevSheets = s.attachedSheetWIDs
                s.attachedSheetWIDs.subtract(finalInspected)
                s.attachedSheetWIDs.formUnion(finalSheets)
                if s.attachedSheetWIDs != prevSheets {
                    titleChanged = true
                }
                for wid in finalSucceeded {
                    s.consecutiveMoveFailures.removeValue(forKey: wid)
                }
                var pinnedAny = false
                for wid in finalFailed {
                    let count = (s.consecutiveMoveFailures[wid] ?? 0) + 1
                    s.consecutiveMoveFailures[wid] = count
                    if count >= Self.maxConsecutiveMoveFailures {
                        if s.immovableWIDs.insert(wid).inserted {
                            pinnedAny = true
                        }
                    }
                }
                return (true, titleChanged, pinnedAny)
            }
            guard commitResult.active else { return }

            if movedAny || commitResult.pinnedAny {
                // Give WindowServer one vsync (~35 ms) to commit moved CGWindowBounds before re-polling,
                // plus a follow-up check at 180 ms when an app commits asynchronously.
                self.queue.asyncAfter(deadline: .now() + .milliseconds(35)) { [weak self] in
                    guard let self, self.state.withLock({ $0.generation == capturedGen }) else { return }
                    self.onWindowsMoved?()
                }
                if needsSlowCommitRecheck {
                    self.queue.asyncAfter(deadline: .now() + .milliseconds(180)) { [weak self] in
                        guard let self, self.state.withLock({ $0.generation == capturedGen }) else { return }
                        self.onWindowsMoved?()
                    }
                }
            } else if commitResult.titleChanged {
                self.onWindowsMoved?()
            }
        }
    }
}
