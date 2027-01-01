import AppKit
import CoreGraphics
import Foundation
import ImageIO
import QuartzCore

/// Pure geometry calculations for Path A-Lite rounded-rect `shapedBackdropWin` wallpaper refraction.
public struct BackdropCropResult: Equatable, Sendable {
    /// Pixel crop rect in top-left wallpaper image coordinates (`CGImage.cropping(to:)`).
    public var cropRectPx: CGRect
    /// Sub-rect inside the backdrop window (points, top-left origin) where the cropped image maps.
    public var contentRectPt: CGRect
    /// True when the host window extends beyond the wallpaper edges and was clamped.
    public var wasClamped: Bool
    /// False when the host window lies completely outside the wallpaper image bounds.
    public var intersectsWallpaper: Bool

    public init(
        cropRectPx: CGRect,
        contentRectPt: CGRect,
        wasClamped: Bool,
        intersectsWallpaper: Bool = true
    ) {
        self.cropRectPx = cropRectPx
        self.contentRectPt = contentRectPt
        self.wasClamped = wasClamped
        self.intersectsWallpaper = intersectsWallpaper
    }
}

/// Capture geometry for single-pass `SCContentFilter(display:including:[shapedBackdropWin, targetWin])`.
public struct PathALiteCaptureGeometry: Equatable, Sendable {
    /// Capture source rect in display-local points (includes shadow padding around `windowFrame`).
    public var sourceRectInDisplayPt: CGRect
    /// Backing capture surface width in pixels.
    public var surfaceWidthPx: Int
    /// Backing capture surface height in pixels.
    public var surfaceHeightPx: Int
    /// Window content crop X within the padded capture surface (pixels).
    public var cropX: UInt16
    /// Window content crop Y within the padded capture surface (pixels).
    public var cropY: UInt16
    /// Window content crop width within the padded capture surface (pixels).
    public var cropW: UInt16
    /// Window content crop height within the padded capture surface (pixels).
    public var cropH: UInt16
    /// Backing point-to-pixel scale associated with this capture geometry.
    public var scale: Double

    public init(
        sourceRectInDisplayPt: CGRect,
        surfaceWidthPx: Int,
        surfaceHeightPx: Int,
        cropX: UInt16,
        cropY: UInt16,
        cropW: UInt16,
        cropH: UInt16,
        scale: Double = 1.0
    ) {
        self.sourceRectInDisplayPt = sourceRectInDisplayPt
        self.surfaceWidthPx = surfaceWidthPx
        self.surfaceHeightPx = surfaceHeightPx
        self.cropX = cropX
        self.cropY = cropY
        self.cropW = cropW
        self.cropH = cropH
        self.scale = scale
    }
}

public enum BackdropCropMath {
    /// Default macOS 27 window corner radius used to clip `shapedBackdropWin`.
    public static let defaultCornerRadius: CGFloat = 26.0
    /// Default shadow padding around `targetWin` during single-pass Path A-Lite display capture.
    public static let defaultShadowPadPt: CGFloat = 20.0

    /// Computes the wallpaper pixel crop rect for a host window at `(screenX, screenY)` (top-left origin).
    public static func computeWallpaperCrop(
        wallpaperWidthPx: Int,
        wallpaperHeightPx: Int,
        windowWidthPt: Double,
        windowHeightPt: Double,
        screenXPt: Int32,
        screenYPt: Int32,
        scale: Double
    ) -> BackdropCropResult? {
        guard wallpaperWidthPx > 0, wallpaperHeightPx > 0,
              wallpaperWidthPx <= SeamlessProtocol.maxSurfaceDimension,
              wallpaperHeightPx <= SeamlessProtocol.maxSurfaceDimension,
              windowWidthPt.isFinite, windowHeightPt.isFinite, scale.isFinite,
              windowWidthPt > 0, windowHeightPt > 0,
              scale > 0 else {
            return nil
        }

        let desiredX = Double(screenXPt) * scale
        let desiredY = Double(screenYPt) * scale
        let desiredW = windowWidthPt * scale
        let desiredH = windowHeightPt * scale
        guard desiredX.isFinite, desiredY.isFinite, desiredW.isFinite, desiredH.isFinite else {
            return nil
        }

        let wpW = Double(wallpaperWidthPx)
        let wpH = Double(wallpaperHeightPx)

        let rawMinX = desiredX
        let rawMinY = desiredY
        let rawMaxX = desiredX + desiredW
        let rawMaxY = desiredY + desiredH

        let clampedMinX = min(max(rawMinX, 0.0), wpW - 1.0)
        let clampedMinY = min(max(rawMinY, 0.0), wpH - 1.0)
        let clampedMaxX = min(max(rawMaxX, clampedMinX + 1.0), wpW)
        let clampedMaxY = min(max(rawMaxY, clampedMinY + 1.0), wpH)

        let cropX = floor(clampedMinX)
        let cropY = floor(clampedMinY)
        let cropW = max(1.0, min(ceil(clampedMaxX) - cropX, wpW - cropX))
        let cropH = max(1.0, min(ceil(clampedMaxY) - cropY, wpH - cropY))

        let wasClamped = rawMinX < 0.0 || rawMinY < 0.0 || rawMaxX > wpW || rawMaxY > wpH

        let intersects = rawMaxX > 0.0 && rawMaxY > 0.0 && rawMinX < wpW && rawMinY < wpH
        let contentRect: CGRect
        if intersects {
            let offsetXPt = max(0.0, (cropX - rawMinX) / scale)
            let offsetYPt = max(0.0, (cropY - rawMinY) / scale)
            let widthPt = min(windowWidthPt - offsetXPt, cropW / scale)
            let heightPt = min(windowHeightPt - offsetYPt, cropH / scale)
            contentRect = CGRect(x: offsetXPt, y: offsetYPt, width: max(1.0, widthPt), height: max(1.0, heightPt))
        } else {
            contentRect = .zero
        }

        return BackdropCropResult(
            cropRectPx: intersects ? CGRect(x: cropX, y: cropY, width: cropW, height: cropH) : .zero,
            contentRectPt: contentRect,
            wasClamped: wasClamped,
            intersectsWallpaper: intersects
        )
    }

    /// Returns true only when `displayBounds` fully contains `windowFrame` (within 0.5pt rounding).
    /// When false, Path A-Lite falls back to independent-window capture so shadow padding never bleeds
    /// into clipped body pixels.
    public static func displayContainsWindow(_ windowFrame: CGRect, displayBounds: CGRect) -> Bool {
        guard !windowFrame.isNull, !windowFrame.isInfinite,
              !displayBounds.isNull, !displayBounds.isInfinite,
              !windowFrame.isEmpty, !displayBounds.isEmpty,
              windowFrame.origin.x.isFinite, windowFrame.origin.y.isFinite,
              windowFrame.width.isFinite, windowFrame.height.isFinite,
              displayBounds.origin.x.isFinite, displayBounds.origin.y.isFinite,
              displayBounds.width.isFinite, displayBounds.height.isFinite else {
            return false
        }
        return displayBounds.insetBy(dx: -0.5, dy: -0.5).contains(windowFrame)
    }

    /// Computes display-local `sourceRect` and exact `FRAME_READY` body crop coordinates for Path A-Lite.
    ///
    /// Guarantees `cropX + cropW <= surfaceWidthPx` and `cropY + cropH <= surfaceHeightPx` so host
    /// `kido-seamless` allocates `cropW x cropH` and blits 1:1 without stretching or `-EINVAL`.
    public static func paddedCaptureGeometry(
        windowFrame: CGRect,
        displayBounds: CGRect,
        shadowPadPt: CGFloat = defaultShadowPadPt,
        scale: Double
    ) -> PathALiteCaptureGeometry {
        let safeScale = (scale.isFinite && scale >= 1.0) ? min(scale, 8.0) : 1.0
        guard !windowFrame.isNull, !windowFrame.isInfinite,
              windowFrame.origin.x.isFinite, windowFrame.origin.y.isFinite,
              windowFrame.width.isFinite, windowFrame.height.isFinite,
              windowFrame.width > 0, windowFrame.height > 0 else {
            return PathALiteCaptureGeometry(
                sourceRectInDisplayPt: CGRect(x: 0, y: 0, width: 2, height: 2),
                surfaceWidthPx: 2,
                surfaceHeightPx: 2,
                cropX: 0,
                cropY: 0,
                cropW: 2,
                cropH: 2,
                scale: safeScale
            )
        }
        let validDisplay = !displayBounds.isNull && !displayBounds.isInfinite
            && !displayBounds.isEmpty
            && displayBounds.origin.x.isFinite && displayBounds.origin.y.isFinite
            && displayBounds.width.isFinite && displayBounds.height.isFinite
        let pad = shadowPadPt.isFinite && shadowPadPt >= 0 ? shadowPadPt : 0
        let paddedGlobal = windowFrame.insetBy(dx: -pad, dy: -pad)
        let clampedGlobal = validDisplay ? paddedGlobal.intersection(displayBounds) : paddedGlobal
        let effectiveGlobal = clampedGlobal.isEmpty ? windowFrame : clampedGlobal

        let dispOriginX = validDisplay ? displayBounds.origin.x : 0
        let dispOriginY = validDisplay ? displayBounds.origin.y : 0

        let sourceInDisplay = CGRect(
            x: effectiveGlobal.origin.x - dispOriginX,
            y: effectiveGlobal.origin.y - dispOriginY,
            width: max(1, effectiveGlobal.width),
            height: max(1, effectiveGlobal.height)
        )

        let surfaceW = min(
            SeamlessProtocol.maxSurfaceDimension,
            evenDimension(SeamlessMath.clampedInt(Double(sourceInDisplay.width) * safeScale, min: 2, max: SeamlessProtocol.maxSurfaceDimension))
        )
        let surfaceH = min(
            SeamlessProtocol.maxSurfaceDimension,
            evenDimension(SeamlessMath.clampedInt(Double(sourceInDisplay.height) * safeScale, min: 2, max: SeamlessProtocol.maxSurfaceDimension))
        )

        let visibleBody = validDisplay ? windowFrame.intersection(displayBounds) : windowFrame
        let effectiveBody = visibleBody.isEmpty ? windowFrame : visibleBody

        let rawInsetX = SeamlessMath.clampedInt(
            Double(effectiveBody.minX - effectiveGlobal.minX) * safeScale,
            min: 0,
            max: max(0, surfaceW - 1)
        )
        let rawInsetY = SeamlessMath.clampedInt(
            Double(effectiveBody.minY - effectiveGlobal.minY) * safeScale,
            min: 0,
            max: max(0, surfaceH - 1)
        )
        let maxW = max(1, surfaceW - rawInsetX)
        let maxH = max(1, surfaceH - rawInsetY)
        let winWPx = SeamlessMath.clampedInt(
            Double(effectiveBody.width) * safeScale,
            min: 1,
            max: maxW
        )
        let winHPx = SeamlessMath.clampedInt(
            Double(effectiveBody.height) * safeScale,
            min: 1,
            max: maxH
        )

        return PathALiteCaptureGeometry(
            sourceRectInDisplayPt: sourceInDisplay,
            surfaceWidthPx: surfaceW,
            surfaceHeightPx: surfaceH,
            cropX: UInt16(clamping: rawInsetX),
            cropY: UInt16(clamping: rawInsetY),
            cropW: UInt16(clamping: winWPx),
            cropH: UInt16(clamping: winHPx),
            scale: safeScale
        )
    }

    /// Converts a CoreGraphics global top-left rect into AppKit bottom-left screen coordinates.
    public static func cgRectToAppKit(_ cgRect: CGRect, primaryDisplayHeight: CGFloat) -> CGRect {
        guard !cgRect.isNull, !cgRect.isInfinite, primaryDisplayHeight.isFinite else {
            return .zero
        }
        return CGRect(
            x: cgRect.origin.x,
            y: primaryDisplayHeight - cgRect.maxY,
            width: cgRect.width,
            height: cgRect.height
        )
    }

    /// Decodes `SET_WALLPAPER_BACKDROP` image bytes (`PNG`, `JPEG`, or raw `BGRA`) into a `CGImage`.
    /// Validates bounds and checked multiplication to reject malformed dimensions without trapping.
    public static func decodeWallpaperImage(
        format: WallpaperImageFormat,
        width: UInt32,
        height: UInt32,
        bytes: Data
    ) -> CGImage? {
        guard !bytes.isEmpty else { return nil }
        switch format {
        case .none:
            return nil
        case .png, .jpeg:
            guard let source = CGImageSourceCreateWithData(bytes as CFData, nil),
                  let image = CGImageSourceCreateImageAtIndex(source, 0, nil),
                  image.width > 0, image.height > 0,
                  image.width <= SeamlessProtocol.maxSurfaceDimension,
                  image.height <= SeamlessProtocol.maxSurfaceDimension else {
                return nil
            }
            return image
        case .bgra:
            guard width > 0, height > 0,
                  width <= UInt32(SeamlessProtocol.maxSurfaceDimension),
                  height <= UInt32(SeamlessProtocol.maxSurfaceDimension) else {
                return nil
            }
            let w = Int(width)
            let h = Int(height)
            let (rowBytes, rowOverflow) = w.multipliedReportingOverflow(by: 4)
            guard !rowOverflow, rowBytes > 0 else { return nil }
            let (required, sizeOverflow) = rowBytes.multipliedReportingOverflow(by: h)
            guard !sizeOverflow, required > 0, bytes.count >= required else { return nil }
            guard let provider = CGDataProvider(data: bytes as CFData) else { return nil }
            let bitmapInfo = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
            return CGImage(
                width: w,
                height: h,
                bitsPerComponent: 8,
                bitsPerPixel: 32,
                bytesPerRow: rowBytes,
                space: CGColorSpaceCreateDeviceRGB(),
                bitmapInfo: bitmapInfo,
                provider: provider,
                decode: nil,
                shouldInterpolate: true,
                intent: .defaultIntent
            )
        }
    }

    private static func evenDimension(_ value: Int) -> Int {
        let clamped = max(2, value)
        return clamped - (clamped % 2)
    }
}

/// Manages the optional borderless rounded-rect `shapedBackdropWin` behind the active target window
/// for Path A-Lite single-pass Apple Liquid Glass lensing.
@MainActor
public final class ShapedBackdropWindowController {
    private var wallpaperImage: CGImage?
    private var window: NSWindow?
    private var contentLayer: CALayer?
    private var hostPositions: [UInt32: (x: Int32, y: Int32)] = [:]
    private var activeTargetWID: CGWindowID?
    private var activeTargetFrame: CGRect = .zero
    private var activeScale: Double = 2.0
    private var cornerRadius: CGFloat = BackdropCropMath.defaultCornerRadius

    public private(set) var isEnabled: Bool = false

    public var backdropWindowID: CGWindowID? {
        guard isEnabled, let window, window.windowNumber > 0 else { return nil }
        return CGWindowID(window.windowNumber)
    }

    public var currentTargetWID: CGWindowID? {
        isEnabled ? activeTargetWID : nil
    }

    public init() {}

    /// Applies an inbound `SET_WALLPAPER_BACKDROP` command.
    @discardableResult
    public func applyWallpaper(_ msg: SetWallpaperBackdropMessage) -> Bool {
        guard msg.enable else {
            disable()
            return false
        }
        guard let decoded = BackdropCropMath.decodeWallpaperImage(
            format: msg.format,
            width: msg.width,
            height: msg.height,
            bytes: msg.imageBytes
        ) else {
            return false
        }
        wallpaperImage = decoded
        isEnabled = true
        ensureWindow()
        refreshCrop()
        return true
    }

    /// Updates host screen coordinates for a window from `WINDOW_POS_SYNC` and refreshes the crop.
    public func updateWindowPosition(_ sync: WindowPosSyncMessage) {
        hostPositions[sync.wid] = (sync.screenX, sync.screenY)
        if isEnabled, activeTargetWID == CGWindowID(sync.wid) {
            refreshCrop()
        }
    }

    /// Positions `shapedBackdropWin` directly behind `targetWID` at `targetFrame`.
    public func attach(
        behind targetWID: CGWindowID,
        frame targetFrame: CGRect,
        scale: Double,
        cornerRadius: CGFloat = BackdropCropMath.defaultCornerRadius
    ) {
        guard isEnabled, wallpaperImage != nil,
              !targetFrame.isNull, !targetFrame.isInfinite,
              targetFrame.width > 0, targetFrame.height > 0 else { return }
        activeTargetWID = targetWID
        activeTargetFrame = targetFrame
        activeScale = (scale.isFinite && scale >= 1.0) ? scale : 1.0
        self.cornerRadius = cornerRadius

        ensureWindow()
        guard let win = window else { return }

        let primaryHeight = CGDisplayBounds(CGMainDisplayID()).height
        let appKitFrame = BackdropCropMath.cgRectToAppKit(targetFrame, primaryDisplayHeight: primaryHeight)
        win.setFrame(appKitFrame, display: false)
        win.contentView?.layer?.cornerRadius = cornerRadius
        win.order(.below, relativeTo: Int(targetWID))
        refreshCrop()
    }

    /// Hides the backdrop window when no target window is active while preserving loaded wallpaper.
    public func detachTarget() {
        activeTargetWID = nil
        window?.orderOut(nil)
    }

    /// Fully tears down the backdrop window and clears wallpaper/position caches.
    public func disable() {
        isEnabled = false
        wallpaperImage = nil
        activeTargetWID = nil
        hostPositions.removeAll()
        window?.orderOut(nil)
        window = nil
        contentLayer = nil
    }

    private func ensureWindow() {
        guard window == nil else { return }
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 320, height: 240),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        win.isOpaque = false
        win.backgroundColor = .clear
        win.hasShadow = false
        win.ignoresMouseEvents = true
        win.isReleasedWhenClosed = false
        win.collectionBehavior = [.canJoinAllSpaces, .stationary, .ignoresCycle]

        let rootView = NSView(frame: win.contentView?.bounds ?? .zero)
        rootView.wantsLayer = true
        rootView.autoresizingMask = [.width, .height]
        if let rootLayer = rootView.layer {
            rootLayer.backgroundColor = CGColor.clear
            rootLayer.cornerRadius = cornerRadius
            rootLayer.masksToBounds = true

            // Separate sublayer placed at crop.contentRectPt so off-edge clamped wallpaper
            // keeps 1:1 alignment without stretching across the rounded window bounds.
            let sub = CALayer()
            sub.backgroundColor = CGColor.clear
            sub.contentsGravity = .resize
            sub.frame = rootLayer.bounds
            rootLayer.addSublayer(sub)
            contentLayer = sub
        }
        win.contentView = rootView
        window = win
    }

    private func refreshCrop() {
        guard isEnabled,
              let wallpaper = wallpaperImage,
              let targetWID = activeTargetWID,
              let layer = contentLayer,
              activeTargetFrame.width > 0,
              activeTargetFrame.height > 0 else { return }

        let hostPos = hostPositions[UInt32(targetWID)] ?? (
            x: SeamlessMath.clampedInt32(activeTargetFrame.origin.x),
            y: SeamlessMath.clampedInt32(activeTargetFrame.origin.y)
        )

        guard let crop = BackdropCropMath.computeWallpaperCrop(
            wallpaperWidthPx: wallpaper.width,
            wallpaperHeightPx: wallpaper.height,
            windowWidthPt: Double(activeTargetFrame.width),
            windowHeightPt: Double(activeTargetFrame.height),
            screenXPt: hostPos.x,
            screenYPt: hostPos.y,
            scale: activeScale
        ) else { return }

        guard crop.intersectsWallpaper, let cropped = wallpaper.cropping(to: crop.cropRectPx) else {
            // Window lies completely outside wallpaper bounds: clear contents instead of stretching an edge strip.
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            layer.contents = nil
            CATransaction.commit()
            return
        }
        // Convert top-left contentRectPt into AppKit bottom-left rootLayer bounds.
        let subFrame = CGRect(
            x: crop.contentRectPt.minX,
            y: activeTargetFrame.height - crop.contentRectPt.maxY,
            width: crop.contentRectPt.width,
            height: crop.contentRectPt.height
        )
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        layer.frame = subFrame
        layer.contents = cropped
        layer.contentsScale = CGFloat(activeScale)
        CATransaction.commit()
    }
}
