import AppKit
import CoreGraphics
import Foundation
import QuartzCore

/// Pure geometry math for multi-window VMM-Native Linux wallpaper backdrop lensing.
///
/// Maps each tiled macOS window `(tile_x, tile_y, w, h)` on the virtual display to a dedicated
/// `CALayer` tile inside ONE desktop-level canvas `NSWindow`, showing the exact Linux GNOME
/// wallpaper slice corresponding to that window's live host screen position (`WINDOW_POS_SYNC`).
public enum VmmCanvasBackdropMath {
    /// Extra wallpaper bleed around each tile (inside the 32 pt gutter) so macOS 27 Liquid Glass
    /// blur kernels near window edges refract matching wallpaper without dark edge bleed.
    public static let defaultBleedPt: CGFloat = 10.0

    public struct TileBackdropLayout: Equatable, Sendable {
        public var wid: UInt32
        /// Layer frame in AppKit bottom-left coordinates inside the canvas `NSWindow` content view.
        public var layerFrameAppKit: CGRect
        /// Pixel crop rectangle in top-left Linux wallpaper coordinates (`CGImage.cropping(to:)`).
        public var wallpaperCropPx: CGRect
        /// True when the window intersects the Linux wallpaper image bounds.
        public var intersectsWallpaper: Bool

        public init(
            wid: UInt32,
            layerFrameAppKit: CGRect,
            wallpaperCropPx: CGRect,
            intersectsWallpaper: Bool
        ) {
            self.wid = wid
            self.layerFrameAppKit = layerFrameAppKit
            self.wallpaperCropPx = wallpaperCropPx
            self.intersectsWallpaper = intersectsWallpaper
        }
    }

    /// Computes the per-window backdrop tile layer placement and Linux wallpaper pixel crop.
    ///
    /// When `hostScreenPosPt` is absent (before `WINDOW_POS_SYNC` arrives or on Wayland compositors
    /// that withhold global xdg-toplevel positions), maps `tileFrameCG.origin` proportionally into
    /// the Linux wallpaper logical bounds so every tiled macOS window refracts live wallpaper.
    public static func computeTileLayout(
        wid: UInt32,
        tileFrameCG: CGRect,
        displayBoundsCG: CGRect,
        wallpaperWidthPx: Int,
        wallpaperHeightPx: Int,
        hostScreenPosPt: (x: Int32, y: Int32)?,
        scale: Double,
        bleedPt: CGFloat = defaultBleedPt
    ) -> TileBackdropLayout? {
        guard wallpaperWidthPx > 0, wallpaperHeightPx > 0,
              scale.isFinite, scale > 0,
              !tileFrameCG.isNull, !tileFrameCG.isInfinite,
              !displayBoundsCG.isNull, !displayBoundsCG.isInfinite,
              tileFrameCG.width > 0, tileFrameCG.height > 0,
              displayBoundsCG.width > 0, displayBoundsCG.height > 0 else {
            return nil
        }

        let safeBleed = max(0, bleedPt.isFinite ? bleedPt : 0)
        let expandedCG = tileFrameCG.insetBy(dx: -safeBleed, dy: -safeBleed).intersection(displayBoundsCG)
        let effectiveCG = expandedCG.isEmpty ? tileFrameCG : expandedCG

        let wpLogicalW = Double(wallpaperWidthPx) / scale
        let wpLogicalH = Double(wallpaperHeightPx) / scale

        let baseHostX: Double
        let baseHostY: Double
        if let synced = hostScreenPosPt {
            baseHostX = Double(synced.x)
            baseHostY = Double(synced.y)
        } else {
            // Map tile position proportionally into wallpaper logical bounds so every tiled window
            // refracts a clean non-clipped portion of the Linux wallpaper even without global coords.
            let maxDispX = max(1.0, Double(displayBoundsCG.width - tileFrameCG.width))
            let maxDispY = max(1.0, Double(displayBoundsCG.height - tileFrameCG.height))
            let fracX = min(max(Double(tileFrameCG.minX - displayBoundsCG.minX) / maxDispX, 0.0), 1.0)
            let fracY = min(max(Double(tileFrameCG.minY - displayBoundsCG.minY) / maxDispY, 0.0), 1.0)
            let availWpX = max(0.0, wpLogicalW - Double(tileFrameCG.width))
            let availWpY = max(0.0, wpLogicalH - Double(tileFrameCG.height))
            baseHostX = (fracX * availWpX).rounded()
            baseHostY = (fracY * availWpY).rounded()
        }

        let bleedDeltaX = Double(effectiveCG.minX - tileFrameCG.minX)
        let bleedDeltaY = Double(effectiveCG.minY - tileFrameCG.minY)
        let cropScreenX = SeamlessMath.clampedInt32(baseHostX + bleedDeltaX)
        let cropScreenY = SeamlessMath.clampedInt32(baseHostY + bleedDeltaY)

        guard let crop = BackdropCropMath.computeWallpaperCrop(
            wallpaperWidthPx: wallpaperWidthPx,
            wallpaperHeightPx: wallpaperHeightPx,
            windowWidthPt: Double(effectiveCG.width),
            windowHeightPt: Double(effectiveCG.height),
            screenXPt: cropScreenX,
            screenYPt: cropScreenY,
            scale: scale
        ) else {
            return nil
        }

        // Convert tile-local contentRectPt inside effectiveCG back to display-local AppKit bottom-left.
        let localCGX = (effectiveCG.minX - displayBoundsCG.minX) + crop.contentRectPt.minX
        let localCGY = (effectiveCG.minY - displayBoundsCG.minY) + crop.contentRectPt.minY
        let appKitY = displayBoundsCG.height - (localCGY + crop.contentRectPt.height)
        let layerFrame = CGRect(
            x: localCGX,
            y: appKitY,
            width: crop.contentRectPt.width,
            height: crop.contentRectPt.height
        )

        return TileBackdropLayout(
            wid: wid,
            layerFrameAppKit: layerFrame,
            wallpaperCropPx: crop.cropRectPx,
            intersectsWallpaper: crop.intersectsWallpaper
        )
    }
}

/// Manages ONE borderless desktop-level `NSWindow` covering the virtual display behind all tiled
/// macOS windows, with one `CALayer` per visible window displaying its live Linux GNOME wallpaper
/// slice so EVERY macOS window simultaneously refracts real Linux wallpaper through Liquid Glass.
@MainActor
public final class VmmCanvasBackdropController {
    private struct TileSpec: Equatable {
        var wid: UInt32
        var frameCG: CGRect
    }

    private var wallpaperImage: CGImage?
    private var window: NSWindow?
    private var rootWallpaperLayer: CALayer?
    private var tileLayers: [UInt32: CALayer] = [:]
    private var hostPositions: [UInt32: (x: Int32, y: Int32)] = [:]
    private var activeTiles: [TileSpec] = []
    private var displayBoundsCG: CGRect = .zero
    private var displayScale: Double = 1.0

    public private(set) var isEnabled: Bool = false

    public var backdropWindowID: CGWindowID? {
        guard isEnabled, let window, window.windowNumber > 0 else { return nil }
        return CGWindowID(window.windowNumber)
    }

    public init() {}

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
            // Keep controller state and visible NSWindow consistent on malformed replacement payloads.
            disable()
            return false
        }
        wallpaperImage = decoded
        isEnabled = true
        ensureCanvasWindow()
        refreshAllLayers()
        return true
    }

    public func updateWindowPosition(_ sync: WindowPosSyncMessage) {
        hostPositions[sync.wid] = (sync.screenX, sync.screenY)
        guard isEnabled, let spec = activeTiles.first(where: { $0.wid == sync.wid }) else { return }
        refreshTileLayer(for: spec)
    }

    public func syncTiles(
        _ tiles: [(wid: UInt32, frameCG: CGRect)],
        displayBoundsCG: CGRect,
        scale: Double
    ) {
        let newSpecs = tiles.map { TileSpec(wid: $0.wid, frameCG: $0.frameCG) }
        let activeWIDSet = Set(newSpecs.map(\.wid))
        for wid in Array(hostPositions.keys) where !activeWIDSet.contains(wid) {
            hostPositions.removeValue(forKey: wid)
        }
        let safeScale = (scale.isFinite && scale > 0) ? scale : 1.0
        let boundsChanged = self.displayBoundsCG != displayBoundsCG || self.displayScale != safeScale
        let tilesChanged = self.activeTiles != newSpecs

        self.displayBoundsCG = displayBoundsCG
        self.displayScale = safeScale
        self.activeTiles = newSpecs

        guard isEnabled, wallpaperImage != nil else { return }
        ensureCanvasWindow()
        if boundsChanged {
            updateCanvasWindowFrame()
        }
        if boundsChanged || tilesChanged {
            refreshAllLayers()
        }
    }

    public func disable() {
        isEnabled = false
        wallpaperImage = nil
        activeTiles.removeAll()
        hostPositions.removeAll()
        for layer in tileLayers.values {
            layer.removeFromSuperlayer()
        }
        tileLayers.removeAll()
        rootWallpaperLayer = nil
        window?.orderOut(nil)
        window = nil
    }

    private func ensureCanvasWindow() {
        guard window == nil else { return }
        let initialBounds = displayBoundsCG.isEmpty
            ? CGDisplayBounds(CGMainDisplayID())
            : displayBoundsCG
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: max(1, initialBounds.width), height: max(1, initialBounds.height)),
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        // Sit strictly above macOS desktop wallpaper/icons and strictly below all normal app windows.
        win.level = NSWindow.Level(rawValue: Int(CGWindowLevelForKey(.desktopIconWindow)) + 1)
        win.isOpaque = true
        win.backgroundColor = .clear
        win.hasShadow = false
        win.ignoresMouseEvents = true
        win.isReleasedWhenClosed = false
        win.collectionBehavior = [.canJoinAllSpaces, .stationary, .ignoresCycle]

        let rootView = NSView(frame: win.contentView?.bounds ?? .zero)
        rootView.wantsLayer = true
        rootView.autoresizingMask = [.width, .height]
        if let rootLayer = rootView.layer {
            rootLayer.backgroundColor = CGColor.black
            rootLayer.masksToBounds = true
            let bg = CALayer()
            bg.contentsGravity = .resizeAspectFill
            bg.frame = rootLayer.bounds
            rootLayer.addSublayer(bg)
            rootWallpaperLayer = bg
        }
        win.contentView = rootView
        window = win
        updateCanvasWindowFrame()
        win.orderBack(nil)
    }

    private func updateCanvasWindowFrame() {
        guard let win = window else { return }
        let bounds = displayBoundsCG.isEmpty ? CGDisplayBounds(CGMainDisplayID()) : displayBoundsCG
        let primaryHeight = CGDisplayBounds(CGMainDisplayID()).height
        let appKitFrame = BackdropCropMath.cgRectToAppKit(bounds, primaryDisplayHeight: primaryHeight)
        win.setFrame(appKitFrame, display: false)
        win.orderBack(nil)
    }

    private func refreshAllLayers() {
        guard isEnabled,
              let wallpaper = wallpaperImage,
              let rootLayer = window?.contentView?.layer else { return }

        let activeWIDs = Set(activeTiles.map(\.wid))
        CATransaction.begin()
        CATransaction.setDisableActions(true)

        if let bg = rootWallpaperLayer {
            bg.frame = rootLayer.bounds
            bg.contents = wallpaper
            bg.contentsScale = CGFloat(displayScale)
        }

        for wid in Array(tileLayers.keys) where !activeWIDs.contains(wid) {
            tileLayers.removeValue(forKey: wid)?.removeFromSuperlayer()
        }

        for spec in activeTiles {
            refreshTileLayerLocked(for: spec, wallpaper: wallpaper, rootLayer: rootLayer)
        }

        CATransaction.commit()
    }

    private func refreshTileLayer(for spec: TileSpec) {
        guard isEnabled,
              let wallpaper = wallpaperImage,
              let rootLayer = window?.contentView?.layer else { return }
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        refreshTileLayerLocked(for: spec, wallpaper: wallpaper, rootLayer: rootLayer)
        CATransaction.commit()
    }

    private func refreshTileLayerLocked(for spec: TileSpec, wallpaper: CGImage, rootLayer: CALayer) {
        let bounds = displayBoundsCG.isEmpty ? CGDisplayBounds(CGMainDisplayID()) : displayBoundsCG
        guard let layout = VmmCanvasBackdropMath.computeTileLayout(
            wid: spec.wid,
            tileFrameCG: spec.frameCG,
            displayBoundsCG: bounds,
            wallpaperWidthPx: wallpaper.width,
            wallpaperHeightPx: wallpaper.height,
            hostScreenPosPt: hostPositions[spec.wid],
            scale: displayScale
        ) else {
            tileLayers[spec.wid]?.contents = nil
            return
        }

        let layer: CALayer
        if let existing = tileLayers[spec.wid] {
            layer = existing
        } else {
            let created = CALayer()
            created.contentsGravity = .resize
            created.backgroundColor = CGColor.clear
            rootLayer.addSublayer(created)
            tileLayers[spec.wid] = created
            layer = created
        }

        if layout.intersectsWallpaper, let cropped = wallpaper.cropping(to: layout.wallpaperCropPx) {
            layer.frame = layout.layerFrameAppKit
            layer.contents = cropped
            layer.contentsScale = CGFloat(displayScale)
        } else {
            layer.contents = nil
        }
    }
}
