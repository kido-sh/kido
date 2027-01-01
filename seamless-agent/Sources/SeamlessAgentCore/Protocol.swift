import CoreGraphics
import Foundation

/// Safe numeric conversion helpers preventing traps on `NaN`, `Inf`, or `CGRect.null`.
public enum SeamlessMath {
    public static func clampedInt(_ value: Double, min lower: Int = Int.min, max upper: Int = Int.max) -> Int {
        guard value.isFinite else { return 0 }
        let rounded = value.rounded()
        if rounded <= Double(lower) { return lower }
        if rounded >= Double(upper) { return upper }
        return Int(rounded)
    }

    public static func clampedInt32(_ value: Double) -> Int32 {
        guard value.isFinite else { return 0 }
        let rounded = value.rounded()
        if rounded <= Double(Int32.min) { return Int32.min }
        if rounded >= Double(Int32.max) { return Int32.max }
        return Int32(rounded)
    }

    public static func clampedNonNegativeInt32(_ value: Double) -> Int32 {
        max(0, clampedInt32(value))
    }

    public static func clampedUInt16(_ value: Double) -> UInt16 {
        guard value.isFinite else { return 0 }
        let rounded = value.rounded()
        if rounded <= 0 { return 0 }
        if rounded >= Double(UInt16.max) { return UInt16.max }
        return UInt16(rounded)
    }

    public static func clampedInt32(_ value: CGFloat) -> Int32 {
        clampedInt32(Double(value))
    }

    public static func clampedNonNegativeInt32(_ value: CGFloat) -> Int32 {
        clampedNonNegativeInt32(Double(value))
    }
}

/// Wire protocol constants shared between guest `kido-seamless-agent` and host `kido-seamless`.
public enum SeamlessProtocol {
    /// Four-byte little-endian magic (`"KCOH"` = `0x4B434F48`).
    public static let magic: UInt32 = 0x4B43_4F48
    /// Protocol major version advertised in `HELLO`.
    public static let version: UInt32 = 1
    /// Fixed binary frame header length in bytes.
    public static let headerSize: Int = 12
    /// Maximum accepted payload size (16 MiB).
    public static let maxPayloadLength: Int = 16 * 1024 * 1024
    /// Default `AF_VSOCK` / TCP port for seamless control and metadata transport.
    public static let defaultPort: UInt32 = 5336
    /// Fixed binary payload size for `FRAME_READY` (`msg_type = 3`).
    public static let frameReadyPayloadSize: Int = 52
    /// Fixed binary payload size for `FRAME_ACK` (`msg_type = 4`).
    public static let frameAckPayloadSize: Int = 12
    /// Fixed binary payload size for `INPUT_EVENT` (`msg_type = 5`).
    public static let inputEventPayloadSize: Int = 32
    /// Fixed binary header size preceding image bytes in `SET_WALLPAPER_BACKDROP` (`msg_type = 6`).
    public static let setWallpaperHeaderSize: Int = 12
    /// Fixed binary payload size for `WINDOW_POS_SYNC` (`msg_type = 7`).
    public static let windowPosSyncPayloadSize: Int = 16
    /// Length of a `KidoVirtioMetalToken` in bytes.
    public static let tokenLength: Int = 16
    /// Upper pixel dimension bound shared across capture and wallpaper surfaces.
    public static let maxSurfaceDimension: Int = 16384
}

public enum SeamlessMessageType: UInt16, Sendable, Equatable {
    case hello = 1
    case windowList = 2
    case frameReady = 3
    case frameAck = 4
    case inputEvent = 5
    case setWallpaperBackdrop = 6
    case windowPosSync = 7
}

public enum SeamlessProtocolError: Error, Equatable, CustomStringConvertible {
    case truncated(expected: Int, actual: Int)
    case invalidMagic(UInt32)
    case unknownMessageType(UInt16)
    case payloadTooLarge(UInt32)
    case invalidPayloadSize(expected: Int, actual: Int)
    case invalidFieldValue(String)
    case jsonError(String)

    public var description: String {
        switch self {
        case .truncated(let expected, let actual):
            return "truncated frame: expected \(expected) bytes, got \(actual)"
        case .invalidMagic(let raw):
            return String(format: "invalid magic: 0x%08X", raw)
        case .unknownMessageType(let raw):
            return "unknown message type: \(raw)"
        case .payloadTooLarge(let len):
            return "payload length \(len) exceeds limit \(SeamlessProtocol.maxPayloadLength)"
        case .invalidPayloadSize(let expected, let actual):
            return "invalid payload size: expected \(expected), got \(actual)"
        case .invalidFieldValue(let detail):
            return "invalid field value: \(detail)"
        case .jsonError(let detail):
            return "JSON codec error: \(detail)"
        }
    }
}

/// 12-byte little-endian frame header.
public struct FrameHeader: Equatable, Sendable {
    public var magic: UInt32
    public var msgType: UInt16
    public var flags: UInt16
    public var payloadLen: UInt32

    public init(
        magic: UInt32 = SeamlessProtocol.magic,
        msgType: UInt16,
        flags: UInt16 = 0,
        payloadLen: UInt32
    ) {
        self.magic = magic
        self.msgType = msgType
        self.flags = flags
        self.payloadLen = payloadLen
    }

    public init(type: SeamlessMessageType, flags: UInt16 = 0, payloadLen: UInt32) {
        self.init(magic: SeamlessProtocol.magic, msgType: type.rawValue, flags: flags, payloadLen: payloadLen)
    }

    public func encode() -> Data {
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.headerSize)
        out.appendLE(magic)
        out.appendLE(msgType)
        out.appendLE(flags)
        out.appendLE(payloadLen)
        return out
    }

    public static func decode(from data: Data) throws -> FrameHeader {
        guard data.count >= SeamlessProtocol.headerSize else {
            throw SeamlessProtocolError.truncated(expected: SeamlessProtocol.headerSize, actual: data.count)
        }
        let magic = data.readUInt32LE(at: 0)
        guard magic == SeamlessProtocol.magic else {
            throw SeamlessProtocolError.invalidMagic(magic)
        }
        let msgType = data.readUInt16LE(at: 4)
        let flags = data.readUInt16LE(at: 6)
        let payloadLen = data.readUInt32LE(at: 8)
        guard Int(payloadLen) <= SeamlessProtocol.maxPayloadLength else {
            throw SeamlessProtocolError.payloadTooLarge(payloadLen)
        }
        return FrameHeader(magic: magic, msgType: msgType, flags: flags, payloadLen: payloadLen)
    }
}

/// Complete framed wire packet.
public struct WireFrame: Equatable, Sendable {
    public var header: FrameHeader
    public var payload: Data

    public init(type: SeamlessMessageType, flags: UInt16 = 0, payload: Data) {
        self.header = FrameHeader(type: type, flags: flags, payloadLen: UInt32(payload.count))
        self.payload = payload
    }

    public init(header: FrameHeader, payload: Data) {
        self.header = header
        self.payload = payload
    }

    public var messageType: SeamlessMessageType? {
        SeamlessMessageType(rawValue: header.msgType)
    }

    public func encode() throws -> Data {
        guard payload.count <= SeamlessProtocol.maxPayloadLength else {
            throw SeamlessProtocolError.payloadTooLarge(UInt32(min(payload.count, Int(UInt32.max))))
        }
        var hdr = header
        hdr.payloadLen = UInt32(payload.count)
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.headerSize + payload.count)
        out.append(hdr.encode())
        out.append(payload)
        return out
    }
}

/// Incremental byte-stream decoder supporting arbitrary TCP/vsock read chunking.
public struct FrameStreamDecoder: Sendable {
    private var buffer = Data()

    public init() {}

    public var bufferedBytes: Int { buffer.count }

    public mutating func append(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        buffer.append(chunk)
    }

    public mutating func nextFrame() throws -> WireFrame? {
        guard buffer.count >= SeamlessProtocol.headerSize else { return nil }
        let header = try FrameHeader.decode(from: buffer)
        let total = SeamlessProtocol.headerSize + Int(header.payloadLen)
        guard buffer.count >= total else { return nil }

        let payloadStart = buffer.startIndex + SeamlessProtocol.headerSize
        let payloadEnd = buffer.startIndex + total
        let payload = Data(buffer[payloadStart..<payloadEnd])
        buffer.removeFirst(total)
        return WireFrame(header: header, payload: payload)
    }

    public mutating func reset() {
        buffer.removeAll(keepingCapacity: true)
    }
}

// MARK: - Capture Mode

/// Capture pipeline selection for `kido-seamless-agent`.
public enum AgentCaptureMode: String, Codable, Equatable, Sendable {
    /// Per-window `ScreenCaptureKit` (`SCStream`) zero-copy IOSurface capture.
    case scStream = "scstream"
    /// Zero-ScreenCaptureKit VMM-native display scanout tiling & crop presentation.
    case vmmNative = "vmm-native"
}

// MARK: - Message 1: HELLO (JSON)

public struct HelloMessage: Codable, Equatable, Sendable {
    public var version: UInt32
    public var vmID: String
    public var scale: Double
    public var supportsPathALite: Bool
    public var mode: String
    public var axTrusted: Bool?

    public enum CodingKeys: String, CodingKey {
        case version
        case vmID = "vm_id"
        case scale
        case supportsPathALite = "supports_path_a_lite"
        case mode
        case axTrusted = "ax_trusted"
    }

    public init(
        version: UInt32 = SeamlessProtocol.version,
        vmID: String,
        scale: Double = 2.0,
        supportsPathALite: Bool = true,
        mode: String = AgentCaptureMode.scStream.rawValue,
        axTrusted: Bool? = nil
    ) {
        self.version = version
        self.vmID = vmID
        self.scale = scale.isFinite && scale > 0 ? scale : 1.0
        self.supportsPathALite = supportsPathALite
        self.mode = mode.isEmpty ? AgentCaptureMode.scStream.rawValue : mode
        self.axTrusted = axTrusted
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            version: try c.decode(UInt32.self, forKey: .version),
            vmID: try c.decode(String.self, forKey: .vmID),
            scale: try c.decode(Double.self, forKey: .scale),
            supportsPathALite: try c.decode(Bool.self, forKey: .supportsPathALite),
            mode: try c.decodeIfPresent(String.self, forKey: .mode) ?? AgentCaptureMode.scStream.rawValue,
            axTrusted: try c.decodeIfPresent(Bool.self, forKey: .axTrusted)
        )
    }

    public func encodeFrame() throws -> WireFrame {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        do {
            let data = try encoder.encode(self)
            return WireFrame(type: .hello, payload: data)
        } catch {
            throw SeamlessProtocolError.jsonError(error.localizedDescription)
        }
    }

    public static func decode(from payload: Data) throws -> HelloMessage {
        do {
            return try JSONDecoder().decode(HelloMessage.self, from: payload)
        } catch {
            throw SeamlessProtocolError.jsonError(error.localizedDescription)
        }
    }
}

// MARK: - Message 2: WINDOW_LIST (JSON)

/// Integer point rectangle serialized cleanly for Rust `i32`/`u32`/`f32`/`f64` compatibility.
public struct WireRect: Codable, Equatable, Hashable, Sendable {
    public var x: Int32
    public var y: Int32
    public var w: Int32
    public var h: Int32

    public init(x: Int32, y: Int32, w: Int32, h: Int32) {
        self.x = x
        self.y = y
        self.w = max(0, w)
        self.h = max(0, h)
    }

    public init(cgRect: CGRect) {
        guard !cgRect.isNull, !cgRect.isInfinite,
              cgRect.origin.x.isFinite, cgRect.origin.y.isFinite,
              cgRect.size.width.isFinite, cgRect.size.height.isFinite else {
            self.init(x: 0, y: 0, w: 0, h: 0)
            return
        }
        let rx = SeamlessMath.clampedInt32(cgRect.origin.x)
        let ry = SeamlessMath.clampedInt32(cgRect.origin.y)
        let rw = SeamlessMath.clampedNonNegativeInt32(cgRect.size.width)
        let rh = SeamlessMath.clampedNonNegativeInt32(cgRect.size.height)
        self.init(x: rx, y: ry, w: rw, h: rh)
    }

    public var isEmpty: Bool { w <= 0 || h <= 0 }
    public var minX: Int32 { x }
    public var minY: Int32 { y }
    public var maxX: Int32 { Int32(clamping: Int64(x) + Int64(w)) }
    public var maxY: Int32 { Int32(clamping: Int64(y) + Int64(h)) }

    public func contains(x px: Double, y py: Double) -> Bool {
        guard !isEmpty, px.isFinite, py.isFinite else { return false }
        return px >= Double(x) && px < Double(maxX) && py >= Double(y) && py < Double(maxY)
    }

    public func intersection(_ other: WireRect) -> WireRect? {
        guard !isEmpty, !other.isEmpty else { return nil }
        let nx0 = max(Int64(minX), Int64(other.minX))
        let ny0 = max(Int64(minY), Int64(other.minY))
        let nx1 = min(Int64(maxX), Int64(other.maxX))
        let ny1 = min(Int64(maxY), Int64(other.maxY))
        guard nx1 > nx0 && ny1 > ny0 else { return nil }
        return WireRect(
            x: Int32(clamping: nx0),
            y: Int32(clamping: ny0),
            w: Int32(clamping: nx1 - nx0),
            h: Int32(clamping: ny1 - ny0)
        )
    }
}

public enum WireWindowRole: String, Codable, Equatable, Sendable {
    case toplevel = "toplevel"
    case modalChild = "modal_child"
    case popupSubsurface = "popup_subsurface"

    public static func resolve(rawRole: String?, isPopup: Bool?, layer: Int32) -> WireWindowRole {
        switch rawRole {
        case "toplevel":
            return .toplevel
        case "dialog", "modal_child":
            return .modalChild
        case "popup_subsurface":
            return .popupSubsurface
        default:
            if let isPopup {
                return isPopup ? .popupSubsurface : .toplevel
            }
            return (layer == 101 || layer == 103) ? .popupSubsurface : .toplevel
        }
    }
}

private struct SkipJSONValue: Decodable {
    init(from _: Decoder) {}
}

private struct LossyCornerRadii: Decodable {
    let values: [UInt16?]

    init(from decoder: Decoder) throws {
        var arr = try decoder.unkeyedContainer()
        var out: [UInt16?] = []
        out.reserveCapacity(4)
        while out.count < 4 && !arr.isAtEnd {
            if let d = try? arr.decode(Double.self) {
                if d.isFinite, d >= 0, d == d.rounded(.towardZero), d <= Double(UInt32.max) {
                    out.append(UInt16(min(d, Double(UInt16.max))))
                } else {
                    out.append(nil)
                }
            } else {
                _ = try? arr.decode(SkipJSONValue.self)
                out.append(nil)
            }
        }
        self.values = out
    }
}

public struct WindowDescriptor: Codable, Equatable, Sendable {
    public static let defaultCornerRadius: Int32 = 12

    public var wid: UInt32
    public var appPID: Int32
    public var appName: String
    public var title: String
    public var x: Int32
    public var y: Int32
    public var w: Int32
    public var h: Int32
    public var scale: Double
    public var scale120: UInt32
    public var layer: Int32
    public var parentWID: UInt32
    public var windowRole: WireWindowRole
    public var isFocused: Bool
    public var resizable: Bool?
    public var minWidth: Int32?
    public var minHeight: Int32?
    public var cornerRadii: [UInt16]
    public var layoutGeneration: UInt32
    public var hasTranslucentGlass: Bool
    public var cropX: UInt16?
    public var cropY: UInt16?
    public var cropW: UInt16?
    public var cropH: UInt16?
    public var dragRects: [WireRect]
    public var excludeRects: [WireRect]

    public var isPopup: Bool { windowRole == .popupSubsurface }
    public var cornerRadius: Int32 { Int32(cornerRadii.max() ?? 0) }

    public enum CodingKeys: String, CodingKey {
        case wid
        case appPID = "app_pid"
        case appName = "app_name"
        case title
        case x
        case y
        case w
        case h
        case scale
        case scale120 = "scale_120"
        case layer
        case parentWID = "parent_wid"
        case windowRole = "window_role"
        case isPopup = "is_popup"
        case isFocused = "is_focused"
        case resizable
        case minWidth = "min_width"
        case minHeight = "min_height"
        case cornerRadius = "corner_radius"
        case cornerRadii = "corner_radii"
        case layoutGeneration = "layout_generation"
        case hasTranslucentGlass = "has_translucent_glass"
        case cropX = "crop_x"
        case cropY = "crop_y"
        case cropW = "crop_w"
        case cropH = "crop_h"
        case dragRects = "drag_rects"
        case excludeRects = "exclude_rects"
    }

    private static func normalizeCornerRadii(_ raw: [UInt16?]?, fallback: Int32) -> [UInt16] {
        let fb = UInt16(clamping: max(0, fallback))
        guard let raw else { return [fb, fb, fb, fb] }
        return (0..<4).map { idx in
            (idx < raw.count ? raw[idx] : nil) ?? fb
        }
    }

    public init(
        wid: UInt32,
        appPID: Int32,
        appName: String,
        title: String,
        x: Int32,
        y: Int32,
        w: Int32,
        h: Int32,
        scale: Double,
        scale120: UInt32? = nil,
        layer: Int32,
        parentWID: UInt32 = 0,
        windowRole: WireWindowRole? = nil,
        isPopup: Bool? = nil,
        isFocused: Bool = false,
        resizable: Bool? = nil,
        minWidth: Int32? = nil,
        minHeight: Int32? = nil,
        cornerRadius: Int32 = WindowDescriptor.defaultCornerRadius,
        cornerRadii: [UInt16]? = nil,
        layoutGeneration: UInt32 = 0,
        hasTranslucentGlass: Bool = true,
        cropX: UInt16? = nil,
        cropY: UInt16? = nil,
        cropW: UInt16? = nil,
        cropH: UInt16? = nil,
        dragRects: [WireRect] = [],
        excludeRects: [WireRect] = []
    ) {
        let safeScale = (scale.isFinite && scale > 0) ? scale : 1.0
        self.wid = wid
        self.appPID = appPID
        self.appName = appName
        self.title = title
        self.x = x
        self.y = y
        self.w = max(0, w)
        self.h = max(0, h)
        self.scale = safeScale
        self.scale120 = scale120 ?? UInt32(SeamlessMath.clampedInt(safeScale * 120.0, min: 30, max: 960))
        self.layer = layer
        self.parentWID = parentWID
        self.windowRole = windowRole ?? WireWindowRole.resolve(rawRole: nil, isPopup: isPopup, layer: layer)
        self.isFocused = isFocused
        self.resizable = resizable
        self.minWidth = minWidth.map { max(0, $0) }
        self.minHeight = minHeight.map { max(0, $0) }
        if let radii = cornerRadii, radii.count == 4 {
            self.cornerRadii = radii
        } else {
            self.cornerRadii = Self.normalizeCornerRadii(cornerRadii?.map { Optional($0) }, fallback: cornerRadius)
        }
        self.layoutGeneration = layoutGeneration
        self.hasTranslucentGlass = hasTranslucentGlass
        self.cropX = cropX
        self.cropY = cropY
        self.cropW = cropW
        self.cropH = cropH
        self.dragRects = dragRects
        self.excludeRects = excludeRects
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let scale = try c.decode(Double.self, forKey: .scale)
        let decodedScale120 = try c.decodeIfPresent(UInt32.self, forKey: .scale120)
        let layer = try c.decode(Int32.self, forKey: .layer)
        let parentWID = try c.decodeIfPresent(UInt32.self, forKey: .parentWID) ?? 0
        let rawRole = try? c.decode(String.self, forKey: .windowRole)
        let rawIsPopup = try? c.decode(Bool.self, forKey: .isPopup)
        let resolvedRole = WireWindowRole.resolve(rawRole: rawRole, isPopup: rawIsPopup, layer: layer)
        let rawFallback = try? c.decode(UInt32.self, forKey: .cornerRadius)
        let fallbackRadius: Int32 = rawFallback.map { Int32(min($0, UInt32(Int32.max))) }
            ?? Self.defaultCornerRadius
        let parsedRadii = try? c.decode(LossyCornerRadii.self, forKey: .cornerRadii)
        let normalizedRadii = Self.normalizeCornerRadii(parsedRadii?.values, fallback: fallbackRadius)
        self.init(
            wid: try c.decode(UInt32.self, forKey: .wid),
            appPID: try c.decode(Int32.self, forKey: .appPID),
            appName: try c.decode(String.self, forKey: .appName),
            title: try c.decode(String.self, forKey: .title),
            x: try c.decode(Int32.self, forKey: .x),
            y: try c.decode(Int32.self, forKey: .y),
            w: try c.decode(Int32.self, forKey: .w),
            h: try c.decode(Int32.self, forKey: .h),
            scale: scale,
            scale120: decodedScale120,
            layer: layer,
            parentWID: parentWID,
            windowRole: resolvedRole,
            isFocused: try c.decodeIfPresent(Bool.self, forKey: .isFocused) ?? false,
            resizable: try c.decodeIfPresent(Bool.self, forKey: .resizable),
            minWidth: try c.decodeIfPresent(Int32.self, forKey: .minWidth),
            minHeight: try c.decodeIfPresent(Int32.self, forKey: .minHeight),
            cornerRadius: fallbackRadius,
            cornerRadii: normalizedRadii,
            layoutGeneration: (try? c.decode(UInt32.self, forKey: .layoutGeneration)) ?? 0,
            hasTranslucentGlass: (try? c.decode(Bool.self, forKey: .hasTranslucentGlass)) ?? true,
            cropX: try c.decodeIfPresent(UInt16.self, forKey: .cropX),
            cropY: try c.decodeIfPresent(UInt16.self, forKey: .cropY),
            cropW: try c.decodeIfPresent(UInt16.self, forKey: .cropW),
            cropH: try c.decodeIfPresent(UInt16.self, forKey: .cropH),
            dragRects: try c.decodeIfPresent([WireRect].self, forKey: .dragRects) ?? [],
            excludeRects: try c.decodeIfPresent([WireRect].self, forKey: .excludeRects) ?? []
        )
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(wid, forKey: .wid)
        try c.encode(appPID, forKey: .appPID)
        try c.encode(appName, forKey: .appName)
        try c.encode(title, forKey: .title)
        try c.encode(x, forKey: .x)
        try c.encode(y, forKey: .y)
        try c.encode(w, forKey: .w)
        try c.encode(h, forKey: .h)
        try c.encode(scale, forKey: .scale)
        try c.encode(scale120, forKey: .scale120)
        try c.encode(layer, forKey: .layer)
        try c.encode(parentWID, forKey: .parentWID)
        try c.encode(windowRole, forKey: .windowRole)
        try c.encode(isPopup, forKey: .isPopup)
        try c.encode(isFocused, forKey: .isFocused)
        try c.encodeIfPresent(resizable, forKey: .resizable)
        try c.encodeIfPresent(minWidth, forKey: .minWidth)
        try c.encodeIfPresent(minHeight, forKey: .minHeight)
        try c.encode(cornerRadius, forKey: .cornerRadius)
        try c.encode(cornerRadii, forKey: .cornerRadii)
        try c.encode(layoutGeneration, forKey: .layoutGeneration)
        try c.encode(hasTranslucentGlass, forKey: .hasTranslucentGlass)
        try c.encodeIfPresent(cropX, forKey: .cropX)
        try c.encodeIfPresent(cropY, forKey: .cropY)
        try c.encodeIfPresent(cropW, forKey: .cropW)
        try c.encodeIfPresent(cropH, forKey: .cropH)
        try c.encode(dragRects, forKey: .dragRects)
        try c.encode(excludeRects, forKey: .excludeRects)
    }

    public static func encodeListFrame(_ windows: [WindowDescriptor]) throws -> WireFrame {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        do {
            let data = try encoder.encode(windows)
            return WireFrame(type: .windowList, payload: data)
        } catch {
            throw SeamlessProtocolError.jsonError(error.localizedDescription)
        }
    }

    public static func decodeList(from payload: Data) throws -> [WindowDescriptor] {
        do {
            return try JSONDecoder().decode([WindowDescriptor].self, from: payload)
        } catch {
            throw SeamlessProtocolError.jsonError(error.localizedDescription)
        }
    }
}

// MARK: - Message 3: FRAME_READY (52 bytes LE)

public struct FrameReadyFlags: OptionSet, Sendable, Equatable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    /// Surface includes macOS drop shadow alpha fringe around window bounds.
    public static let hasShadow = FrameReadyFlags(rawValue: 1 << 0)
    /// Frame was captured via Path A-Lite single-pass backdrop lensing.
    public static let pathALite = FrameReadyFlags(rawValue: 1 << 1)
}

/// Fixed 52-byte little-endian binary payload (zero JSON on frame hot path).
///
/// Exact layout:
/// - `[0..4]`   `wid: u32`
/// - `[4..8]`   `seq: u32`
/// - `[8..12]`  `width: u32`
/// - `[12..16]` `height: u32`
/// - `[16..20]` `scale_120: u32`
/// - `[20..24]` `flags: u32` (`bit 0 = HAS_SHADOW`, `bit 1 = PATH_A_LITE`)
/// - `[24..40]` `iosurface_token: [u8; 16]`
/// - `[40..42]` `crop_x: u16`
/// - `[42..44]` `crop_y: u16`
/// - `[44..46]` `crop_w: u16`
/// - `[46..48]` `crop_h: u16`
/// - `[48..52]` `reserved: u32` (`0`)
public struct FrameReadyMessage: Equatable, Sendable {
    public var wid: UInt32
    public var seq: UInt32
    public var width: UInt32
    public var height: UInt32
    public var scale120: UInt32
    public var flags: FrameReadyFlags
    public var iosurfaceToken: [UInt8]
    public var cropX: UInt16
    public var cropY: UInt16
    public var cropW: UInt16
    public var cropH: UInt16
    public var reserved: UInt32

    public init(
        wid: UInt32,
        seq: UInt32,
        width: UInt32,
        height: UInt32,
        scale120: UInt32,
        flags: FrameReadyFlags,
        iosurfaceToken: [UInt8],
        cropX: UInt16 = 0,
        cropY: UInt16 = 0,
        cropW: UInt16 = 0,
        cropH: UInt16 = 0,
        reserved: UInt32 = 0
    ) {
        self.wid = wid
        self.seq = seq
        self.width = width
        self.height = height
        self.scale120 = scale120
        self.flags = flags
        if iosurfaceToken.count == SeamlessProtocol.tokenLength {
            self.iosurfaceToken = iosurfaceToken
        } else if iosurfaceToken.count > SeamlessProtocol.tokenLength {
            self.iosurfaceToken = Array(iosurfaceToken.prefix(SeamlessProtocol.tokenLength))
        } else {
            self.iosurfaceToken = iosurfaceToken + [UInt8](repeating: 0, count: SeamlessProtocol.tokenLength - iosurfaceToken.count)
        }
        self.cropX = cropX
        self.cropY = cropY
        self.cropW = cropW
        self.cropH = cropH
        self.reserved = reserved
    }

    public func encodePayload() -> Data {
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.frameReadyPayloadSize)
        out.appendLE(wid)
        out.appendLE(seq)
        out.appendLE(width)
        out.appendLE(height)
        out.appendLE(scale120)
        out.appendLE(flags.rawValue)
        out.append(contentsOf: iosurfaceToken)
        out.appendLE(cropX)
        out.appendLE(cropY)
        out.appendLE(cropW)
        out.appendLE(cropH)
        out.appendLE(reserved)
        return out
    }

    public func encodeFrame() -> WireFrame {
        WireFrame(type: .frameReady, payload: encodePayload())
    }

    public static func decode(from payload: Data) throws -> FrameReadyMessage {
        guard payload.count == SeamlessProtocol.frameReadyPayloadSize else {
            throw SeamlessProtocolError.invalidPayloadSize(
                expected: SeamlessProtocol.frameReadyPayloadSize,
                actual: payload.count
            )
        }
        let tokenStart = payload.startIndex + 24
        let tokenEnd = tokenStart + SeamlessProtocol.tokenLength
        return FrameReadyMessage(
            wid: payload.readUInt32LE(at: 0),
            seq: payload.readUInt32LE(at: 4),
            width: payload.readUInt32LE(at: 8),
            height: payload.readUInt32LE(at: 12),
            scale120: payload.readUInt32LE(at: 16),
            flags: FrameReadyFlags(rawValue: payload.readUInt32LE(at: 20)),
            iosurfaceToken: Array(payload[tokenStart..<tokenEnd]),
            cropX: payload.readUInt16LE(at: 40),
            cropY: payload.readUInt16LE(at: 42),
            cropW: payload.readUInt16LE(at: 44),
            cropH: payload.readUInt16LE(at: 46),
            reserved: payload.readUInt32LE(at: 48)
        )
    }
}

// MARK: - Message 4: FRAME_ACK (12 bytes LE)

public struct FrameAckMessage: Equatable, Sendable {
    public var wid: UInt32
    public var seq: UInt32
    public var status: UInt32

    public init(wid: UInt32, seq: UInt32, status: UInt32 = 0) {
        self.wid = wid
        self.seq = seq
        self.status = status
    }

    public func encodePayload() -> Data {
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.frameAckPayloadSize)
        out.appendLE(wid)
        out.appendLE(seq)
        out.appendLE(status)
        return out
    }

    public func encodeFrame() -> WireFrame {
        WireFrame(type: .frameAck, payload: encodePayload())
    }

    public static func decode(from payload: Data) throws -> FrameAckMessage {
        guard payload.count == SeamlessProtocol.frameAckPayloadSize else {
            throw SeamlessProtocolError.invalidPayloadSize(
                expected: SeamlessProtocol.frameAckPayloadSize,
                actual: payload.count
            )
        }
        return FrameAckMessage(
            wid: payload.readUInt32LE(at: 0),
            seq: payload.readUInt32LE(at: 4),
            status: payload.readUInt32LE(at: 8)
        )
    }
}

// MARK: - Message 5: INPUT_EVENT (32 bytes LE)

public enum InputEventKind: UInt16, Sendable, Equatable {
    case pointerMove = 1
    case pointerButton = 2
    case scroll = 3
    case key = 4
    case focus = 5
    case close = 6
    case resize = 7
    case raise = 8
}

public struct InputEventFlags: OptionSet, Sendable, Equatable {
    public let rawValue: UInt16

    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    public static let shift = InputEventFlags(rawValue: 1 << 0)
    public static let control = InputEventFlags(rawValue: 1 << 1)
    public static let option = InputEventFlags(rawValue: 1 << 2)
    public static let command = InputEventFlags(rawValue: 1 << 3)
    public static let capsLock = InputEventFlags(rawValue: 1 << 4)
    public static let numericPad = InputEventFlags(rawValue: 1 << 5)
    public static let function = InputEventFlags(rawValue: 1 << 6)
    /// When set on `PTR_MOVE` / `PTR_BTN` / `SCROLL`, `a`/`b` are normalized `[0..65535]`.
    public static let normalizedCoords = InputEventFlags(rawValue: 1 << 8)
    /// When set on `PTR_MOVE` / `PTR_BTN` / `SCROLL`, `a`/`b` are signed 24.8 fixed-point (`1/256` pt).
    public static let fixed24_8Coords = InputEventFlags(rawValue: 1 << 9)
}

public struct InputEventMessage: Equatable, Sendable {
    public var wid: UInt32
    public var kind: InputEventKind
    public var flags: InputEventFlags
    public var a: Int32
    public var b: Int32
    public var c: Int32
    public var d: Int32
    public var tsMs: UInt64

    public init(
        wid: UInt32,
        kind: InputEventKind,
        flags: InputEventFlags = [],
        a: Int32 = 0,
        b: Int32 = 0,
        c: Int32 = 0,
        d: Int32 = 0,
        tsMs: UInt64 = 0
    ) {
        self.wid = wid
        self.kind = kind
        self.flags = flags
        self.a = a
        self.b = b
        self.c = c
        self.d = d
        self.tsMs = tsMs
    }

    public func encodePayload() -> Data {
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.inputEventPayloadSize)
        out.appendLE(wid)
        out.appendLE(kind.rawValue)
        out.appendLE(flags.rawValue)
        out.appendLE(UInt32(bitPattern: a))
        out.appendLE(UInt32(bitPattern: b))
        out.appendLE(UInt32(bitPattern: c))
        out.appendLE(UInt32(bitPattern: d))
        out.appendLE(tsMs)
        return out
    }

    public func encodeFrame() -> WireFrame {
        WireFrame(type: .inputEvent, payload: encodePayload())
    }

    public static func decode(from payload: Data) throws -> InputEventMessage {
        guard payload.count == SeamlessProtocol.inputEventPayloadSize else {
            throw SeamlessProtocolError.invalidPayloadSize(
                expected: SeamlessProtocol.inputEventPayloadSize,
                actual: payload.count
            )
        }
        let rawKind = payload.readUInt16LE(at: 4)
        guard let kind = InputEventKind(rawValue: rawKind) else {
            throw SeamlessProtocolError.invalidFieldValue("unknown INPUT_EVENT kind \(rawKind)")
        }
        return InputEventMessage(
            wid: payload.readUInt32LE(at: 0),
            kind: kind,
            flags: InputEventFlags(rawValue: payload.readUInt16LE(at: 6)),
            a: Int32(bitPattern: payload.readUInt32LE(at: 8)),
            b: Int32(bitPattern: payload.readUInt32LE(at: 12)),
            c: Int32(bitPattern: payload.readUInt32LE(at: 16)),
            d: Int32(bitPattern: payload.readUInt32LE(at: 20)),
            tsMs: payload.readUInt64LE(at: 24)
        )
    }
}

// MARK: - Message 6: SET_WALLPAPER_BACKDROP (12-byte header + image bytes)

public enum WallpaperImageFormat: UInt8, Sendable, Equatable {
    case none = 0
    case png = 1
    case jpeg = 2
    case bgra = 3
}

public struct SetWallpaperBackdropMessage: Equatable, Sendable {
    public var enable: Bool
    public var format: WallpaperImageFormat
    public var reserved: UInt16
    public var width: UInt32
    public var height: UInt32
    public var imageBytes: Data

    public init(
        enable: Bool,
        format: WallpaperImageFormat = .none,
        reserved: UInt16 = 0,
        width: UInt32 = 0,
        height: UInt32 = 0,
        imageBytes: Data = Data()
    ) {
        self.enable = enable
        self.format = format
        self.reserved = reserved
        self.width = width
        self.height = height
        self.imageBytes = imageBytes
    }

    public func encodePayload() -> Data {
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.setWallpaperHeaderSize + imageBytes.count)
        out.append(enable ? 1 : 0)
        out.append(format.rawValue)
        out.appendLE(reserved)
        out.appendLE(width)
        out.appendLE(height)
        out.append(imageBytes)
        return out
    }

    public func encodeFrame() -> WireFrame {
        WireFrame(type: .setWallpaperBackdrop, payload: encodePayload())
    }

    /// Decodes a `SET_WALLPAPER_BACKDROP` frame, supporting both the canonical 12-byte
    /// binary header (`enable`, `format`, `reserved`, `width`, `height` + bytes) and raw
    /// PNG/JPEG payloads tagged via `header.flags` (`1 = PNG`, `2 = JPEG`).
    public static func decode(frame: WireFrame) throws -> SetWallpaperBackdropMessage {
        let flags = frame.header.flags
        if flags == 1 || flags == 2 {
            let payload = frame.payload
            if payload.isEmpty {
                return SetWallpaperBackdropMessage(enable: false, format: .none)
            }
            let isPNG = payload.count >= 8
                && payload[payload.startIndex] == 0x89
                && payload[payload.startIndex + 1] == 0x50
                && payload[payload.startIndex + 2] == 0x4E
                && payload[payload.startIndex + 3] == 0x47
            let isJPEG = payload.count >= 3
                && payload[payload.startIndex] == 0xFF
                && payload[payload.startIndex + 1] == 0xD8
                && payload[payload.startIndex + 2] == 0xFF
            if (flags == 1 && isPNG) || (flags == 2 && isJPEG) {
                return SetWallpaperBackdropMessage(
                    enable: true,
                    format: flags == 1 ? .png : .jpeg,
                    reserved: 0,
                    width: 0,
                    height: 0,
                    imageBytes: payload
                )
            }
        }
        return try decode(from: frame.payload)
    }

    public static func decode(from payload: Data) throws -> SetWallpaperBackdropMessage {
        guard payload.count >= SeamlessProtocol.setWallpaperHeaderSize else {
            throw SeamlessProtocolError.truncated(
                expected: SeamlessProtocol.setWallpaperHeaderSize,
                actual: payload.count
            )
        }
        let enableByte = payload[payload.startIndex]
        let formatByte = payload[payload.startIndex + 1]
        guard let format = WallpaperImageFormat(rawValue: formatByte) else {
            throw SeamlessProtocolError.invalidFieldValue("unknown wallpaper format \(formatByte)")
        }
        let reserved = payload.readUInt16LE(at: 2)
        let width = payload.readUInt32LE(at: 4)
        let height = payload.readUInt32LE(at: 8)
        let imageStart = payload.startIndex + SeamlessProtocol.setWallpaperHeaderSize
        let bytes = Data(payload[imageStart..<payload.endIndex])
        return SetWallpaperBackdropMessage(
            enable: enableByte != 0,
            format: format,
            reserved: reserved,
            width: width,
            height: height,
            imageBytes: bytes
        )
    }
}

// MARK: - Message 7: WINDOW_POS_SYNC (16 bytes LE)

public struct WindowPosSyncMessage: Equatable, Sendable {
    public var wid: UInt32
    public var screenX: Int32
    public var screenY: Int32
    public var flags: UInt32

    public init(wid: UInt32, screenX: Int32, screenY: Int32, flags: UInt32 = 0) {
        self.wid = wid
        self.screenX = screenX
        self.screenY = screenY
        self.flags = flags
    }

    public func encodePayload() -> Data {
        var out = Data()
        out.reserveCapacity(SeamlessProtocol.windowPosSyncPayloadSize)
        out.appendLE(wid)
        out.appendLE(UInt32(bitPattern: screenX))
        out.appendLE(UInt32(bitPattern: screenY))
        out.appendLE(flags)
        return out
    }

    public func encodeFrame() -> WireFrame {
        WireFrame(type: .windowPosSync, payload: encodePayload())
    }

    public static func decode(from payload: Data) throws -> WindowPosSyncMessage {
        guard payload.count == SeamlessProtocol.windowPosSyncPayloadSize else {
            throw SeamlessProtocolError.invalidPayloadSize(
                expected: SeamlessProtocol.windowPosSyncPayloadSize,
                actual: payload.count
            )
        }
        return WindowPosSyncMessage(
            wid: payload.readUInt32LE(at: 0),
            screenX: Int32(bitPattern: payload.readUInt32LE(at: 4)),
            screenY: Int32(bitPattern: payload.readUInt32LE(at: 8)),
            flags: payload.readUInt32LE(at: 12)
        )
    }
}

// MARK: - Unaligned-safe Little-Endian Data Helpers

extension Data {
    mutating func appendLE(_ value: UInt16) {
        append(UInt8(truncatingIfNeeded: value))
        append(UInt8(truncatingIfNeeded: value >> 8))
    }

    mutating func appendLE(_ value: UInt32) {
        append(UInt8(truncatingIfNeeded: value))
        append(UInt8(truncatingIfNeeded: value >> 8))
        append(UInt8(truncatingIfNeeded: value >> 16))
        append(UInt8(truncatingIfNeeded: value >> 24))
    }

    mutating func appendLE(_ value: UInt64) {
        appendLE(UInt32(truncatingIfNeeded: value))
        appendLE(UInt32(truncatingIfNeeded: value >> 32))
    }

    func readUInt16LE(at offset: Int) -> UInt16 {
        let i = startIndex + offset
        return UInt16(self[i]) | (UInt16(self[i + 1]) << 8)
    }

    func readUInt32LE(at offset: Int) -> UInt32 {
        let i = startIndex + offset
        let b0 = UInt32(self[i])
        let b1 = UInt32(self[i + 1]) << 8
        let b2 = UInt32(self[i + 2]) << 16
        let b3 = UInt32(self[i + 3]) << 24
        return b0 | b1 | b2 | b3
    }

    func readUInt64LE(at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32LE(at: offset))
        let hi = UInt64(readUInt32LE(at: offset + 4))
        return lo | (hi << 32)
    }
}
