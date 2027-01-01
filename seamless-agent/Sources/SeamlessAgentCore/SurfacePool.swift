import CoreVideo
import Darwin
import Foundation
import IOSurface
import Metal
import os

/// Monotonic millisecond clock immune to wall-clock adjustments, NTP steps, and VM fork jumps.
public enum MonotonicClock {
    public static func nowMs() -> UInt64 {
        clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1_000_000
    }
}

/// Key used by `KidoVirtioMetal` (`KidoVirtioMTLTransport.m`) to publish the 128-bit host VkImage token.
public enum KidoVirtioMetalToken {
    public static let surfaceKey: CFString = "KidoVirtioMetalToken" as CFString

    /// Reads the exact 16-byte `KidoVirtioMetalToken` stored as `CFData` on `surface`.
    public static func copyToken(from surface: IOSurfaceRef) -> [UInt8]? {
        guard let value = IOSurfaceCopyValue(surface, surfaceKey) else {
            return nil
        }
        guard CFGetTypeID(value) == CFDataGetTypeID() else {
            return nil
        }
        let cfData = unsafeBitCast(value, to: CFData.self)
        guard CFDataGetLength(cfData) == SeamlessProtocol.tokenLength else {
            return nil
        }
        var bytes = [UInt8](repeating: 0, count: SeamlessProtocol.tokenLength)
        CFDataGetBytes(cfData, CFRangeMake(0, SeamlessProtocol.tokenLength), &bytes)
        return bytes
    }

    /// Writes a 16-byte token onto an `IOSurfaceRef` using the exact `CFData` convention.
    public static func storeToken(_ token: [UInt8], on surface: IOSurfaceRef) -> Bool {
        guard token.count == SeamlessProtocol.tokenLength else { return false }
        let data = token.withUnsafeBytes { ptr -> CFData? in
            guard let base = ptr.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            return CFDataCreate(kCFAllocatorDefault, base, SeamlessProtocol.tokenLength)
        }
        guard let data else { return false }
        IOSurfaceSetValue(surface, surfaceKey, data)
        return true
    }

    /// Generates a deterministic 16-byte local token for explicit `--tcp-shm-test` / unit-test mode.
    public static func fallbackToken(wid: UInt32, slotIndex: Int, surfaceID: UInt32, generation: UInt32) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: SeamlessProtocol.tokenLength)
        // ASCII tag "KLOC" in bytes 0..3 distinguishes local test tokens from CSPRNG host tokens.
        out[0] = 0x4B
        out[1] = 0x4C
        out[2] = 0x4F
        out[3] = 0x43
        writeLE32(wid, into: &out, offset: 4)
        writeLE32(surfaceID, into: &out, offset: 8)
        let packed = (UInt32(slotIndex & 0xFF) << 24) | (generation & 0x00FF_FFFF)
        writeLE32(packed, into: &out, offset: 12)
        return out
    }

    private static func writeLE32(_ value: UInt32, into out: inout [UInt8], offset: Int) {
        out[offset] = UInt8(truncatingIfNeeded: value)
        out[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
        out[offset + 2] = UInt8(truncatingIfNeeded: value >> 16)
        out[offset + 3] = UInt8(truncatingIfNeeded: value >> 24)
    }
}

/// Abstract backing storage for a capture pool slot so double-buffering logic can be unit tested
/// both with real Metal/`IOSurface` allocations and lightweight mock backings.
public protocol SurfaceSlotBacking: AnyObject, Sendable {
    var width: Int { get }
    var height: Int { get }
    var bytesPerRow: Int { get }
    var token: [UInt8] { get }
    var isKidoZeroCopy: Bool { get }
}

public protocol SurfaceSlotBackingFactory: Sendable {
    func allocate(wid: UInt32, slotIndex: Int, generation: UInt32, width: Int, height: Int) throws -> any SurfaceSlotBacking
}

public enum SurfacePoolError: Error, Equatable, CustomStringConvertible {
    case metalUnavailable
    case invalidDimensions(width: Int, height: Int)
    case iosurfaceCreationFailed(width: Int, height: Int)
    case textureCreationFailed(width: Int, height: Int)
    case missingKidoVirtioMetalToken
    case commandEncodingFailed

    public var description: String {
        switch self {
        case .metalUnavailable:
            return "no Metal device or command queue available"
        case .invalidDimensions(let w, let h):
            return "invalid surface dimensions \(w)x\(h)"
        case .iosurfaceCreationFailed(let w, let h):
            return "IOSurfaceCreate failed for \(w)x\(h)"
        case .textureCreationFailed(let w, let h):
            return "MTLDevice.makeTexture(iosurface:) failed for \(w)x\(h)"
        case .missingKidoVirtioMetalToken:
            return "KidoVirtioMetalToken missing on IOSurface (enable --tcp-shm-test for local fallback)"
        case .commandEncodingFailed:
            return "MTLCommandBuffer / MTLBlitCommandEncoder creation failed"
        }
    }
}

/// Real `IOSurface` + `MTLTexture` backing exported via `KidoVirtioMetalToken`.
public final class MetalIOSurfaceBacking: SurfaceSlotBacking, @unchecked Sendable {
    public let width: Int
    public let height: Int
    public let bytesPerRow: Int
    public let surface: IOSurfaceRef
    public let texture: MTLTexture
    public let token: [UInt8]
    public let isKidoZeroCopy: Bool

    public init(
        device: MTLDevice,
        wid: UInt32,
        slotIndex: Int,
        generation: UInt32,
        width: Int,
        height: Int,
        allowFallbackToken: Bool = false
    ) throws {
        guard width > 0, height > 0,
              width <= SeamlessProtocol.maxSurfaceDimension,
              height <= SeamlessProtocol.maxSurfaceDimension else {
            throw SurfacePoolError.invalidDimensions(width: width, height: height)
        }
        let bytesPerElement = 4
        let (rawRowBytes, rowOverflow) = width.multipliedReportingOverflow(by: bytesPerElement)
        guard !rowOverflow else {
            throw SurfacePoolError.invalidDimensions(width: width, height: height)
        }
        let alignedRowBytes = (rawRowBytes + 255) & ~255
        let (allocSize, allocOverflow) = alignedRowBytes.multipliedReportingOverflow(by: height)
        guard !allocOverflow, allocSize > 0 else {
            throw SurfacePoolError.invalidDimensions(width: width, height: height)
        }

        let props: [CFString: Any] = [
            kIOSurfaceWidth: width,
            kIOSurfaceHeight: height,
            kIOSurfaceBytesPerElement: bytesPerElement,
            kIOSurfaceBytesPerRow: alignedRowBytes,
            kIOSurfaceAllocSize: allocSize,
            kIOSurfacePixelFormat: kCVPixelFormatType_32BGRA,
        ]
        guard let createdSurface = IOSurfaceCreate(props as CFDictionary) else {
            throw SurfacePoolError.iosurfaceCreationFailed(width: width, height: height)
        }

        let desc = MTLTextureDescriptor.texture2DDescriptor(
            pixelFormat: .bgra8Unorm,
            width: width,
            height: height,
            mipmapped: false
        )
        desc.storageMode = .shared
        desc.usage = [.shaderRead, .renderTarget]

        guard let createdTexture = device.makeTexture(descriptor: desc, iosurface: createdSurface, plane: 0) else {
            throw SurfacePoolError.textureCreationFailed(width: width, height: height)
        }

        self.width = width
        self.height = height
        self.bytesPerRow = alignedRowBytes
        self.surface = createdSurface
        self.texture = createdTexture

        if let kidoToken = KidoVirtioMetalToken.copyToken(from: createdSurface) {
            self.token = kidoToken
            self.isKidoZeroCopy = true
        } else if allowFallbackToken {
            self.token = KidoVirtioMetalToken.fallbackToken(
                wid: wid,
                slotIndex: slotIndex,
                surfaceID: IOSurfaceGetID(createdSurface),
                generation: generation
            )
            self.isKidoZeroCopy = false
        } else {
            throw SurfacePoolError.missingKidoVirtioMetalToken
        }
    }
}

public final class MetalIOSurfaceBackingFactory: SurfaceSlotBackingFactory, @unchecked Sendable {
    public let device: MTLDevice
    public let allowFallbackToken: Bool

    public init(device: MTLDevice, allowFallbackToken: Bool = false) {
        self.device = device
        self.allowFallbackToken = allowFallbackToken
    }

    public func allocate(
        wid: UInt32,
        slotIndex: Int,
        generation: UInt32,
        width: Int,
        height: Int
    ) throws -> any SurfaceSlotBacking {
        try MetalIOSurfaceBacking(
            device: device,
            wid: wid,
            slotIndex: slotIndex,
            generation: generation,
            width: width,
            height: height,
            allowFallbackToken: allowFallbackToken
        )
    }
}

/// Single-command `MTLBlitCommandEncoder` copier from ScreenCaptureKit `CVPixelBuffer` to a
/// `MetalIOSurfaceBacking`.
public final class MetalFrameBlitter: @unchecked Sendable {
    public let device: MTLDevice
    public let commandQueue: MTLCommandQueue

    public init(device: MTLDevice? = MTLCreateSystemDefaultDevice()) throws {
        guard let dev = device, let queue = dev.makeCommandQueue() else {
            throw SurfacePoolError.metalUnavailable
        }
        self.device = dev
        self.commandQueue = queue
    }

    /// Blits `pixelBuffer` into `destination.texture` using one `MTLBlitCommandEncoder` copy command.
    /// Waits for completion so `KidoVirtioMetal` has committed the GPU write before `FRAME_READY`
    /// is sent over vsock and ScreenCaptureKit's source pool surface is released immediately.
    public func blit(pixelBuffer: CVPixelBuffer, into destination: MetalIOSurfaceBacking) throws {
        let srcW = CVPixelBufferGetWidth(pixelBuffer)
        let srcH = CVPixelBufferGetHeight(pixelBuffer)
        let copyW = min(srcW, destination.width)
        let copyH = min(srcH, destination.height)
        guard copyW > 0, copyH > 0 else {
            throw SurfacePoolError.invalidDimensions(width: copyW, height: copyH)
        }

        if let unmanagedSurface = CVPixelBufferGetIOSurface(pixelBuffer) {
            let srcSurface = unmanagedSurface.takeUnretainedValue()
            let srcDesc = MTLTextureDescriptor.texture2DDescriptor(
                pixelFormat: .bgra8Unorm,
                width: srcW,
                height: srcH,
                mipmapped: false
            )
            srcDesc.storageMode = .shared
            srcDesc.usage = [.shaderRead]

            if let srcTexture = device.makeTexture(descriptor: srcDesc, iosurface: srcSurface, plane: 0) {
                try blitTexture(srcTexture, width: copyW, height: copyH, into: destination.texture)
                return
            }
        }

        // Fallback for non-IOSurface CVPixelBuffers (for example synthetic CPU test frames).
        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(pixelBuffer) else {
            throw SurfacePoolError.commandEncodingFailed
        }
        let bpr = CVPixelBufferGetBytesPerRow(pixelBuffer)
        let region = MTLRegionMake2D(0, 0, copyW, copyH)
        destination.texture.replace(region: region, mipmapLevel: 0, withBytes: base, bytesPerRow: bpr)
    }

    public func blitTexture(_ source: MTLTexture, width: Int, height: Int, into destination: MTLTexture) throws {
        guard let cmdBuf = commandQueue.makeCommandBuffer(),
              let blit = cmdBuf.makeBlitCommandEncoder() else {
            throw SurfacePoolError.commandEncodingFailed
        }
        blit.copy(
            from: source,
            sourceSlice: 0,
            sourceLevel: 0,
            sourceOrigin: MTLOrigin(x: 0, y: 0, z: 0),
            sourceSize: MTLSize(width: width, height: height, depth: 1),
            to: destination,
            destinationSlice: 0,
            destinationLevel: 0,
            destinationOrigin: MTLOrigin(x: 0, y: 0, z: 0)
        )
        blit.endEncoding()
        cmdBuf.commit()
        cmdBuf.waitUntilCompleted()
        if cmdBuf.status == .error {
            throw SurfacePoolError.commandEncodingFailed
        }
    }
}

/// Slot acquisition result returned by `DoubleBufferedSurfacePool`.
public struct AcquiredSurfaceSlot: Sendable {
    public let slotIndex: Int
    public let seq: UInt32
    public let backing: any SurfaceSlotBacking
}

public struct SurfacePoolStats: Equatable, Sendable {
    public var framesSubmitted: UInt64 = 0
    public var framesDroppedBackpressure: UInt64 = 0
    public var framesAcked: UInt64 = 0
    public var reallocations: UInt64 = 0
}

/// Double-buffered per-window surface pool strictly paced by host `FRAME_ACK` ownership.
///
/// Never overwrites an un-acknowledged slot, keeps resized/restarted in-flight backings alive
/// until the host acknowledges their sequence number (or the session resets), and enforces an
/// admission cap across active + retired backings so rapid un-ACKed resizes apply backpressure
/// rather than growing memory unboundedly or dropping issued backings.
public final class DoubleBufferedSurfacePool: @unchecked Sendable {
    public static let slotCount = 2
    public static let defaultMaxTotalBackings = 6

    private enum SlotState {
        case free
        case inFlight(seq: UInt32, submittedAtMonotonicMs: UInt64)
    }

    private struct SlotEntry {
        var backing: any SurfaceSlotBacking
        var state: SlotState
    }

    private struct RetiredEntry {
        var seq: UInt32
        var backing: any SurfaceSlotBacking
    }

    private struct State {
        var width: Int = 0
        var height: Int = 0
        var generation: UInt32 = 0
        var nextSeq: UInt32 = 0
        var nextSlotCursor: Int = 0
        var slots: [SlotEntry] = []
        var retired: [RetiredEntry] = []
        var stats = SurfacePoolStats()
    }

    public let wid: UInt32
    public let maxTotalBackings: Int
    private let factory: any SurfaceSlotBackingFactory
    private let lock = OSAllocatedUnfairLock(initialState: State())

    public init(
        wid: UInt32,
        factory: any SurfaceSlotBackingFactory,
        maxTotalBackings: Int = DoubleBufferedSurfacePool.defaultMaxTotalBackings
    ) {
        self.wid = wid
        self.factory = factory
        self.maxTotalBackings = max(Self.slotCount, maxTotalBackings)
    }

    public var lastAllocatedSeq: UInt32 {
        lock.withLock { $0.nextSeq }
    }

    public var totalLiveBackings: Int {
        lock.withLock { $0.slots.count + $0.retired.count }
    }

    public var stats: SurfacePoolStats {
        lock.withLock { $0.stats }
    }

    public var inFlightCount: Int {
        lock.withLock { state in
            state.slots.reduce(0) { count, entry in
                if case .inFlight = entry.state { return count + 1 }
                return count
            }
        }
    }

    public var retiredCount: Int {
        lock.withLock { $0.retired.count }
    }

    /// Acquires a writable slot for `(width, height)`, reallocating the pair on size change.
    /// Returns `nil` when both slots are still un-acknowledged by the host (strict backpressure).
    public func acquireSlot(
        width: Int,
        height: Int,
        nowMs: UInt64 = MonotonicClock.nowMs()
    ) throws -> AcquiredSurfaceSlot? {
        guard width > 0, height > 0 else {
            throw SurfacePoolError.invalidDimensions(width: width, height: height)
        }

        enum AllocDecision {
            case reuse
            case backpressure
            case allocate(generation: UInt32)
        }
        let allocDecision: AllocDecision = lock.withLock { state in
            if state.slots.count == Self.slotCount && state.width == width && state.height == height {
                return .reuse
            }
            let activeInFlight = state.slots.reduce(0) { acc, entry in
                if case .inFlight = entry.state { return acc + 1 }
                return acc
            }
            let projectedTotal = state.retired.count + activeInFlight + Self.slotCount
            if projectedTotal > maxTotalBackings {
                state.stats.framesDroppedBackpressure += 1
                return .backpressure
            }
            return .allocate(generation: state.generation &+ 1)
        }

        let newlyAllocated: (backings: [any SurfaceSlotBacking], generation: UInt32)?
        switch allocDecision {
        case .backpressure:
            return nil
        case .reuse:
            newlyAllocated = nil
        case .allocate(let gen):
            var created: [any SurfaceSlotBacking] = []
            created.reserveCapacity(Self.slotCount)
            for idx in 0..<Self.slotCount {
                created.append(try factory.allocate(
                    wid: wid,
                    slotIndex: idx,
                    generation: gen,
                    width: width,
                    height: height
                ))
            }
            newlyAllocated = (created, gen)
        }

        return lock.withLock { state in
            if let created = newlyAllocated,
               (state.slots.count != Self.slotCount || state.width != width || state.height != height) {
                let activeInFlight = state.slots.reduce(0) { acc, entry in
                    if case .inFlight = entry.state { return acc + 1 }
                    return acc
                }
                if state.retired.count + activeInFlight + Self.slotCount > maxTotalBackings {
                    state.stats.framesDroppedBackpressure += 1
                    return nil
                }
                for old in state.slots {
                    if case .inFlight(let seq, _) = old.state {
                        state.retired.append(RetiredEntry(seq: seq, backing: old.backing))
                    }
                }
                state.slots = created.backings.map { SlotEntry(backing: $0, state: .free) }
                state.width = width
                state.height = height
                state.generation = created.generation
                state.nextSlotCursor = 0
                state.stats.reallocations += 1
            }

            // Round-robin search for a free slot so both slots rotate evenly.
            for offset in 0..<state.slots.count {
                let idx = (state.nextSlotCursor + offset) % state.slots.count
                if case .free = state.slots[idx].state {
                    let seq = nextNonZeroSeq(&state.nextSeq)
                    state.slots[idx].state = .inFlight(seq: seq, submittedAtMonotonicMs: nowMs)
                    state.nextSlotCursor = (idx + 1) % state.slots.count
                    state.stats.framesSubmitted += 1
                    return AcquiredSurfaceSlot(
                        slotIndex: idx,
                        seq: seq,
                        backing: state.slots[idx].backing
                    )
                }
            }

            // Both slots are still owned by the host; caller retains latest frame for ACK replay.
            state.stats.framesDroppedBackpressure += 1
            return nil
        }
    }

    /// Releases a slot if encoding/blitting failed before `FRAME_READY` was sent.
    public func cancelSlot(slotIndex: Int, seq: UInt32) {
        lock.withLock { state in
            guard slotIndex >= 0, slotIndex < state.slots.count else { return }
            if case .inFlight(let activeSeq, _) = state.slots[slotIndex].state, activeSeq == seq {
                state.slots[slotIndex].state = .free
            }
        }
    }

    /// Marks slots up through `ackSeq` as acknowledged by the host and ready for reuse.
    @discardableResult
    public func acknowledge(seq ackSeq: UInt32) -> Int {
        lock.withLock { state in
            var freed = 0
            for idx in 0..<state.slots.count {
                if case .inFlight(let slotSeq, _) = state.slots[idx].state,
                   Self.isSequenceAcked(slotSeq: slotSeq, ackSeq: ackSeq) {
                    state.slots[idx].state = .free
                    freed += 1
                }
            }
            state.retired.removeAll { Self.isSequenceAcked(slotSeq: $0.seq, ackSeq: ackSeq) }
            if freed > 0 {
                state.stats.framesAcked += UInt64(freed)
            }
            return freed
        }
    }

    /// Moves active in-flight slots into `retired` without resetting `nextSeq` or freeing
    /// un-ACKed host-owned backings (used when a capture stream stops or is replaced mid-session).
    public func retireActiveSlots() {
        lock.withLock { state in
            for old in state.slots {
                if case .inFlight(let seq, _) = old.state {
                    state.retired.append(RetiredEntry(seq: seq, backing: old.backing))
                }
            }
            state.slots.removeAll()
            state.width = 0
            state.height = 0
            state.nextSlotCursor = 0
        }
    }

    /// Releases all active and retired surface references (strictly on session teardown).
    public func reset() {
        lock.withLock { state in
            state.slots.removeAll()
            state.retired.removeAll()
            state.width = 0
            state.height = 0
            state.nextSlotCursor = 0
            state.nextSeq = 0
        }
    }

    private func nextNonZeroSeq(_ counter: inout UInt32) -> UInt32 {
        counter &+= 1
        if counter == 0 { counter = 1 }
        return counter
    }

    private static func isSequenceAcked(slotSeq: UInt32, ackSeq: UInt32) -> Bool {
        Int32(bitPattern: ackSeq &- slotSeq) >= 0
    }
}
