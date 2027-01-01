import SeamlessAgentCore
import CoreGraphics
import CoreVideo
import Darwin
import Foundation
import ImageIO
import IOSurface
import Metal
import Testing

private final class MockSurfaceBacking: SurfaceSlotBacking, @unchecked Sendable {
    let width: Int
    let height: Int
    let bytesPerRow: Int
    let token: [UInt8]
    let isKidoZeroCopy: Bool = true
    let slotIndex: Int
    let generation: UInt32

    init(wid: UInt32, slotIndex: Int, generation: UInt32, width: Int, height: Int) {
        self.width = width
        self.height = height
        self.bytesPerRow = width * 4
        self.slotIndex = slotIndex
        self.generation = generation
        self.token = KidoVirtioMetalToken.fallbackToken(
            wid: wid,
            slotIndex: slotIndex,
            surfaceID: UInt32(slotIndex + 100),
            generation: generation
        )
    }
}

private final class MockSurfaceFactory: SurfaceSlotBackingFactory, @unchecked Sendable {
    func allocate(
        wid: UInt32,
        slotIndex: Int,
        generation: UInt32,
        width: Int,
        height: Int
    ) throws -> any SurfaceSlotBacking {
        MockSurfaceBacking(wid: wid, slotIndex: slotIndex, generation: generation, width: width, height: height)
    }
}

@Suite("Seamless Mode Guest Agent")
struct SeamlessAgentTests {

    // MARK: - 1. 12-byte Frame Header & Byte-Split Protocol Roundtrip

    @Test("12-byte little-endian frame header encoding and validation")
    func frameHeaderLittleEndianEncodingAndValidation() throws {
        let header = FrameHeader(type: .frameReady, flags: 0x00A5, payloadLen: 52)
        let bytes = header.encode()
        #expect(bytes.count == 12)
        // 0x4B434F48 ("KCOH") in little-endian: [0x48, 0x4F, 0x43, 0x4B]
        #expect(Array(bytes[0..<4]) == [0x48, 0x4F, 0x43, 0x4B])
        #expect(Array(bytes[4..<6]) == [0x03, 0x00])
        #expect(Array(bytes[6..<8]) == [0xA5, 0x00])
        #expect(Array(bytes[8..<12]) == [0x34, 0x00, 0x00, 0x00])

        let decoded = try FrameHeader.decode(from: bytes)
        #expect(decoded == header)

        var badMagic = bytes
        badMagic[0] = 0x00
        #expect(throws: SeamlessProtocolError.invalidMagic(0x4B43_4F00)) {
            try FrameHeader.decode(from: badMagic)
        }

        let oversized = FrameHeader(
            type: .setWallpaperBackdrop,
            payloadLen: UInt32(SeamlessProtocol.maxPayloadLength + 1)
        ).encode()
        #expect(throws: SeamlessProtocolError.payloadTooLarge(UInt32(SeamlessProtocol.maxPayloadLength + 1))) {
            try FrameHeader.decode(from: oversized)
        }

        #expect(throws: SeamlessProtocolError.truncated(expected: 12, actual: 5)) {
            try FrameHeader.decode(from: Data([0x48, 0x4F, 0x43, 0x4B, 0x01]))
        }
    }

    @Test("HELLO and WINDOW_LIST JSON wire schema roundtrip")
    func helloAndWindowListJsonSchemaRoundtrip() throws {
        let hello = HelloMessage(
            version: 1,
            vmID: "guest-vm-01",
            scale: 2.0,
            supportsPathALite: true
        )
        let helloFrame = try hello.encodeFrame()
        #expect(helloFrame.header.msgType == SeamlessMessageType.hello.rawValue)

        let rawHelloObj = try JSONSerialization.jsonObject(with: helloFrame.payload) as? [String: Any]
        #expect(rawHelloObj?["version"] as? Int == 1)
        #expect(rawHelloObj?["vm_id"] as? String == "guest-vm-01")
        #expect(rawHelloObj?["scale"] as? Double == 2.0)
        #expect(rawHelloObj?["supports_path_a_lite"] as? Bool == true)
        #expect(try HelloMessage.decode(from: helloFrame.payload) == hello)

        let win = WindowDescriptor(
            wid: 42,
            appPID: 1234,
            appName: "Finder",
            title: "Documents",
            x: 120,
            y: 80,
            w: 960,
            h: 640,
            scale: 2.0,
            layer: 0,
            parentWID: 0,
            isPopup: false,
            isFocused: true,
            cornerRadius: 26,
            dragRects: [WireRect(x: 0, y: 0, w: 960, h: 52)],
            excludeRects: [WireRect(x: 14, y: 14, w: 12, h: 12), WireRect(x: 200, y: 10, w: 32, h: 28)]
        )
        let popup = WindowDescriptor(
            wid: 99,
            appPID: 1234,
            appName: "Finder",
            title: "",
            x: 300,
            y: 120,
            w: 220,
            h: 180,
            scale: 2.0,
            layer: 101,
            parentWID: 42,
            isPopup: true,
            isFocused: false,
            cornerRadius: 10,
            dragRects: [],
            excludeRects: []
        )
        let listFrame = try WindowDescriptor.encodeListFrame([win, popup])
        #expect(listFrame.header.msgType == SeamlessMessageType.windowList.rawValue)

        let rawList = try JSONSerialization.jsonObject(with: listFrame.payload) as? [[String: Any]]
        #expect(rawList?.count == 2)
        #expect(rawList?[0]["app_pid"] as? Int == 1234)
        #expect(rawList?[0]["scale_120"] as? Int == 240)
        #expect(rawList?[0]["corner_radius"] as? Int == 26)
        #expect(rawList?[1]["parent_wid"] as? Int == 42)
        #expect(rawList?[1]["is_popup"] as? Bool == true)

        let decodedList = try WindowDescriptor.decodeList(from: listFrame.payload)
        #expect(decodedList == [win, popup])
        #expect(rawList?[0]["window_role"] as? String == "toplevel")
        #expect(rawList?[0]["corner_radii"] as? [Int] == [26, 26, 26, 26])
        #expect(rawList?[1]["window_role"] as? String == "popup_subsurface")
        #expect(rawList?[1]["corner_radii"] as? [Int] == [10, 10, 10, 10])
    }

    @Test("WindowDescriptor shared golden JSON vector matches host decode parity")
    func windowDescriptorSharedGoldenJsonVectorParity() throws {
        // Canonical cross-language golden JSON vector covering full [tl,tr,br,bl] radii,
        // partial-array padding, overflow/negative clamping, dialog role alias, layer-101
        // inference, explicit is_popup:false override, and non-array corner_radii fallback.
        let goldenJSON = Data("""
        [
          {"wid":10,"app_pid":500,"app_name":"Finder","title":"Home","x":16,"y":44,"w":920,"h":600,"scale":2.0,"layer":0,"window_role":"toplevel","corner_radii":[20,20,16,16],"layout_generation":42,"has_translucent_glass":true},
          {"wid":11,"app_pid":500,"app_name":"Finder","title":"Save","x":120,"y":90,"w":440,"h":300,"scale":2.0,"layer":0,"parent_wid":10,"window_role":"dialog","corner_radius":10,"corner_radii":[18,14],"has_translucent_glass":false},
          {"wid":12,"app_pid":500,"app_name":"Finder","title":"","x":200,"y":120,"w":180,"h":200,"scale":2.0,"layer":101,"parent_wid":10,"corner_radii":[70000,-4,"bad",8]},
          {"wid":13,"app_pid":500,"app_name":"Finder","title":"Panel","x":300,"y":120,"w":300,"h":240,"scale":2.0,"layer":101,"window_role":123,"is_popup":false,"corner_radii":{"tl":99},"layout_generation":-5}
        ]
        """.utf8)

        let decoded = try WindowDescriptor.decodeList(from: goldenJSON)
        #expect(decoded.count == 4)

        // 0: explicit toplevel + full per-corner radii + u32 layout_generation.
        #expect(decoded[0].windowRole == .toplevel)
        #expect(!decoded[0].isPopup)
        #expect(decoded[0].cornerRadii == [20, 20, 16, 16])
        #expect(decoded[0].cornerRadius == 20)
        #expect(decoded[0].layoutGeneration == 42)
        #expect(decoded[0].hasTranslucentGlass)

        // 1: dialog alias -> modal_child, partial [18, 14] padded with corner_radius 10.
        #expect(decoded[1].windowRole == .modalChild)
        #expect(!decoded[1].isPopup)
        #expect(decoded[1].parentWID == 10)
        #expect(decoded[1].cornerRadii == [18, 14, 10, 10])
        #expect(decoded[1].cornerRadius == 18)
        #expect(!decoded[1].hasTranslucentGlass)

        // 2: layer 101 inferred popup, 70000 clamped to 65535, -4 and "bad" -> default 12.
        #expect(decoded[2].windowRole == .popupSubsurface)
        #expect(decoded[2].isPopup)
        #expect(decoded[2].cornerRadii == [65535, 12, 12, 8])
        #expect(decoded[2].cornerRadius == 65535)

        // 3: malformed window_role/layout_generation degrade safely; explicit is_popup:false overrides layer 101.
        #expect(decoded[3].windowRole == .toplevel)
        #expect(!decoded[3].isPopup)
        #expect(decoded[3].cornerRadii == [12, 12, 12, 12])
        #expect(decoded[3].cornerRadius == 12)
        #expect(decoded[3].layoutGeneration == 0)
        #expect(decoded[3].hasTranslucentGlass)

        // Programmatic init role derivation matches WireWindowRole.resolve (layer 101 without isPopup -> popup; parentWID != 0 without modalChild -> toplevel).
        let inferredPopup = WindowDescriptor(wid: 20, appPID: 1, appName: "A", title: "", x: 0, y: 0, w: 10, h: 10, scale: 1.0, layer: 101)
        #expect(inferredPopup.windowRole == .popupSubsurface)
        let toplevelWithParent = WindowDescriptor(wid: 21, appPID: 1, appName: "A", title: "", x: 0, y: 0, w: 10, h: 10, scale: 1.0, layer: 0, parentWID: 10)
        #expect(toplevelWithParent.windowRole == .toplevel)

        // Re-encoding emits canonical wire schema and round-trips identically.
        let reencoded = try WindowDescriptor.encodeListFrame(decoded)
        let reparsed = try WindowDescriptor.decodeList(from: reencoded.payload)
        #expect(reparsed == decoded)
    }

    @Test("Incremental stream decoder handles 1-byte chunking across all message types")
    func streamDecoderHandlesSingleByteChunking() throws {
        let token: [UInt8] = Array(0..<16)
        let frames: [WireFrame] = [
            try HelloMessage(vmID: "vm-a", scale: 2.0, supportsPathALite: false).encodeFrame(),
            FrameReadyMessage(
                wid: 10,
                seq: 1,
                width: 1280,
                height: 800,
                scale120: 240,
                flags: [],
                iosurfaceToken: token,
                cropX: 0,
                cropY: 0,
                cropW: 0,
                cropH: 0
            ).encodeFrame(),
            FrameAckMessage(wid: 10, seq: 1, status: 0).encodeFrame(),
            InputEventMessage(
                wid: 10,
                kind: .scroll,
                flags: [.shift],
                a: 100,
                b: 200,
                c: -12,
                d: 24,
                tsMs: 99_887_766
            ).encodeFrame(),
            SetWallpaperBackdropMessage(
                enable: true,
                format: .bgra,
                width: 2,
                height: 2,
                imageBytes: Data(repeating: 0x7F, count: 16)
            ).encodeFrame(),
            WindowPosSyncMessage(wid: 10, screenX: -40, screenY: 64, flags: 1).encodeFrame(),
        ]

        var stream = Data()
        for f in frames {
            stream.append(try f.encode())
        }

        var decoder = FrameStreamDecoder()
        var decoded: [WireFrame] = []
        for byte in stream {
            decoder.append(Data([byte]))
            while let next = try decoder.nextFrame() {
                decoded.append(next)
            }
        }
        #expect(decoded == frames)
        #expect(decoder.bufferedBytes == 0)
    }

    // MARK: - 2. Canonical 52-byte FRAME_READY & Binary Endianness Parity

    @Test("Canonical 52-byte FRAME_READY exact byte offsets and LE endianness parity")
    func frameReady52ByteExactLayoutAndEndiannessParity() throws {
        let token: [UInt8] = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        ]
        let msg = FrameReadyMessage(
            wid: 0x1122_3344,
            seq: 0x5566_7788,
            width: 0x0000_0730,     // 1840
            height: 0x0000_03E8,    // 1000
            scale120: 240,          // 2.0x
            flags: [.hasShadow, .pathALite],
            iosurfaceToken: token,
            cropX: 40,
            cropY: 40,
            cropW: 1840,
            cropH: 1000,
            reserved: 0
        )

        let payload = msg.encodePayload()
        #expect(payload.count == 52)
        #expect(Array(payload[0..<4]) == [0x44, 0x33, 0x22, 0x11])
        #expect(Array(payload[4..<8]) == [0x88, 0x77, 0x66, 0x55])
        #expect(Array(payload[8..<12]) == [0x30, 0x07, 0x00, 0x00])
        #expect(Array(payload[12..<16]) == [0xE8, 0x03, 0x00, 0x00])
        #expect(Array(payload[16..<20]) == [0xF0, 0x00, 0x00, 0x00])
        #expect(Array(payload[20..<24]) == [0x03, 0x00, 0x00, 0x00])
        #expect(Array(payload[24..<40]) == token)
        #expect(Array(payload[40..<42]) == [0x28, 0x00])
        #expect(Array(payload[42..<44]) == [0x28, 0x00])
        #expect(Array(payload[44..<46]) == [0x30, 0x07])
        #expect(Array(payload[46..<48]) == [0xE8, 0x03])
        #expect(Array(payload[48..<52]) == [0x00, 0x00, 0x00, 0x00])

        let decoded = try FrameReadyMessage.decode(from: payload)
        #expect(decoded == msg)

        #expect(throws: SeamlessProtocolError.invalidPayloadSize(expected: 52, actual: 48)) {
            try FrameReadyMessage.decode(from: Data(repeating: 0, count: 48))
        }
    }

    @Test("FRAME_READY geometry builder enforces 1:1 unstretched Path A-Lite crop and guards dim mismatch")
    func frameReadyGeometryBuilderNoStretchAndBoundsGuard() {
        let token = [UInt8](repeating: 0x42, count: 16)
        let geom = BackdropCropMath.paddedCaptureGeometry(
            windowFrame: CGRect(x: 100, y: 100, width: 500, height: 400),
            displayBounds: CGRect(x: 0, y: 0, width: 1920, height: 1080),
            shadowPadPt: 20,
            scale: 2.0
        )
        #expect(geom.surfaceWidthPx == 1080)
        #expect(geom.surfaceHeightPx == 880)
        #expect(geom.cropX == 40)
        #expect(geom.cropY == 40)
        #expect(geom.cropW == 1000)
        #expect(geom.cropH == 800)

        // Matching Path A-Lite surface size emits width == cropW and height == cropH (1:1 blit).
        let matched = FrameReadyGeometryBuilder.build(
            wid: 9,
            seq: 1,
            srcWidth: 1080,
            srcHeight: 880,
            scale: 2.0,
            token: token,
            pathALiteGeometry: geom
        )
        #expect(matched.width == 1000)
        #expect(matched.height == 800)
        #expect(matched.flags == [.pathALite])
        #expect(matched.cropX == 40)
        #expect(matched.cropY == 40)
        #expect(matched.cropW == 1000)
        #expect(matched.cropH == 800)

        // Mismatched in-transition surface size never emits stale out-of-bounds crop.
        let mismatched = FrameReadyGeometryBuilder.build(
            wid: 9,
            seq: 2,
            srcWidth: 600,
            srcHeight: 500,
            scale: 2.0,
            token: token,
            pathALiteGeometry: geom
        )
        #expect(mismatched.width == 600)
        #expect(mismatched.height == 500)
        #expect(mismatched.flags == [])
        #expect(mismatched.cropX == 0)
        #expect(mismatched.cropW == 0)

        // Pending cross-DPI migration (1.0x -> 2.0x) advertises destination scale_120 (240) immediately.
        let migrated = FrameReadyGeometryBuilder.build(
            wid: 9,
            seq: 3,
            srcWidth: 1080,
            srcHeight: 880,
            scale: 1.0,
            token: token,
            pathALiteGeometry: nil,
            pendingPathALiteGeometry: geom
        )
        #expect(migrated.scale120 == 240)
        #expect(migrated.flags == [.pathALite])
        #expect(migrated.width == 1000)
        #expect(migrated.height == 800)
    }

    @Test("Binary payloads for FRAME_ACK (12B), INPUT_EVENT (32B), SET_WALLPAPER_BACKDROP, and WINDOW_POS_SYNC (16B)")
    func binaryPayloadsFrameAckInputEventAndWindowPosSync() throws {
        let ack = FrameAckMessage(wid: 0x0102_0304, seq: 99, status: 0)
        let ackBytes = ack.encodePayload()
        #expect(ackBytes.count == 12)
        #expect(Array(ackBytes[0..<4]) == [0x04, 0x03, 0x02, 0x01])
        #expect(try FrameAckMessage.decode(from: ackBytes) == ack)

        let input = InputEventMessage(
            wid: 77,
            kind: .scroll,
            flags: [.control, .fixed24_8Coords],
            a: 1024,
            b: 2048,
            c: -256,
            d: -512,
            tsMs: 0x0123_4567_89AB_CDEF
        )
        let inputBytes = input.encodePayload()
        #expect(inputBytes.count == 32)
        #expect(Array(inputBytes[24..<32]) == [0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01])
        #expect(try InputEventMessage.decode(from: inputBytes) == input)

        let wallpaper = SetWallpaperBackdropMessage(
            enable: true,
            format: .png,
            reserved: 0,
            width: 1920,
            height: 1080,
            imageBytes: Data([0x89, 0x50, 0x4E, 0x47])
        )
        let wpBytes = wallpaper.encodePayload()
        #expect(wpBytes.count == 16)
        #expect(wpBytes[0] == 1)
        #expect(wpBytes[1] == 1)
        #expect(try SetWallpaperBackdropMessage.decode(from: wpBytes) == wallpaper)

        let pos = WindowPosSyncMessage(wid: 88, screenX: -320, screenY: 144, flags: 0x02)
        let posBytes = pos.encodePayload()
        #expect(posBytes.count == 16)
        #expect(try WindowPosSyncMessage.decode(from: posBytes) == pos)
    }

    // MARK: - 3. Darwin 12-byte AF_VSOCK ABI, Socketpair Framing, Safe Close & IPv6 TCP

    @Test("Darwin 12-byte sockaddr_vm ABI layout and endpoint parser")
    func darwinSockAddrVm12ByteABILayout() {
        let sa = SockAddrVmDarwin(cid: DarwinVsockABI.vmAddrCIDHost, port: SeamlessProtocol.defaultPort)
        #expect(sa.len == 12)
        #expect(sa.family == 40)
        #expect(sa.reserved1 == 0)
        #expect(sa.port == 5336)
        #expect(sa.cid == 2)
        #expect(sa.isValid)

        let bytes = sa.toBytes()
        #expect(bytes.count == 12)
        #expect(bytes[0] == 12)
        #expect(bytes[1] == 40)
        #expect(Array(bytes[2..<4]) == [0x00, 0x00])
        #expect(Array(bytes[4..<8]) == [0xD8, 0x14, 0x00, 0x00])
        #expect(Array(bytes[8..<12]) == [0x02, 0x00, 0x00, 0x00])

        #expect(SockAddrVmDarwin.fromBytes(bytes) == sa)

        let shortLen = SockAddrVmDarwin(len: 8, family: 40, reserved1: 0, port: 5336, cid: 2)
        #expect(!shortLen.isValid)

        #expect(TransportError.isVsockUnsupportedErrno(EAFNOSUPPORT))
        #expect(TransportError.isVsockUnsupportedErrno(ENODEV))
        #expect(!TransportError.isVsockUnsupportedErrno(ECONNREFUSED))

        #expect(TransportTarget.parseHostPort("127.0.0.1:5336")?.host == "127.0.0.1")
        #expect(TransportTarget.parseHostPort("127.0.0.1:5336")?.port == 5336)
        #expect(TransportTarget.parseHostPort("[::1]:6000")?.host == "::1")
        #expect(TransportTarget.parseHostPort("[::1]:6000")?.port == 6000)
        #expect(TransportTarget.parseHostPort("localhost")?.port == 5336)
        #expect(TransportTarget.parseHostPort("127.0.0.1:0") == nil)
        #expect(TransportTarget.parseHostPort("") == nil)
    }

    @Test("POSIX socketpair framed send/receive and concurrent close unblocks read safely")
    func seamlessConnectionFramedSocketpairAndConcurrentClose() throws {
        var fds: [Int32] = [-1, -1]
        #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)

        let client = SeamlessConnection(fileDescriptor: fds[0], peerLabel: "test-client")
        let server = SeamlessConnection(fileDescriptor: fds[1], peerLabel: "test-server")
        defer {
            client.close()
            server.close()
        }

        let token = [UInt8](repeating: 0xAB, count: 16)
        let frameOut = FrameReadyMessage(
            wid: 5,
            seq: 11,
            width: 800,
            height: 600,
            scale120: 240,
            flags: [],
            iosurfaceToken: token
        ).encodeFrame()

        try client.sendFrame(frameOut)
        let frameIn = try server.readFrame()
        #expect(frameIn == frameOut)

        let ackOut = FrameAckMessage(wid: 5, seq: 11, status: 0).encodeFrame()
        try server.sendFrame(ackOut)
        let ackIn = try client.readFrame()
        #expect(try FrameAckMessage.decode(from: ackIn.payload) == FrameAckMessage(wid: 5, seq: 11, status: 0))

        // Concurrent close() while readFrame() is blocked must unblock cleanly without FD reuse UAF.
        let readDone = DispatchSemaphore(value: 0)
        let readErrorBox = LockedBox<TransportError>()
        DispatchQueue.global().async {
            do {
                _ = try client.readFrame()
            } catch let err as TransportError {
                readErrorBox.set(err)
            } catch {}
            readDone.signal()
        }
        usleep(20_000)
        client.close()
        #expect(readDone.wait(timeout: .now() + 2.0) == .success)
        #expect(readErrorBox.get() == .closed)
    }

    @Test("TCP listener supports IPv4, IPv6 ::1, and immediate close wakeup during accept")
    func tcpLoopbackIPv4IPv6AndAcceptCancel() throws {
        // 1. IPv4 loopback roundtrip.
        let listener4 = try SeamlessListener.bindTCP(host: "127.0.0.1", port: 0)
        defer { listener4.close() }
        let port4 = UInt16(listener4.localPort)
        #expect(port4 > 0)

        let acceptedBox = LockedBox<SeamlessConnection>()
        let sem = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            if let conn = try? listener4.accept() {
                acceptedBox.set(conn)
            }
            sem.signal()
        }

        let client4 = try SeamlessConnection.connectTCP(host: "127.0.0.1", port: port4)
        defer { client4.close() }
        #expect(sem.wait(timeout: .now() + 2.0) == .success)
        let server4 = try #require(acceptedBox.get())
        defer { server4.close() }

        let hello = HelloMessage(vmID: "tcp-loopback-vm", scale: 2.0, supportsPathALite: true)
        try client4.sendFrame(try hello.encodeFrame())
        let rxHello = try server4.readFrame()
        #expect(rxHello.messageType == .hello)
        #expect(try HelloMessage.decode(from: rxHello.payload) == hello)

        // 2. Blocking accept() cancelled immediately by listener.close() via wakeup pipe.
        let cancelSem = DispatchSemaphore(value: 0)
        let cancelErrBox = LockedBox<TransportError>()
        DispatchQueue.global().async {
            do {
                _ = try listener4.accept()
            } catch let err as TransportError {
                cancelErrBox.set(err)
            } catch {}
            cancelSem.signal()
        }
        usleep(20_000)
        listener4.close()
        #expect(cancelSem.wait(timeout: .now() + 2.0) == .success)
        #expect(cancelErrBox.get() == .closed)

        // 3. IPv6 ::1 listener bind + connect roundtrip.
        let listener6 = try SeamlessListener.bindTCP(host: "::1", port: 0)
        defer { listener6.close() }
        let port6 = UInt16(listener6.localPort)
        #expect(port6 > 0)

        let accepted6 = LockedBox<SeamlessConnection>()
        let sem6 = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            if let conn = try? listener6.accept() {
                accepted6.set(conn)
            }
            sem6.signal()
        }
        let client6 = try SeamlessConnection.connectTCP(host: "::1", port: port6)
        defer { client6.close() }
        #expect(sem6.wait(timeout: .now() + 2.0) == .success)
        let server6 = try #require(accepted6.get())
        defer { server6.close() }

        try client6.sendFrame(FrameAckMessage(wid: 6, seq: 1, status: 0).encodeFrame())
        let rx6 = try server6.readFrame()
        #expect(try FrameAckMessage.decode(from: rx6.payload) == FrameAckMessage(wid: 6, seq: 1, status: 0))
    }

    // MARK: - 4. Linux Evdev -> macOS kVK_* Keymap, Scroll Direction, Modifiers & (0,0) Coords

    @Test("Linux evdev to macOS kVK_* keycode translation, scroll negation, and implicit flags")
    func linuxEvdevToMacVKTranslationAndModifiers() {
        #expect(EvdevKeymap.linuxEvdevToMacVK(30) == 0x00)   // KEY_A -> kVK_ANSI_A
        #expect(EvdevKeymap.linuxEvdevToMacVK(50) == 0x2E)   // KEY_M -> kVK_ANSI_M
        #expect(EvdevKeymap.linuxEvdevToMacVK(2) == 0x12)    // KEY_1 -> kVK_ANSI_1
        #expect(EvdevKeymap.linuxEvdevToMacVK(11) == 0x1D)   // KEY_0 -> kVK_ANSI_0
        #expect(EvdevKeymap.linuxEvdevToMacVK(1) == 0x35)    // KEY_ESC -> kVK_Escape
        #expect(EvdevKeymap.linuxEvdevToMacVK(14) == 0x33)   // KEY_BACKSPACE -> kVK_Delete
        #expect(EvdevKeymap.linuxEvdevToMacVK(111) == 0x75)  // KEY_DELETE -> kVK_ForwardDelete
        #expect(EvdevKeymap.linuxEvdevToMacVK(28) == 0x24)   // KEY_ENTER -> kVK_Return
        #expect(EvdevKeymap.linuxEvdevToMacVK(15) == 0x30)   // KEY_TAB -> kVK_Tab
        #expect(EvdevKeymap.linuxEvdevToMacVK(57) == 0x31)   // KEY_SPACE -> kVK_Space
        #expect(EvdevKeymap.linuxEvdevToMacVK(42) == 0x38)   // KEY_LEFTSHIFT -> kVK_Shift
        #expect(EvdevKeymap.linuxEvdevToMacVK(29) == 0x3B)   // KEY_LEFTCTRL -> kVK_Control
        #expect(EvdevKeymap.linuxEvdevToMacVK(56) == 0x3A)   // KEY_LEFTALT -> kVK_Option
        #expect(EvdevKeymap.linuxEvdevToMacVK(125) == 0x37)  // KEY_LEFTMETA -> kVK_Command
        #expect(EvdevKeymap.linuxEvdevToMacVK(126) == 0x36)  // KEY_RIGHTMETA -> kVK_RightCommand
        #expect(EvdevKeymap.linuxEvdevToMacVK(59) == 0x7A)   // KEY_F1 -> kVK_F1
        #expect(EvdevKeymap.linuxEvdevToMacVK(88) == 0x6F)   // KEY_F12 -> kVK_F12
        #expect(EvdevKeymap.linuxEvdevToMacVK(105) == 0x7B)  // KEY_LEFT -> kVK_LeftArrow
        #expect(EvdevKeymap.linuxEvdevToMacVK(103) == 0x7E)  // KEY_UP -> kVK_UpArrow
        #expect(EvdevKeymap.linuxEvdevToMacVK(82) == 0x52)   // KEY_KP0 -> kVK_ANSI_Keypad0
        #expect(EvdevKeymap.linuxEvdevToMacVK(999) == nil)

        #expect(EvdevKeymap.negateScrollDelta(32) == -32)
        #expect(EvdevKeymap.negateScrollDelta(-16) == 16)
        #expect(EvdevKeymap.negateScrollDelta(0) == 0)
        #expect(EvdevKeymap.negateScrollDelta(Int32.min) == Int32.max)

        #expect(EvdevKeymap.isModifierKey(evdevKey: 125))
        #expect(!EvdevKeymap.isModifierKey(evdevKey: 30))
        #expect(EvdevKeymap.implicitFlags(forMacVK: 0x7B) == [.maskNumericPad, .maskSecondaryFn])
        #expect(EvdevKeymap.implicitFlags(forMacVK: 0x52) == .maskNumericPad)
        #expect(EvdevKeymap.mouseButton(from: EvdevKeymap.btnLeft) == .left)
        #expect(EvdevKeymap.mouseButton(from: EvdevKeymap.btnRight) == .right)
        #expect(EvdevKeymap.mouseButton(from: EvdevKeymap.btnMiddle) == .center)
    }

    @Test("InputEventTranslator handles (0,0) coords, Wayland scroll negation, L/R modifiers, CapsLock, and focus-loss releases")
    func inputEventTranslatorPointerScrollModifiersAndFocusLoss() {
        var translator = InputEventTranslator()
        let frame = CGRect(x: 100, y: 200, width: 800, height: 600)

        // Normalized and 24.8 fixed-point moves.
        let normMove = InputEventMessage(wid: 1, kind: .pointerMove, flags: [.normalizedCoords], a: 65535, b: 0)
        if case .mouseMove(let pt, let dragBtn, _) = translator.translate(normMove, windowFrame: frame) {
            #expect(abs(pt.x - 900) < 0.5)
            #expect(abs(pt.y - 200) < 0.5)
            #expect(dragBtn == nil)
        } else {
            Issue.record("expected mouseMove")
        }

        let fixedMove = InputEventMessage(wid: 1, kind: .pointerMove, flags: [.fixed24_8Coords], a: 2688, b: 5184)
        if case .mouseMove(let pt, _, _) = translator.translate(fixedMove, windowFrame: frame) {
            #expect(abs(pt.x - 110.5) < 0.01)
            #expect(abs(pt.y - 220.25) < 0.01)
        } else {
            Issue.record("expected fixed24_8 mouseMove")
        }

        // Click at (0, 0) MUST resolve to window top-left (100, 200), not previous pointer position.
        _ = translator.translate(InputEventMessage(wid: 1, kind: .pointerMove, a: 50, b: 40), windowFrame: frame)
        let originClick = translator.translate(
            InputEventMessage(wid: 1, kind: .pointerButton, a: 0, b: 0, c: EvdevKeymap.btnLeft, d: 1, tsMs: 1000),
            windowFrame: frame
        )
        #expect(originClick == .mouseButton(point: CGPoint(x: 100, y: 200), button: .left, isDown: true, clickCount: 1, flags: []))

        let drag = translator.translate(InputEventMessage(wid: 1, kind: .pointerMove, a: 70, b: 45), windowFrame: frame)
        #expect(drag == .mouseMove(point: CGPoint(x: 170, y: 245), dragButton: .left, flags: []))

        let up1 = translator.translate(
            InputEventMessage(wid: 1, kind: .pointerButton, a: 70, b: 45, c: EvdevKeymap.btnLeft, d: 0, tsMs: 1050),
            windowFrame: frame
        )
        #expect(up1 == .mouseButton(point: CGPoint(x: 170, y: 245), button: .left, isDown: false, clickCount: 1, flags: []))

        // Double click at (0, 0) within 400ms.
        let down2 = translator.translate(
            InputEventMessage(wid: 1, kind: .pointerButton, a: 0, b: 0, c: EvdevKeymap.btnLeft, d: 1, tsMs: 1200),
            windowFrame: frame
        )
        #expect(down2 == .mouseButton(point: CGPoint(x: 100, y: 200), button: .left, isDown: true, clickCount: 2, flags: []))

        // Wayland scroll (+right, +down) MUST negate to CGEvent (+left, +up) and respect (0, 0) origin.
        let scroll = translator.translate(
            InputEventMessage(wid: 1, kind: .scroll, a: 0, b: 0, c: 16, d: 32),
            windowFrame: frame
        )
        #expect(scroll == .scroll(point: CGPoint(x: 100, y: 200), deltaX: -16, deltaY: -32, flags: []))

        let scrollMin = translator.translate(
            InputEventMessage(wid: 1, kind: .scroll, a: 5, b: 5, c: Int32.min, d: Int32.min),
            windowFrame: frame
        )
        #expect(scrollMin == .scroll(point: CGPoint(x: 105, y: 205), deltaX: Int32.max, deltaY: Int32.max, flags: []))

        // Wayland L/R modifier release race: event.c still carries Shift (0x01) on key-up.
        // Hold LShift (42) and RShift (54): releasing LShift keeps .maskShift; releasing RShift clears .maskShift!
        _ = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 42, b: 1, c: 0x00, d: 0), windowFrame: frame)
        _ = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 54, b: 1, c: 0x01, d: 0), windowFrame: frame)
        let lShiftUp = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 42, b: 0, c: 0x01, d: 0), windowFrame: frame)
        #expect(lShiftUp == .key(macVK: 0x38, isDown: false, isModifier: true, flags: .maskShift))
        let rShiftUp = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 54, b: 0, c: 0x01, d: 0), windowFrame: frame)
        #expect(rShiftUp == .key(macVK: 0x3C, isDown: false, isModifier: true, flags: []))

        // CapsLock driven strictly from XKB locked bit (event.d bit 1), never local toggle XOR.
        let capsNoLock = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 58, b: 1, c: 0, d: 0), windowFrame: frame)
        #expect(capsNoLock == .key(macVK: 0x39, isDown: true, isModifier: true, flags: []))
        let capsLocked = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 30, b: 1, c: 0, d: 0x02), windowFrame: frame)
        #expect(capsLocked == .key(macVK: 0x00, isDown: true, isModifier: false, flags: .maskAlphaShift))

        // Focus loss MUST synthesize button-up for held BTN_LEFT and modifier-up for held Command.
        _ = translator.translate(InputEventMessage(wid: 1, kind: .key, a: 125, b: 1, c: 0x40, d: 0), windowFrame: frame)
        let blurActions = translator.translateBatch(InputEventMessage(wid: 1, kind: .focus, a: 0), windowFrame: frame)
        #expect(blurActions == [
            .mouseButton(point: CGPoint(x: 105, y: 205), button: .left, isDown: false, clickCount: 1, flags: []),
            .key(macVK: 0x37, isDown: false, isModifier: true, flags: []),
            .focus(activate: false),
        ])
        #expect(translator.activeHeldModifiers.isEmpty)

        // Focus, close, resize, and raise.
        #expect(translator.translate(InputEventMessage(wid: 1, kind: .focus, a: 1), windowFrame: frame) == .focus(activate: true))
        #expect(translator.translate(InputEventMessage(wid: 1, kind: .close), windowFrame: frame) == .close)
        #expect(translator.translate(InputEventMessage(wid: 1, kind: .resize, a: 40, b: 30), windowFrame: frame) == .resize(size: CGSize(width: 80, height: 80)))
        #expect(translator.translate(InputEventMessage(wid: 1, kind: .raise), windowFrame: frame) == .raise)
    }

    // MARK: - 5. Titlebar Hit-Test, Rectilinear Subtraction & NaN/Inf Guards

    @Test("Titlebar drag_rects and exclude_rects enumeration, hit-test, subtraction, and NaN/Inf safety")
    func titlebarMaskEnumerationHitTestAndSubtraction() {
        let winFrame = CGRect(x: 100, y: 50, width: 800, height: 600)
        let nodes: [AXNodeSnapshot] = [
            AXNodeSnapshot(role: "AXButton", subrole: "AXCloseButton", frame: CGRect(x: 114, y: 64, width: 12, height: 12)),
            AXNodeSnapshot(role: "AXButton", subrole: "AXMinimizeButton", frame: CGRect(x: 134, y: 64, width: 12, height: 12)),
            AXNodeSnapshot(role: "AXButton", subrole: "AXZoomButton", frame: CGRect(x: 154, y: 64, width: 12, height: 12)),
            AXNodeSnapshot(role: "AXToolbar", frame: CGRect(x: 100, y: 50, width: 800, height: 52), children: [
                AXNodeSnapshot(role: "AXStaticText", frame: CGRect(x: 260, y: 66, width: 140, height: 20)),
                AXNodeSnapshot(role: "AXButton", subrole: "AXSegment", frame: CGRect(x: 200, y: 62, width: 32, height: 28)),
                AXNodeSnapshot(role: "AXMenuButton", frame: CGRect(x: 440, y: 62, width: 36, height: 28)),
                AXNodeSnapshot(role: "AXRadioButton", subrole: "AXSegment", frame: CGRect(x: 500, y: 62, width: 40, height: 28)),
                AXNodeSnapshot(role: "AXTextField", frame: CGRect(x: 550, y: 62, width: 70, height: 28)),
                AXNodeSnapshot(role: "AXSearchField", frame: CGRect(x: 640, y: 62, width: 180, height: 28)),
                // Malformed AX frames must be ignored safely without trapping.
                AXNodeSnapshot(role: "AXButton", frame: .null),
                AXNodeSnapshot(role: "AXButton", frame: .infinite),
                AXNodeSnapshot(role: "AXButton", frame: CGRect(x: CGFloat.nan, y: CGFloat.infinity, width: 20, height: 20)),
            ]),
            AXNodeSnapshot(role: "AXTabGroup", frame: CGRect(x: 825, y: 62, width: 60, height: 28)),
            AXNodeSnapshot(role: "AXList", frame: CGRect(x: 100, y: 120, width: 800, height: 530), children: [
                AXNodeSnapshot(role: "AXButton", frame: CGRect(x: 150, y: 200, width: 100, height: 30)),
            ]),
        ]

        let mask = TitlebarHitTest.buildMask(windowFrame: winFrame, isPopup: false, nodes: nodes)
        #expect(mask.dragRects == [WireRect(x: 0, y: 0, w: 800, h: 52)])
        #expect(mask.excludeRects.count == 9)

        #expect(!TitlebarHitTest.isDraggable(x: 20, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 110, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 350, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 420, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 470, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 600, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 740, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: .nan, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))

        #expect(TitlebarHitTest.isDraggable(x: 80, y: 20, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(TitlebarHitTest.isDraggable(x: 200, y: 24, dragRects: mask.dragRects, excludeRects: mask.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 200, y: 120, dragRects: mask.dragRects, excludeRects: mask.excludeRects))

        let subtracted = TitlebarHitTest.subtractExcludeRects(dragRects: mask.dragRects, excludeRects: mask.excludeRects)
        #expect(!subtracted.isEmpty)
        for sampleX in stride(from: 0, to: 800, by: 7) {
            for sampleY in stride(from: 0, to: 60, by: 5) {
                let expected = TitlebarHitTest.isDraggable(
                    x: Double(sampleX),
                    y: Double(sampleY),
                    dragRects: mask.dragRects,
                    excludeRects: mask.excludeRects
                )
                let actual = subtracted.contains { $0.contains(x: Double(sampleX), y: Double(sampleY)) }
                #expect(actual == expected)
            }
        }

        // Popups and null/infinite window frames return empty safely.
        #expect(TitlebarHitTest.buildMask(windowFrame: winFrame, isPopup: true, nodes: nodes) == .empty)
        #expect(TitlebarHitTest.buildMask(windowFrame: .null, isPopup: false, nodes: nodes) == .empty)
        #expect(TitlebarHitTest.buildMask(windowFrame: .infinite, isPopup: false, nodes: nodes) == .empty)
        #expect(WireRect(cgRect: .null) == WireRect(x: 0, y: 0, w: 0, h: 0))
        #expect(WireRect(cgRect: .infinite) == WireRect(x: 0, y: 0, w: 0, h: 0))
    }

    // MARK: - 6. Double-Buffered IOSurface Pool, Fail-Closed Token & Real Metal Blit

    @Test("Double-buffered surface pool enforces strict ACK ownership and keeps retired backings alive")
    func doubleBufferedPoolStrictOwnershipAndRetiredRetention() throws {
        let pool = DoubleBufferedSurfacePool(wid: 42, factory: MockSurfaceFactory())

        // Frame 1 -> slot 0, seq 1
        let s1 = try #require(try pool.acquireSlot(width: 640, height: 480, nowMs: 1000))
        #expect(s1.slotIndex == 0)
        #expect(s1.seq == 1)

        // Frame 2 -> slot 1, seq 2
        let s2 = try #require(try pool.acquireSlot(width: 640, height: 480, nowMs: 1016))
        #expect(s2.slotIndex == 1)
        #expect(s2.seq == 2)
        #expect(s1.backing.token != s2.backing.token)

        // Frame 3 while both slots are in-flight -> ALWAYS backpressure nil, even after +10s!
        #expect(try pool.acquireSlot(width: 640, height: 480, nowMs: 1032) == nil)
        #expect(try pool.acquireSlot(width: 640, height: 480, nowMs: 12_000) == nil)
        #expect(pool.stats.framesDroppedBackpressure == 2)
        #expect(pool.inFlightCount == 2)

        // Host ACKs seq 1 -> slot 0 becomes writable again.
        #expect(pool.acknowledge(seq: 1) == 1)
        #expect(pool.inFlightCount == 1)

        let s3 = try #require(try pool.acquireSlot(width: 640, height: 480, nowMs: 12_016))
        #expect(s3.slotIndex == 0)
        #expect(s3.seq == 3)

        // Multiple rapid resizes obey maxTotalBackings admission cap without dropping un-ACKed retired backings.
        // Default cap = 6 (2 active + up to 4 retired).
        _ = try #require(try pool.acquireSlot(width: 700, height: 500, nowMs: 12_032)) // seq 4, retires seq 2 & 3 (2 retired + 2 active = 4)
        _ = try #require(try pool.acquireSlot(width: 700, height: 500, nowMs: 12_048)) // seq 5
        _ = try #require(try pool.acquireSlot(width: 800, height: 600, nowMs: 12_064)) // seq 6, retires seq 4 & 5 (4 retired + 2 active = 6)
        _ = try #require(try pool.acquireSlot(width: 800, height: 600, nowMs: 12_080)) // seq 7
        #expect(pool.retiredCount == 4)
        #expect(pool.totalLiveBackings == 6)

        // Next un-ACKed resize would exceed cap (6 retired + 2 active = 8 > 6) -> backpressure nil, 0 retired dropped!
        #expect(try pool.acquireSlot(width: 900, height: 700, nowMs: 12_096) == nil)
        #expect(pool.retiredCount == 4)
        #expect(pool.totalLiveBackings == 6)

        // Stream replacement retires active slots without resetting monotonic seq or dropping retired backings.
        pool.retireActiveSlots()
        #expect(pool.retiredCount == 6)
        #expect(pool.inFlightCount == 0)

        // Delayed ACK for old seq 5 frees retired 2..5 (leaving retired 6, 7), allowing replacement stream to allocate seq 8.
        _ = pool.acknowledge(seq: 5)
        #expect(pool.retiredCount == 2)
        let replacedSlot = try #require(try pool.acquireSlot(width: 900, height: 700, nowMs: 12_112))
        #expect(replacedSlot.seq == 8)

        // Delayed ACK for seq 7 frees retired 6 & 7 ONLY, never freeing replacement stream's seq 8!
        _ = pool.acknowledge(seq: 7)
        #expect(pool.retiredCount == 0)
        #expect(pool.inFlightCount == 1)

        // ACK through seq 8 frees replacement slot 0 cleanly.
        #expect(pool.acknowledge(seq: 8) == 1)
        #expect(pool.inFlightCount == 0)
    }

    @Test("CaptureDeliveryPacer preserves strict pre-announce flush order, pending replay, and zero slot leaks")
    func captureDeliveryPacerOrderingAndSuperseding() throws {
        var pacer = CaptureDeliveryPacer<String>()
        let token = [UInt8](repeating: 0x11, count: 16)
        let f1 = FrameReadyMessage(wid: 1, seq: 1, width: 100, height: 100, scale120: 120, flags: [], iosurfaceToken: token)
        let f2 = FrameReadyMessage(wid: 1, seq: 2, width: 100, height: 100, scale120: 120, flags: [], iosurfaceToken: token)
        let f3 = FrameReadyMessage(wid: 1, seq: 3, width: 100, height: 100, scale120: 120, flags: [], iosurfaceToken: token)

        // Pre-announce frames buffer latest and cancel previous pre-announce slot.
        let r1 = pacer.recordBlittedFrame(slotIndex: 0, frame: f1)
        #expect(r1.emitNow == nil)
        #expect(r1.cancelledSlots.isEmpty)
        let r2 = pacer.recordBlittedFrame(slotIndex: 1, frame: f2)
        #expect(r2.emitNow == nil)
        #expect(r2.cancelledSlots == [.init(slotIndex: 0, seq: 1)])

        // enableDelivery flushes f2 (seq=2) strictly before live f3 (seq=3).
        var emitted: [UInt32] = []
        if case .emitBuffered(let buffered) = pacer.enableDelivery() {
            #expect(buffered.slotIndex == 1)
            emitted.append(buffered.frame.seq)
        } else {
            Issue.record("expected .emitBuffered for pre-announce frame")
        }
        // Simulate stale pending backpressure payload recorded before a newer capture acquires a freed slot.
        pacer.recordBackpressurePayload("stale-frame")
        let r3 = pacer.recordBlittedFrame(slotIndex: 0, frame: f3)
        if let live = r3.emitNow {
            emitted.append(live.seq)
        }
        #expect(emitted == [2, 3])
        // Newer f3 MUST have superseded stale pending payload so ACK does not replay older frame over f3.
        #expect(pacer.pendingBackpressurePayload == nil)
        if case .releaseOnly = pacer.handleAck(seq: 3, status: 0) {
            // expected
        } else {
            Issue.record("expected .releaseOnly after stale payload was superseded")
        }

        // Backpressure payload replays cleanly on ACK when no newer capture arrived.
        pacer.recordBackpressurePayload("final-dirty-frame")
        if case .releaseAndReplay(let payload) = pacer.handleAck(seq: 3, status: 0) {
            #expect(payload == "final-dirty-frame")
        } else {
            Issue.record("expected .releaseAndReplay for final dirty frame")
        }

        // Non-zero ACK status retries latest frame with pinned slot; re-emit clears pin while preserving retry count.
        if case .keepPinnedAndRetry(let retry) = pacer.handleAck(seq: 3, status: 1) {
            #expect(retry.seq == 3)
        } else {
            Issue.record("expected .keepPinnedAndRetry on non-zero status")
        }
        #expect(pacer.clearPinnedRetry(matchingSeq: 3, resetRetryCount: false) == .init(slotIndex: 0, seq: 3))
        #expect(pacer.nonZeroAckRetries == 1)
        #expect(pacer.pinnedRetrySlot == nil)
        // A second non-zero ACK increments retry count; restart clears pin and resets retry count.
        if case .keepPinnedAndRetry(let retry2) = pacer.handleAck(seq: 3, status: 1) {
            #expect(retry2.seq == 3)
            #expect(pacer.nonZeroAckRetries == 2)
        } else {
            Issue.record("expected second .keepPinnedAndRetry")
        }
        #expect(pacer.clearPinnedRetry() == .init(slotIndex: 0, seq: 3))
        #expect(pacer.nonZeroAckRetries == 0)
        // Discarding an unsent frame clears lastSentFrame so stale retries cannot fire.
        pacer.discardUnsentLastFrame(matchingSeq: 3)
        #expect(pacer.lastSentFrame == nil)

        // Reset before announcement returns unsent buffered slot so caller cancels it instead of retiring.
        var preAnnouncePacer = CaptureDeliveryPacer<String>()
        _ = preAnnouncePacer.recordBlittedFrame(slotIndex: 1, frame: f1)
        let resetSlots = preAnnouncePacer.reset()
        #expect(resetSlots.buffered == .init(slotIndex: 1, seq: 1))
        #expect(resetSlots.pinnedRetry == nil)

        // enableDelivery replays pending backpressure payload when no pre-announce frame was buffered.
        var backpressuredPacer = CaptureDeliveryPacer<String>()
        backpressuredPacer.recordBackpressurePayload("queued-before-announce")
        if case .replayPending(let payload) = backpressuredPacer.enableDelivery() {
            #expect(payload == "queued-before-announce")
        } else {
            Issue.record("expected .replayPending when backpressured before announcement")
        }
    }

    @Test("StreamRestartCoordinator reserves generation once so failed restart signals onClosed")
    func streamRestartCoordinatorFailedRestartSignalsClosed() {
        var coord = StreamRestartCoordinator(maxRestarts: 2)
        let g1 = coord.reserveFreshStart()
        #expect(g1 == 1)
        #expect(coord.canInstall(reservedGeneration: 1))

        // Recoverable error reserves generation 2 once for both start() and catch.
        let decision = coord.handleStreamError(recoverable: true, nowMs: 1000)
        #expect(decision == .restart(attempt: 1, reservedGeneration: 2))
        #expect(coord.canInstall(reservedGeneration: 2))
        #expect(!coord.canInstall(reservedGeneration: 1))

        // If start(reservedGeneration: 2) throws, finishFailedRestart(2) MUST return true so onClosed fires.
        let closedOnFailure = coord.finishFailedRestart(reservedGeneration: 2)
        #expect(closedOnFailure)
        #expect(coord.stopped)
        // Duplicate call or stale generation cannot double-close.
        let duplicateClose = coord.finishFailedRestart(reservedGeneration: 2)
        #expect(!duplicateClose)

        // Explicit stop() during restart sleep prevents stale catch from firing onClosed.
        var coord2 = StreamRestartCoordinator(maxRestarts: 2)
        _ = coord2.reserveFreshStart()
        let d2 = coord2.handleStreamError(recoverable: true, nowMs: 1000)
        if case .restart(_, let gen) = d2 {
            coord2.markStopped()
            #expect(!coord2.canInstall(reservedGeneration: gen))
            let staleClose = coord2.finishFailedRestart(reservedGeneration: gen)
            #expect(!staleClose)
        } else {
            Issue.record("expected restart decision")
        }
    }

    @Test("AsyncTitlebarEnumerator preserves excludeRects across invalidation and transient AX failures")
    func titlebarEnumeratorPreservesMaskOnInvalidationAndTransientFailure() {
        let enumerator = AsyncTitlebarEnumerator()
        let frame = CGRect(x: 100, y: 100, width: 900, height: 600)
        let goodMask = TitlebarMask(
            dragRects: [WireRect(x: 0, y: 0, w: 900, h: 52)],
            excludeRects: [
                WireRect(x: 14, y: 14, w: 12, h: 12),
                WireRect(x: 34, y: 14, w: 12, h: 12),
                WireRect(x: 54, y: 14, w: 12, h: 12),
            ]
        )
        let changedInitial = enumerator.applyEnumerationResult(
            pid: 4242,
            wid: 99,
            windowFrame: frame,
            result: .init(mask: goodMask, authoritative: true)
        )
        #expect(changedInitial)
        #expect(enumerator.cachedMask(for: 99, windowFrame: frame, isPopup: false) == goodMask)

        // Invalidation marks non-authoritative WITHOUT dropping excludeRects.
        enumerator.invalidateMasks(forPID: 4242)
        #expect(enumerator.cachedMask(for: 99, windowFrame: frame, isPopup: false) == goodMask)

        // Subsequent transient AX error at the same size (even after a pure window move)
        // MUST NOT overwrite good window-local excludeRects with empty fallback.
        let movedFrame = CGRect(x: 260, y: 180, width: 900, height: 600)
        let fallbackMask = TitlebarMask(
            dragRects: [WireRect(x: 0, y: 0, w: 900, h: 52)],
            excludeRects: []
        )
        let changedOnTransient = enumerator.applyEnumerationResult(
            pid: 4242,
            wid: 99,
            windowFrame: movedFrame,
            result: .init(mask: fallbackMask, authoritative: false)
        )
        #expect(!changedOnTransient)
        #expect(enumerator.cachedMask(for: 99, windowFrame: movedFrame, isPopup: false) == goodMask)

        // Authoritative refresh replaces the mask cleanly.
        let updatedMask = TitlebarMask(
            dragRects: [WireRect(x: 0, y: 0, w: 900, h: 52)],
            excludeRects: [WireRect(x: 14, y: 14, w: 12, h: 12)]
        )
        let changedOnAuthoritative = enumerator.applyEnumerationResult(
            pid: 4242,
            wid: 99,
            windowFrame: frame,
            result: .init(mask: updatedMask, authoritative: true)
        )
        #expect(changedOnAuthoritative)
        #expect(enumerator.cachedMask(for: 99, windowFrame: frame, isPopup: false) == updatedMask)
    }

    @Test("InputEventTranslator releases held buttons and global modifiers on window prune and empty-window teardown")
    func inputEventTranslatorPruneWhileHeldAndEmptyTeardown() {
        var translator = InputEventTranslator()
        let frame = CGRect(x: 100, y: 200, width: 800, height: 600)

        // Hold BTN_LEFT and Command on window 1, then prune window 1 while held.
        _ = translator.translate(
            InputEventMessage(wid: 1, kind: .pointerButton, a: 20, b: 30, c: EvdevKeymap.btnLeft, d: 1, tsMs: 500),
            windowFrame: frame
        )
        _ = translator.translate(
            InputEventMessage(wid: 1, kind: .key, a: 125, b: 1, c: 0x40, d: 0, tsMs: 510),
            windowFrame: frame
        )

        let pruneBatch = translator.removeWindow(1, releaseModifiers: true)
        #expect(pruneBatch.buttonReleases.count == 1)
        #expect(pruneBatch.buttonReleases[0].wid == 1)
        #expect(pruneBatch.buttonReleases[0].action == .mouseButton(
            point: CGPoint(x: 120, y: 230),
            button: .left,
            isDown: false,
            clickCount: 1,
            flags: []
        ))
        #expect(pruneBatch.modifierReleases == [
            .key(macVK: 0x37, isDown: false, isModifier: true, flags: [])
        ])
        #expect(translator.activeHeldModifiers.isEmpty)

        // Hold Shift on window 2 WITHOUT explicit FOCUS, then prune window 2 with releaseModifiers: false.
        // Because window 2 owned Shift, pruning it MUST still release Shift immediately.
        _ = translator.translate(
            InputEventMessage(wid: 2, kind: .key, a: 42, b: 1, c: 0x01, d: 0, tsMs: 600),
            windowFrame: frame
        )
        let ownerPruneBatch = translator.removeWindow(2, releaseModifiers: false)
        #expect(ownerPruneBatch.modifierReleases == [
            .key(macVK: 0x38, isDown: false, isModifier: true, flags: [])
        ])
        #expect(translator.activeHeldModifiers.isEmpty)

        // Hold Command on window 3, then receive an orphan Command key-up for an already-pruned WID (99).
        // Orphan modifier release MUST clear global Command state.
        _ = translator.translate(
            InputEventMessage(wid: 3, kind: .key, a: 125, b: 1, c: 0x40, d: 0, tsMs: 650),
            windowFrame: frame
        )
        let orphanUp = translator.translateOrphanModifierRelease(
            InputEventMessage(wid: 99, kind: .key, a: 125, b: 0, c: 0x40, d: 0, tsMs: 660)
        )
        #expect(orphanUp == .key(macVK: 0x37, isDown: false, isModifier: true, flags: []))
        #expect(translator.activeHeldModifiers.isEmpty)

        // Hold Option on window 3, then call releaseAll() for full session teardown.
        _ = translator.translate(
            InputEventMessage(wid: 3, kind: .key, a: 56, b: 1, c: 0x08, d: 0, tsMs: 700),
            windowFrame: frame
        )
        let teardownBatch = translator.releaseAll()
        #expect(teardownBatch.buttonReleases.isEmpty)
        #expect(teardownBatch.modifierReleases == [
            .key(macVK: 0x3A, isDown: false, isModifier: true, flags: [])
        ])
    }

    @Test("Real IOSurface fails closed without KidoVirtioMetalToken unless allowFallbackToken is enabled, and blits BGRA bit-exact")
    func realIOSurfaceTokenFailClosedAndMetalBlitCopy() throws {
        guard let device = MTLCreateSystemDefaultDevice() else {
            return
        }
        // Outside KidoVirtioMetal, default allowFallbackToken=false MUST fail closed.
        let strictFactory = MetalIOSurfaceBackingFactory(device: device, allowFallbackToken: false)
        do {
            let backing = try strictFactory.allocate(wid: 7, slotIndex: 0, generation: 1, width: 64, height: 32)
            // Only succeeds if running live inside KidoVirtioMetal guest plugin.
            #expect(backing.isKidoZeroCopy)
        } catch let err as SurfacePoolError {
            #expect(err == .missingKidoVirtioMetalToken)
        }

        // With explicit allowFallbackToken=true (--tcp-shm-test), local macOS test succeeds cleanly.
        let blitter = try MetalFrameBlitter(device: device)
        let pool = DoubleBufferedSurfacePool(
            wid: 7,
            factory: MetalIOSurfaceBackingFactory(device: device, allowFallbackToken: true)
        )

        let acquired = try #require(try pool.acquireSlot(width: 64, height: 32, nowMs: 100))
        let backing = try #require(acquired.backing as? MetalIOSurfaceBacking)
        #expect(backing.token.count == 16)
        #expect(backing.bytesPerRow % 256 == 0)

        // Verify exact KidoVirtioMetalToken CFData roundtrip on a real IOSurfaceRef.
        let expectedToken: [UInt8] = Array(0x10..<0x20)
        #expect(KidoVirtioMetalToken.storeToken(expectedToken, on: backing.surface))
        #expect(KidoVirtioMetalToken.copyToken(from: backing.surface) == expectedToken)

        // Build an IOSurface-backed CVPixelBuffer filled with BGRA = (0x11, 0x22, 0x33, 0x80).
        var srcBuffer: CVPixelBuffer?
        let attrs: [CFString: Any] = [
            kCVPixelBufferIOSurfacePropertiesKey: [:],
            kCVPixelBufferMetalCompatibilityKey: true,
        ]
        #expect(
            CVPixelBufferCreate(
                kCFAllocatorDefault,
                64,
                32,
                kCVPixelFormatType_32BGRA,
                attrs as CFDictionary,
                &srcBuffer
            ) == kCVReturnSuccess
        )
        let pixelBuffer = try #require(srcBuffer)

        CVPixelBufferLockBaseAddress(pixelBuffer, [])
        if let base = CVPixelBufferGetBaseAddress(pixelBuffer) {
            let bpr = CVPixelBufferGetBytesPerRow(pixelBuffer)
            let bytes = base.assumingMemoryBound(to: UInt8.self)
            for y in 0..<32 {
                for x in 0..<64 {
                    let off = y * bpr + x * 4
                    bytes[off + 0] = 0x11 // B
                    bytes[off + 1] = 0x22 // G
                    bytes[off + 2] = 0x33 // R
                    bytes[off + 3] = 0x80 // A
                }
            }
        }
        CVPixelBufferUnlockBaseAddress(pixelBuffer, [])

        try blitter.blit(pixelBuffer: pixelBuffer, into: backing)

        IOSurfaceLock(backing.surface, .readOnly, nil)
        defer { IOSurfaceUnlock(backing.surface, .readOnly, nil) }
        let dstPtr = IOSurfaceGetBaseAddress(backing.surface).assumingMemoryBound(to: UInt8.self)
        let dstBpr = IOSurfaceGetBytesPerRow(backing.surface)
        for (x, y) in [(0, 0), (31, 15), (63, 31)] {
            let off = y * dstBpr + x * 4
            #expect(dstPtr[off + 0] == 0x11)
            #expect(dstPtr[off + 1] == 0x22)
            #expect(dstPtr[off + 2] == 0x33)
            #expect(dstPtr[off + 3] == 0x80)
        }
    }

    // MARK: - 7. Path A-Lite Crop Math, Overflow Rejection & On-Screen Window Selection

    @Test("Path A-Lite wallpaper crop, edge clamping, shadow pad, BGRA overflow rejection, and PNG decode")
    func shapedBackdropCropMathAndOverflowGuards() throws {
        let interior = BackdropCropMath.computeWallpaperCrop(
            wallpaperWidthPx: 3840,
            wallpaperHeightPx: 2160,
            windowWidthPt: 800,
            windowHeightPt: 600,
            screenXPt: 200,
            screenYPt: 100,
            scale: 2.0
        )
        #expect(interior?.cropRectPx == CGRect(x: 400, y: 200, width: 1600, height: 1200))
        #expect(interior?.contentRectPt == CGRect(x: 0, y: 0, width: 800, height: 600))
        #expect(interior?.wasClamped == false)

        let clampedLeft = BackdropCropMath.computeWallpaperCrop(
            wallpaperWidthPx: 1920,
            wallpaperHeightPx: 1080,
            windowWidthPt: 400,
            windowHeightPt: 300,
            screenXPt: -50,
            screenYPt: -25,
            scale: 1.0
        )
        #expect(clampedLeft?.cropRectPx == CGRect(x: 0, y: 0, width: 350, height: 275))
        #expect(clampedLeft?.contentRectPt == CGRect(x: 50, y: 25, width: 350, height: 275))
        #expect(clampedLeft?.wasClamped == true)

        let clampedRight = BackdropCropMath.computeWallpaperCrop(
            wallpaperWidthPx: 1920,
            wallpaperHeightPx: 1080,
            windowWidthPt: 400,
            windowHeightPt: 300,
            screenXPt: 1700,
            screenYPt: 900,
            scale: 1.0
        )
        #expect(clampedRight?.cropRectPx == CGRect(x: 1700, y: 900, width: 220, height: 180))
        #expect(clampedRight?.wasClamped == true)
        #expect(clampedRight?.intersectsWallpaper == true)

        // Completely off-wallpaper window must report intersectsWallpaper == false and empty rects (no 1px stretch).
        let offscreen = BackdropCropMath.computeWallpaperCrop(
            wallpaperWidthPx: 1920,
            wallpaperHeightPx: 1080,
            windowWidthPt: 400,
            windowHeightPt: 300,
            screenXPt: 3000,
            screenYPt: 2000,
            scale: 1.0
        )
        #expect(offscreen?.intersectsWallpaper == false)
        #expect(offscreen?.cropRectPx == .zero)
        #expect(offscreen?.contentRectPt == .zero)

        // displayContainsWindow rejects partially off-edge windows and paddedCaptureGeometry never bleeds shadow into cropW/H.
        let disp = CGRect(x: 0, y: 0, width: 1920, height: 1080)
        #expect(BackdropCropMath.displayContainsWindow(CGRect(x: 100, y: 100, width: 500, height: 400), displayBounds: disp))
        #expect(!BackdropCropMath.displayContainsWindow(CGRect(x: 1700, y: 100, width: 400, height: 300), displayBounds: disp))
        let offEdgeGeom = BackdropCropMath.paddedCaptureGeometry(
            windowFrame: CGRect(x: 1700, y: 100, width: 400, height: 300),
            displayBounds: disp,
            shadowPadPt: 20,
            scale: 1.0
        )
        // Visible body width is 1920 - 1700 = 220px, NOT 400px (no left shadow bleed).
        #expect(offEdgeGeom.cropX == 20)
        #expect(offEdgeGeom.cropW == 220)
        #expect(Int(offEdgeGeom.cropX) + Int(offEdgeGeom.cropW) <= offEdgeGeom.surfaceWidthPx)

        // Malformed BGRA dimensions (0xFFFFFFFF x 0xFFFFFFFF) must return nil without overflow trap.
        #expect(BackdropCropMath.decodeWallpaperImage(
            format: .bgra,
            width: UInt32.max,
            height: UInt32.max,
            bytes: Data([0x00, 0x00, 0x00, 0xFF])
        ) == nil)
        #expect(BackdropCropMath.decodeWallpaperImage(
            format: .bgra,
            width: 20000,
            height: 20000,
            bytes: Data([0x00, 0x00, 0x00, 0xFF])
        ) == nil)

        // Valid raw BGRA and PNG roundtrip decoding.
        let bgra = Data([0x10, 0x20, 0x30, 0xFF, 0x40, 0x50, 0x60, 0xFF,
                         0x70, 0x80, 0x90, 0xFF, 0xA0, 0xB0, 0xC0, 0xFF])
        let img = try #require(BackdropCropMath.decodeWallpaperImage(format: .bgra, width: 2, height: 2, bytes: bgra))
        #expect(img.width == 2)
        #expect(img.height == 2)

        let pngBuf = NSMutableData()
        let dest = try #require(CGImageDestinationCreateWithData(pngBuf, "public.png" as CFString, 1, nil))
        CGImageDestinationAddImage(dest, img, nil)
        #expect(CGImageDestinationFinalize(dest))
        let decodedPng = try #require(BackdropCropMath.decodeWallpaperImage(
            format: .png,
            width: 0,
            height: 0,
            bytes: pngBuf as Data
        ))
        #expect(decodedPng.width == 2)
        #expect(decodedPng.height == 2)

        let appKit = BackdropCropMath.cgRectToAppKit(
            CGRect(x: 50, y: 100, width: 400, height: 300),
            primaryDisplayHeight: 1080
        )
        #expect(appKit == CGRect(x: 50, y: 680, width: 400, height: 300))
    }

    @Test("Window selection filters system owners, off-screen ghosts, and links on-screen layer 101/103 popups")
    func windowSelectionFiltersSystemOwnersAndOffScreenWindows() {
        let candidates: [SeamlessWindowSelection.Candidate] = [
            .init(wid: 1, pid: 10, appName: "Dock", title: "Dock", frame: CGRect(x: 0, y: 0, width: 1000, height: 80), layer: 0, isOnScreen: true),
            .init(wid: 2, pid: 999, appName: "kido-seamless-agent", title: "Backdrop", frame: CGRect(x: 0, y: 0, width: 800, height: 600), layer: 0, isOnScreen: true),
            // Off-screen ghost window and off-screen cached menu must be excluded.
            .init(wid: 50, pid: 500, appName: "Finder", title: "Hidden", frame: CGRect(x: 0, y: 0, width: 800, height: 600), layer: 0, isOnScreen: false),
            .init(wid: 100, pid: 500, appName: "Finder", title: "Home", frame: CGRect(x: 50, y: 50, width: 800, height: 600), layer: 0, isOnScreen: true),
            .init(wid: 101, pid: 500, appName: "Finder", title: "", frame: CGRect(x: 120, y: 90, width: 180, height: 220), layer: 101, isOnScreen: true),
            .init(wid: 102, pid: 500, appName: "Finder", title: "", frame: CGRect(x: 200, y: 95, width: 140, height: 24), layer: 103, isOnScreen: true),
            .init(wid: 103, pid: 500, appName: "Finder", title: "", frame: CGRect(x: 200, y: 95, width: 140, height: 24), layer: 101, isOnScreen: false),
            .init(wid: 200, pid: 600, appName: "Terminal", title: "zsh", frame: CGRect(x: 200, y: 150, width: 700, height: 500), layer: 0, isOnScreen: true),
            .init(wid: 300, pid: 700, appName: "MenuHelper", title: "", frame: CGRect(x: 10, y: 10, width: 120, height: 80), layer: 101, isOnScreen: true),
        ]

        let selected = SeamlessWindowSelection.select(
            candidates: candidates,
            frontmostPID: 500,
            selfPID: 999,
            excludedWIDs: []
        )
        #expect(selected.map(\.candidate.wid) == [100, 200, 101, 102])
        #expect(selected[0].isFocused)
        #expect(!selected[0].isPopup)
        #expect(!selected[1].isFocused)
        #expect(selected[2].isPopup)
        #expect(selected[2].parentWID == 100)
        #expect(selected[2].candidate.layer == 101)
        #expect(selected[3].isPopup)
        #expect(selected[3].parentWID == 100)
        #expect(selected[3].candidate.layer == 103)
    }

    @Test("SET_WALLPAPER_BACKDROP supports both 12-byte binary header and raw host-flagged PNG/JPEG payloads")
    func setWallpaperBackdropDualFormatDecoding() throws {
        let pngMagic = Data([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00])
        let rawPngFrame = WireFrame(type: .setWallpaperBackdrop, flags: 1, payload: pngMagic)
        let decodedRawPng = try SetWallpaperBackdropMessage.decode(frame: rawPngFrame)
        #expect(decodedRawPng.enable)
        #expect(decodedRawPng.format == .png)
        #expect(decodedRawPng.imageBytes == pngMagic)

        let rawEmptyDisable = WireFrame(type: .setWallpaperBackdrop, flags: 1, payload: Data())
        let decodedDisable = try SetWallpaperBackdropMessage.decode(frame: rawEmptyDisable)
        #expect(!decodedDisable.enable)

        let hdrFrame = SetWallpaperBackdropMessage(
            enable: true,
            format: .bgra,
            width: 2,
            height: 2,
            imageBytes: Data(repeating: 0x55, count: 16)
        ).encodeFrame()
        let decodedHdr = try SetWallpaperBackdropMessage.decode(frame: hdrFrame)
        #expect(decodedHdr.enable)
        #expect(decodedHdr.format == .bgra)
        #expect(decodedHdr.width == 2)
        #expect(decodedHdr.height == 2)
        #expect(decodedHdr.imageBytes.count == 16)
    }

    @Test("HELLO mode and WindowDescriptor crop fields round-trip cleanly with legacy defaults")
    func vmmNativeHelloAndWindowCropWireParity() throws {
        let hello = HelloMessage(
            vmID: "vm-vmm",
            scale: 2.0,
            supportsPathALite: true,
            mode: AgentCaptureMode.vmmNative.rawValue
        )
        let helloFrame = try hello.encodeFrame()
        let decodedHello = try HelloMessage.decode(from: helloFrame.payload)
        #expect(decodedHello.mode == "vmm-native")
        #expect(decodedHello.supportsPathALite)

        // Legacy HELLO without "mode" defaults to "scstream".
        let legacyJSON = Data(#"{"version":1,"vm_id":"legacy","scale":2.0,"supports_path_a_lite":false}"#.utf8)
        let decodedLegacy = try HelloMessage.decode(from: legacyJSON)
        #expect(decodedLegacy.mode == "scstream")

        let win = WindowDescriptor(
            wid: 77,
            appPID: 500,
            appName: "Finder",
            title: "demo",
            x: 16,
            y: 44,
            w: 920,
            h: 436,
            scale: 2.0,
            layer: 0,
            isFocused: true,
            cornerRadius: 16,
            cropX: 32,
            cropY: 88,
            cropW: 1840,
            cropH: 872
        )
        let listFrame = try WindowDescriptor.encodeListFrame([win])
        let decodedList = try WindowDescriptor.decodeList(from: listFrame.payload)
        #expect(decodedList.count == 1)
        #expect(decodedList[0].cropX == 32)
        #expect(decodedList[0].cropY == 88)
        #expect(decodedList[0].cropW == 1840)
        #expect(decodedList[0].cropH == 872)
        #expect(decodedList[0].cornerRadius == 16)
    }

    @Test("VmmWindowEnumeration selects TCC-free CGWindow records and resolves titles and corner radii")
    func vmmWindowEnumerationWithoutScreenRecording() {
        let display = CGRect(x: 0, y: 0, width: 2560, height: 1600)
        let raw: [RawCGWindowInfo] = [
            // Finder desktop backdrop at full display size must be excluded.
            RawCGWindowInfo(wid: 1, pid: 100, appName: "Finder", title: "", frame: display),
            // Real Finder window without kCGWindowName (no Screen Recording TCC) -> picks AX title + 22pt Tahoe radius.
            RawCGWindowInfo(wid: 10, pid: 100, appName: "Finder", title: "", frame: CGRect(x: 50, y: 80, width: 920, height: 436)),
            // Compact Calculator window -> fallback appName title + 24pt Tahoe concentric radius.
            RawCGWindowInfo(wid: 20, pid: 200, appName: "Calculator", title: "", frame: CGRect(x: 100, y: 120, width: 230, height: 408)),
            // Standard AppKit Terminal window -> 16pt radius.
            RawCGWindowInfo(wid: 21, pid: 201, appName: "Terminal", title: "zsh", frame: CGRect(x: 360, y: 120, width: 560, height: 420)),
            // Compact utility HUD window (< 280pt) -> 12pt radius.
            RawCGWindowInfo(wid: 22, pid: 202, appName: "Stickies", title: "Note", frame: CGRect(x: 960, y: 120, width: 220, height: 220)),
            // System owner and background daemon must be excluded.
            RawCGWindowInfo(wid: 30, pid: 300, appName: "ControlCenter", title: "CC", frame: CGRect(x: 0, y: 0, width: 320, height: 400)),
            RawCGWindowInfo(wid: 31, pid: 301, appName: "BackgroundHelper", title: "", frame: CGRect(x: 10, y: 50, width: 300, height: 300), isRegularApp: false),
            // Backdrop window excluded via excludedWIDs.
            RawCGWindowInfo(wid: 99, pid: 400, appName: "kido-seamless-agent", title: "", frame: display),
            // Popup menu anchored to Finder.
            RawCGWindowInfo(wid: 40, pid: 100, appName: "Finder", title: "", frame: CGRect(x: 120, y: 100, width: 180, height: 220), layer: 101),
            // Tiny square popup -> radius 0.
            RawCGWindowInfo(wid: 41, pid: 100, appName: "Finder", title: "", frame: CGRect(x: 130, y: 110, width: 30, height: 30), layer: 103),
        ]

        let selected = VmmWindowEnumeration.selectWindows(
            rawWindows: raw,
            displayBounds: display,
            frontmostPID: 100,
            selfPID: 999,
            excludedWIDs: [99],
            axTitles: [10: "Desktop"]
        )
        #expect(selected.count == 6)
        #expect(selected[0].candidate.wid == 10)
        #expect(selected[0].candidate.title == "Desktop")
        #expect(selected[0].isFocused)
        #expect(selected[0].cornerRadius == 22)
        #expect(selected[1].candidate.wid == 20)
        #expect(selected[1].candidate.title == "Calculator")
        #expect(selected[1].cornerRadius == 24)
        #expect(selected[2].candidate.wid == 21)
        #expect(selected[2].cornerRadius == 16)
        #expect(selected[3].candidate.wid == 22)
        #expect(selected[3].cornerRadius == 12)
        #expect(selected[4].candidate.wid == 40)
        #expect(selected[4].isPopup)
        #expect(selected[4].parentWID == 10)
        #expect(selected[4].cornerRadius == 8)
        #expect(selected[5].candidate.wid == 41)
        #expect(selected[5].cornerRadius == 0)
    }

    @Test("VmmCanvasTiler packs overlapping windows with 32pt gutter and keeps valid layouts stable")
    func vmmCanvasTilerNonOverlappingPackingAndStability() {
        let display = CGRect(x: 0, y: 0, width: 2560, height: 1600)
        let usable = VmmCanvasTiler.usableCanvasRect(displayBounds: display)
        #expect(usable.minY >= 44)

        // Overlapping Finder + Terminal + Calculator stacked on top of each other.
        let stacked = [
            VmmCanvasTiler.TileWindow(wid: 1, pid: 10, frame: CGRect(x: 100, y: 100, width: 920, height: 440)),
            VmmCanvasTiler.TileWindow(wid: 2, pid: 20, frame: CGRect(x: 140, y: 120, width: 640, height: 420)),
            VmmCanvasTiler.TileWindow(wid: 3, pid: 30, frame: CGRect(x: 180, y: 140, width: 230, height: 408)),
            VmmCanvasTiler.TileWindow(wid: 4, pid: 10, frame: CGRect(x: 150, y: 160, width: 160, height: 200), isPopup: true),
        ]
        let packed = VmmCanvasTiler.pack(windows: stacked, usableRect: usable, gutterPt: 32)
        #expect(packed.count == 4)
        // Popup must never be moved by tiler.
        #expect(!packed[3].needsMove)
        #expect(packed[3].targetFrame == stacked[3].frame)

        // Normal windows must preserve exact size, stay inside usableRect, and have >= 32pt separation.
        let normalRects = packed.prefix(3).map(\.targetFrame)
        for (idx, rect) in normalRects.enumerated() {
            #expect(rect.size == stacked[idx].frame.size)
            #expect(rect.minX >= usable.minX - 0.5)
            #expect(rect.minY >= usable.minY - 0.5)
            #expect(rect.maxX <= usable.maxX + 0.5)
            #expect(rect.maxY <= usable.maxY + 0.5)
        }
        for i in 0..<normalRects.count {
            for j in (i + 1)..<normalRects.count {
                let a = normalRects[i]
                let b = normalRects[j]
                let sepX = max(b.minX - a.maxX, a.minX - b.maxX)
                let sepY = max(b.minY - a.maxY, a.minY - b.maxY)
                #expect(sepX >= 31.5 || sepY >= 31.5)
            }
        }

        // Re-running packer on the settled frames must report zero moves (stability).
        let settledInputs = packed.map {
            VmmCanvasTiler.TileWindow(wid: $0.wid, pid: $0.pid, frame: $0.targetFrame, isPopup: $0.wid == 4)
        }
        let repacked = VmmCanvasTiler.pack(windows: settledInputs, usableRect: usable, gutterPt: 32)
        #expect(repacked.allSatisfy { !$0.needsMove })

        // Verify pixel crop conversion at 2x Retina and mouse coordinate translation into tile space.
        let crop = VmmCanvasTiler.displayCropRectPx(
            windowFramePt: CGRect(x: 100, y: 80, width: 500, height: 300),
            displayBoundsPt: CGRect(x: 0, y: 0, width: 1920, height: 1080),
            displayPixelWidth: 3840,
            displayPixelHeight: 2160,
            scale: 2.0
        )
        #expect(crop == VmmCanvasTiler.PixelCropRect(x: 200, y: 160, w: 1000, h: 600))

        let tilePt = InputEventTranslator.resolvePoint(
            rawX: 42,
            rawY: 18,
            flags: [],
            windowFrame: CGRect(x: 968, y: 44, width: 640, height: 420)
        )
        #expect(tilePt == CGPoint(x: 1010, y: 62))
    }

    @Test("VmmCanvasBackdropMath computes independent multi-window Linux wallpaper slices")
    func vmmCanvasBackdropMultiWindowSlices() {
        let display = CGRect(x: 0, y: 0, width: 2560, height: 1600)
        let tileA = CGRect(x: 16, y: 44, width: 800, height: 440)
        let tileB = CGRect(x: 848, y: 44, width: 600, height: 400)

        let layoutA = VmmCanvasBackdropMath.computeTileLayout(
            wid: 1,
            tileFrameCG: tileA,
            displayBoundsCG: display,
            wallpaperWidthPx: 1920,
            wallpaperHeightPx: 1080,
            hostScreenPosPt: (x: 100, y: 80),
            scale: 1.0,
            bleedPt: 10
        )
        let layoutB = VmmCanvasBackdropMath.computeTileLayout(
            wid: 2,
            tileFrameCG: tileB,
            displayBoundsCG: display,
            wallpaperWidthPx: 1920,
            wallpaperHeightPx: 1080,
            hostScreenPosPt: (x: 900, y: 300),
            scale: 1.0,
            bleedPt: 10
        )
        #expect(layoutA?.intersectsWallpaper == true)
        #expect(layoutB?.intersectsWallpaper == true)
        #expect(layoutA?.wallpaperCropPx == CGRect(x: 90, y: 70, width: 820, height: 460))
        #expect(layoutB?.wallpaperCropPx == CGRect(x: 890, y: 290, width: 620, height: 420))

        // Without WINDOW_POS_SYNC, proportional fallback still produces valid distinct wallpaper slices.
        let fallbackB = VmmCanvasBackdropMath.computeTileLayout(
            wid: 2,
            tileFrameCG: tileB,
            displayBoundsCG: display,
            wallpaperWidthPx: 1920,
            wallpaperHeightPx: 1080,
            hostScreenPosPt: nil,
            scale: 1.0,
            bleedPt: 0
        )
        #expect(fallbackB?.intersectsWallpaper == true)
        #expect(fallbackB?.wallpaperCropPx.width == 600)
        #expect(fallbackB?.wallpaperCropPx.height == 400)
        #expect((fallbackB?.wallpaperCropPx.minX ?? 0) > 0)
    }

    @Test("Fallback titlebar mask excludes traffic lights and preserves left controls across resize")
    func fallbackTitlebarTrafficLightExclusionAndResizePreservation() {
        let frame = CGRect(x: 100, y: 80, width: 640, height: 420)
        let fb = TitlebarHitTest.fallbackMask(windowFrame: frame)
        #expect(fb.dragRects == [WireRect(x: 0, y: 0, w: 640, h: 28)])
        #expect(fb.excludeRects == [WireRect(x: 0, y: 0, w: 78, h: 28)])

        // Clicks on red/yellow/green traffic lights must NOT start a drag; open titlebar MUST.
        #expect(!TitlebarHitTest.isDraggable(x: 20, y: 14, dragRects: fb.dragRects, excludeRects: fb.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 40, y: 14, dragRects: fb.dragRects, excludeRects: fb.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 60, y: 14, dragRects: fb.dragRects, excludeRects: fb.excludeRects))
        #expect(TitlebarHitTest.isDraggable(x: 240, y: 14, dragRects: fb.dragRects, excludeRects: fb.excludeRects))

        // Transient AX error right after a resize must preserve left-anchored exclusions.
        let enumerator = AsyncTitlebarEnumerator()
        let authMask = TitlebarMask(
            dragRects: [WireRect(x: 0, y: 0, w: 640, h: 52)],
            excludeRects: [
                WireRect(x: 12, y: 10, w: 60, h: 16),
                WireRect(x: 84, y: 10, w: 24, h: 20),
                WireRect(x: 580, y: 10, w: 40, h: 20),
            ]
        )
        _ = enumerator.applyEnumerationResult(
            pid: 50,
            wid: 500,
            windowFrame: frame,
            result: .init(mask: authMask, authoritative: true)
        )
        let resized = CGRect(x: 100, y: 80, width: 480, height: 360)
        _ = enumerator.applyEnumerationResult(
            pid: 50,
            wid: 500,
            windowFrame: resized,
            result: .init(mask: TitlebarHitTest.fallbackMask(windowFrame: resized), authoritative: false)
        )
        let afterResize = enumerator.cachedMask(for: 500, windowFrame: resized, isPopup: false)
        #expect(!TitlebarHitTest.isDraggable(x: 20, y: 14, dragRects: afterResize.dragRects, excludeRects: afterResize.excludeRects))
        #expect(!TitlebarHitTest.isDraggable(x: 90, y: 14, dragRects: afterResize.dragRects, excludeRects: afterResize.excludeRects))
        #expect(TitlebarHitTest.isDraggable(x: 320, y: 14, dragRects: afterResize.dragRects, excludeRects: afterResize.excludeRects))
    }

    @Test("Resize bounds unify 80x80 minimum, usable-canvas clamp, modal layers, tight repack, and offscreen crop")
    func vmmNativeResizeModalRepackOffscreenAndAXDedupe() {
        // Shared 80x80 minimum prevents 60-79pt resize from dropping windows out of selectWindows.
        var translator = InputEventTranslator()
        let resizeActions = translator.translateBatch(
            InputEventMessage(wid: 1, kind: .resize, flags: [], a: 40, b: 64, c: 0, d: 0),
            windowFrame: CGRect(x: 0, y: 0, width: 400, height: 300)
        )
        #expect(resizeActions == [.resize(size: CGSize(width: 80, height: 80))])
        let clamped = SeamlessInputInjector.clampedResizeTarget(
            CGSize(width: 5000, height: 64),
            maxSize: CGSize(width: 1888, height: 1020)
        )
        #expect(clamped == CGSize(width: 1888, height: 80))

        // Modal (layer 8), utility (layer 19), and attached sheet handling:
        // - modal panel wid 14 (layer 8) contained in wid 10 classifies as attached child via geometric fallback.
        // - AX-corroborated sheet wid 16 (layer 0, in attachedSheetWIDs) classifies as attached child of wid 10.
        // - standard window wid 15 (layer 0, e.g. Cmd+N centered inside maximized wid 10, NOT in
        //   attachedSheetWIDs) MUST stay an independent normal toplevel.
        let display = CGRect(x: 0, y: 0, width: 1920, height: 1080)
        let raw: [RawCGWindowInfo] = [
            RawCGWindowInfo(wid: 14, pid: 100, appName: "Finder", title: "SaveSheet", frame: CGRect(x: 310, y: 120, width: 260, height: 200), layer: VmmWindowEnumeration.modalPanelLayer),
            RawCGWindowInfo(wid: 16, pid: 100, appName: "Finder", title: "PrintSheet", frame: CGRect(x: 300, y: 110, width: 280, height: 220), layer: 0),
            RawCGWindowInfo(wid: 15, pid: 100, appName: "Finder", title: "NewWindow", frame: CGRect(x: 30, y: 60, width: 240, height: 200), layer: 0),
            RawCGWindowInfo(wid: 10, pid: 100, appName: "Finder", title: "Home", frame: CGRect(x: 20, y: 50, width: 600, height: 400), layer: 0),
            RawCGWindowInfo(wid: 11, pid: 100, appName: "Finder", title: "Alert", frame: CGRect(x: 1100, y: 100, width: 420, height: 280), layer: VmmWindowEnumeration.modalPanelLayer),
            RawCGWindowInfo(wid: 12, pid: 100, appName: "Finder", title: "Inspector", frame: CGRect(x: 700, y: 100, width: 260, height: 340), layer: VmmWindowEnumeration.utilityPanelLayer),
            RawCGWindowInfo(wid: 13, pid: 100, appName: "Finder", title: "TooSmall", frame: CGRect(x: 40, y: 50, width: 120, height: 79), layer: 0),
        ]
        let selected = VmmWindowEnumeration.selectWindows(
            rawWindows: raw,
            displayBounds: display,
            frontmostPID: 100,
            selfPID: 999,
            attachedSheetWIDs: [16]
        )
        #expect(selected.map(\.candidate.wid) == [14, 16, 15, 10, 11, 12])
        #expect(selected[0].isPopup == true && selected[0].parentWID == 10)
        #expect(selected[1].isPopup == true && selected[1].parentWID == 10)
        #expect(selected[2].isPopup == false && selected[2].parentWID == 0 && selected[2].isFocused == true)
        #expect(selected[3].isPopup == false && selected[3].parentWID == 0)
        #expect(selected[4].isPopup == false && selected[4].parentWID == 0)
        #expect(selected[5].isPopup == false && selected[5].parentWID == 0)

        // Tight 4-window layout (450/450/500/500 x 300 on 1000x640) must repack with zero overlap.
        let tightUsable = CGRect(x: 0, y: 0, width: 1000, height: 640)
        let four = [
            VmmCanvasTiler.TileWindow(wid: 1, pid: 1, frame: CGRect(x: 0, y: 0, width: 450, height: 300)),
            VmmCanvasTiler.TileWindow(wid: 2, pid: 2, frame: CGRect(x: 10, y: 10, width: 450, height: 300)),
            VmmCanvasTiler.TileWindow(wid: 3, pid: 3, frame: CGRect(x: 20, y: 20, width: 500, height: 300)),
            VmmCanvasTiler.TileWindow(wid: 4, pid: 4, frame: CGRect(x: 30, y: 30, width: 500, height: 300)),
        ]
        let packed = VmmCanvasTiler.pack(windows: four, usableRect: tightUsable, gutterPt: 32)
        for i in 0..<packed.count {
            for j in (i + 1)..<packed.count {
                #expect(!packed[i].targetFrame.intersects(packed[j].targetFrame))
            }
        }

        // Oversize zoomed window inside displayBounds must NOT be pushed to usableRect.min (16, 44)
        // and must anchor before smaller movable windows so movable windows pack out of its way.
        let fullDisp = CGRect(x: 0, y: 0, width: 1280, height: 800)
        let usable = CGRect(x: 16, y: 44, width: 1248, height: 740)
        let zoomed = VmmCanvasTiler.TileWindow(wid: 20, pid: 2, frame: CGRect(x: 0, y: 25, width: 1280, height: 775))
        let small = VmmCanvasTiler.TileWindow(wid: 21, pid: 3, frame: CGRect(x: 100, y: 100, width: 300, height: 200))
        let zoomedPacked = VmmCanvasTiler.pack(
            windows: [small, zoomed],
            usableRect: usable,
            gutterPt: 32,
            displayBounds: fullDisp
        )
        let zoomedRes = zoomedPacked.first(where: { $0.wid == 20 })!
        #expect(!zoomedRes.needsMove)
        #expect(zoomedRes.targetFrame == zoomed.frame)
        let tallOversize = VmmCanvasTiler.TileWindow(wid: 22, pid: 4, frame: CGRect(x: 0, y: 25, width: 600, height: 775))
        let tallPacked = VmmCanvasTiler.pack(
            windows: [small, tallOversize],
            usableRect: usable,
            gutterPt: 32,
            displayBounds: fullDisp
        )
        let tallRes = tallPacked.first(where: { $0.wid == 22 })!
        let smallRes = tallPacked.first(where: { $0.wid == 21 })!
        #expect(!tallRes.needsMove && tallRes.targetFrame == tallOversize.frame)
        #expect(smallRes.needsMove && !smallRes.targetFrame.intersects(tallRes.targetFrame))

        // Wholly right/bottom-offscreen windows must return nil (never a bogus 1px edge crop).
        #expect(VmmCanvasTiler.displayCropRectPx(
            windowFramePt: CGRect(x: 1920, y: 100, width: 400, height: 300),
            displayBoundsPt: display,
            displayPixelWidth: 1920,
            displayPixelHeight: 1080,
            scale: 1.0
        ) == nil)
        #expect(VmmCanvasTiler.displayCropRectPx(
            windowFramePt: CGRect(x: 100, y: 1080, width: 400, height: 300),
            displayBoundsPt: display,
            displayPixelWidth: 1920,
            displayPixelHeight: 1080,
            scale: 1.0
        ) == nil)

        // AX title query dedupe + negative-cache cooldown + metadata refresh + generation fence.
        let pids = AXWindowPositioner.selectTitlePIDsToQuery(
            requestedPIDs: [10, 20, 30],
            pendingPIDs: [10],
            lastAttemptByPID: [20: 1000, 30: 100],
            nowMs: 2500,
            cooldownMs: 2000
        )
        #expect(pids == [30])
        let pos = AXWindowPositioner()
        pos.markPIDForMetadataRefresh(42)
        #expect(pos.pendingMetadataRefreshPIDs().contains(42))
        let g0 = pos.currentGeneration()
        pos.reset()
        #expect(pos.currentGeneration() != g0)
        #expect(pos.pendingMetadataRefreshPIDs().isEmpty)
    }

    @Test("App-aware fallback masks, HelloMessage ax_trusted, and vmm-native 50ms poll default")
    func appAwareFallbackMasksHelloAxTrustedAndVmmNativePollInterval() throws {
        // Tahoe toolbar chrome app (Finder) uses 56pt top drag band with 28pt traffic-light exclusion.
        let finderFrame = CGRect(x: 500, y: 185, width: 920, height: 600)
        let finderMask = TitlebarHitTest.fallbackMask(windowFrame: finderFrame, appName: "Finder")
        #expect(finderMask.dragRects == [WireRect(x: 0, y: 0, w: 920, h: 56)])
        #expect(finderMask.excludeRects == [WireRect(x: 0, y: 0, w: 78, h: 28)])

        // Calculator gets two whole-window rects ([0,0,w,28] + [0,28,w,h-28]) so clicks replay
        // cleanly while >=5px drags move on Linux without shifting Calculator inside macOS.
        let calcFrame = CGRect(x: 120, y: 192, width: 230, height: 408)
        let calcMask = TitlebarHitTest.fallbackMask(windowFrame: calcFrame, appName: "Calculator")
        #expect(calcMask.dragRects == [
            WireRect(x: 0, y: 0, w: 230, h: 28),
            WireRect(x: 0, y: 28, w: 230, h: 380),
        ])
        #expect(calcMask.excludeRects == [WireRect(x: 0, y: 0, w: 78, h: 28)])
        #expect(VmmWindowEnumeration.tahoeConcentricCompactApps.contains("Calculator"))

        // Standard apps (Terminal, dialogs) retain the 28pt top band.
        let termFrame = CGRect(x: 500, y: 691, width: 552, height: 364)
        let termMask = TitlebarHitTest.fallbackMask(windowFrame: termFrame, appName: "Terminal")
        #expect(termMask.dragRects == [WireRect(x: 0, y: 0, w: 552, h: 28)])
        #expect(termMask.excludeRects == [WireRect(x: 0, y: 0, w: 78, h: 28)])

        // AsyncTitlebarEnumerator preserves app-aware fallback mask across non-authoritative updates and resizes.
        let enumerator = AsyncTitlebarEnumerator()
        #expect(enumerator.cachedMask(for: 601, windowFrame: finderFrame, isPopup: false, appName: "Finder") == finderMask)
        _ = enumerator.applyEnumerationResult(
            pid: 100,
            wid: 601,
            windowFrame: finderFrame,
            result: .init(mask: finderMask, authoritative: false),
            appName: "Finder"
        )
        let resizedFinder = CGRect(x: 500, y: 185, width: 700, height: 500)
        let afterResize = enumerator.cachedMask(for: 601, windowFrame: resizedFinder, isPopup: false)
        #expect(afterResize.dragRects == [WireRect(x: 0, y: 0, w: 700, h: 56)])

        // HelloMessage emits ax_trusted boolean while remaining backwards compatible when omitted.
        let helloFalse = HelloMessage(
            vmID: "vm-zero-ax",
            mode: AgentCaptureMode.vmmNative.rawValue,
            axTrusted: false
        )
        let encoded = try helloFalse.encodeFrame()
        let jsonStr = try #require(String(data: encoded.payload, encoding: .utf8))
        #expect(jsonStr.contains(#""ax_trusted":false"#))
        #expect(try HelloMessage.decode(from: encoded.payload).axTrusted == false)

        let legacy = Data(#"{"version":1,"vm_id":"old","scale":1.0,"supports_path_a_lite":false}"#.utf8)
        #expect(try HelloMessage.decode(from: legacy).axTrusted == nil)

        // AgentConfig defaults pollIntervalMs to 50ms in vmm-native mode and 250ms in scstream mode.
        #expect(AgentConfig(mode: .vmmNative).pollIntervalMs == 50)
        #expect(AgentConfig(mode: .scStream).pollIntervalMs == 250)
        #expect(AgentConfig(mode: .vmmNative, pollIntervalMs: 120).pollIntervalMs == 120)
    }
}

private final class LockedBox<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T?

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }

    func get() -> T? {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}
