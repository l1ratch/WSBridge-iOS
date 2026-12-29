import Foundation
import Network
import CommonCrypto
import Security

/// Клиент `FakeTLS MTProto` (`ee`-ссылки) поверх TCP с фрагментацией `ClientHello`.
///
/// Как работает:
/// 1. Открывает TCP-соединение с `TCP_NODELAY = true`.
/// 2. Генерирует `TLS 1.3 ClientHello` с `SNI = fakeTLSSNI` и HMAC-меткой от 16-байтового ключа.
/// 3. При включённой фрагментации режет `ClientHello` прямо посреди `SNI` (2 сегмента + пауза).
/// 4. Принимает `ServerHello` + `ChangeCipherSpec` + `ApplicationData` и проверяет HMAC сервера.
/// 5. Генерирует новый внутренний `obfuscated2` init с ключом прокси (`SHA256(key + secret16)`),
///    перешифровывая поток клиента через `AES-256-CTR` (1:1 байт в байт, без разбора границ пакетов).
/// 6. Оборачивает поток в TLS `ApplicationData`-записи (`0x17 0x03 0x03 <len>`).
final class FakeTLSMTProtoClient {
    private static let handshakeTimeout: TimeInterval = 7
    private static let maxTLSRecordPayload = 16384

    private let connId: UInt32
    private let endpoint: ProxyEndpoint
    private let secret16: Data
    private let sni: String
    private let fragmentEnabled: Bool
    private let splitMode: HandshakeFragmenter.SplitMode
    private let delayPreset: HandshakeFragmenter.DelayPreset
    private let queue = DispatchQueue(label: "com.l1ratch.WSBridge.faketls")

    private var conn: NWConnection?
    private var closed = false
    private var handshakeDone = false
    private var pendingPlain = Data()
    private var tlsRecvBuffer = Data()

    // Двойной AES-256-CTR мост: client <-> proxy
    private var clientRxCipher: AESCTR?
    private var clientTxCipher: AESCTR?
    private var proxyTxCipher: AESCTR?
    private var proxyRxCipher: AESCTR?

    // Конвертация abridged (0xEFEFEFEF) от Telegram iOS <-> padded_intermediate (0xDDDDDDDD)
    // для FakeTLS `ee`-прокси (именно 0xDDDDDDDD шлёт официальный клиент Telegram с `ee`).
    private var translateAbridgedToPadded = false
    private var clientPlainRecvBuf = Data()
    private var proxyPlainRecvBuf = Data()

    private var onData: ((Data) -> Void)?
    private var onClose: (() -> Void)?
    private var onReady: (() -> Void)?

    init?(
        connId: UInt32 = 0,
        endpoint: ProxyEndpoint,
        clientInit: Data,
        parsedInit: InitParser.ParsedInit,
        fragmentEnabled: Bool,
        splitMode: HandshakeFragmenter.SplitMode = .enhanced,
        delayPreset: HandshakeFragmenter.DelayPreset
    ) {
        guard endpoint.kind == .mtprotoFakeTLS,
              let secret16 = endpoint.mtprotoSecret,
              secret16.count == 16,
              let sni = endpoint.fakeTLSSNI, !sni.isEmpty,
              let nwPort = NWEndpoint.Port(rawValue: endpoint.port) else {
            return nil
        }
        self.connId = connId
        self.endpoint = endpoint
        self.secret16 = secret16
        self.sni = sni
        self.fragmentEnabled = fragmentEnabled
        self.splitMode = splitMode
        self.delayPreset = delayPreset
        _ = nwPort

        // Инициализация клиентской стороны AES-CTR (после 64-байтового init).
        let initBytes = [UInt8](clientInit.prefix(InitParser.handshakeLen))
        let clientRx = AESCTR(key: parsedInit.key, iv: parsedInit.iv)
        clientRx?.fastForward(InitParser.handshakeLen)
        let revClient = Data(initBytes[8..<56].reversed())
        let clientTx = AESCTR(key: Data(revClient[0..<32]), iv: Data(revClient[32..<48]))
        guard let cRx = clientRx, let cTx = clientTx else { return nil }
        self.clientRxCipher = cRx
        self.clientTxCipher = cTx

        // Сохраняем параметры для генерации proxyInit при старте.
        self.protoTag = parsedInit.protoTag
        self.dcIdxRaw = parsedInit.dcIdxRaw
        self.translateAbridgedToPadded = (parsedInit.protoTag == 0xEFEFEFEF)
        self.proxyProtoTag = self.translateAbridgedToPadded ? 0xDDDDDDDD : parsedInit.protoTag
    }

    private let protoTag: UInt32
    private let proxyProtoTag: UInt32
    private let dcIdxRaw: Int16

    func start(
        onReady: @escaping () -> Void,
        onData: @escaping (Data) -> Void,
        onClose: @escaping () -> Void
    ) {
        self.onReady = onReady
        self.onData = onData
        self.onClose = onClose

        guard let nwPort = NWEndpoint.Port(rawValue: endpoint.port) else {
            onClose()
            return
        }
        let params = HandshakeFragmenter.makeTCPParameters(noDelay: true)
        let conn = NWConnection(host: NWEndpoint.Host(endpoint.host), port: nwPort, using: params)
        self.conn = conn

        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.beginFakeTLSHandshake(conn: conn)
            case .failed(let err):
                self.finish("tcp_failed:\(err)")
            case .cancelled:
                self.finish("tcp_cancelled")
            default:
                break
            }
        }
        conn.start(queue: queue)

        queue.asyncAfter(deadline: .now() + Self.handshakeTimeout) { [weak self] in
            guard let self, !self.closed, !self.handshakeDone else { return }
            self.finish("hs_timeout")
        }
    }

    /// Отправка уже зашифрованных Telegram iOS байтов (после первых 64 байт init).
    func sendClientBytes(_ encryptedFromClient: Data) {
        queue.async { [weak self] in
            guard let self, !self.closed, !encryptedFromClient.isEmpty else { return }
            guard let plain = self.clientRxCipher?.update(encryptedFromClient) else {
                self.finish()
                return
            }
            if !self.handshakeDone {
                self.pendingPlain.append(plain)
                return
            }
            self.sendProxyPlain(plain)
        }
    }

    func close() {
        queue.async { [weak self] in
            self?.finish()
        }
    }

    // MARK: - FakeTLS Handshake

    private func beginFakeTLSHandshake(conn: NWConnection) {
        guard !closed else { return }
        let (hello, clientRandom) = Self.buildClientHello(sni: sni, secret16: secret16)
        let sendDone: (Error?) -> Void = { [weak self] err in
            guard let self, !self.closed else { return }
            if let err {
                self.finish("hs_send_err:\(err)")
                return
            }
            self.readServerHandshake(conn: conn, clientRandom: clientRandom, acc: Data())
        }
        if fragmentEnabled {
            let chunks = HandshakeFragmenter.splitTLSClientHelloChunks(hello, mode: splitMode)
            HandshakeFragmenter.sendChunks(
                conn: conn,
                chunks: chunks,
                splitMode: splitMode,
                delayPreset: delayPreset,
                forSOCKS5: false,
                queue: queue,
                completion: sendDone
            )
        } else {
            conn.send(content: hello, completion: .contentProcessed(sendDone))
        }
    }

    private func readServerHandshake(conn: NWConnection, clientRandom: Data, acc: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, err in
            guard let self, !self.closed else { return }
            if let err {
                self.finish("hs_rx_err:\(err)")
                return
            }
            var buf = acc
            if let data, !data.isEmpty { buf.append(data) }

            // Ждём минимум 3 TLS-записи: ServerHello (0x16), CCS (0x14), AppData (0x17).
            if let parsed = Self.parseServerHandshake(buf) {
                guard Self.verifyServerHandshake(
                    clientRandom: clientRandom,
                    secret16: self.secret16,
                    handshakeBytes: parsed.handshakeBytes,
                    serverRandomRange: parsed.serverRandomRange
                ) else {
                    self.finish("hs_hmac_fail")
                    return
                }
                guard let proxyInit = self.makeProxyInit() else {
                    self.finish("init_fail")
                    return
                }
                self.handshakeDone = true
                // Остаток после 3 записей мог уже содержать MTProto-данные.
                if parsed.consumed < buf.count {
                    self.tlsRecvBuffer.append(buf.subdata(in: parsed.consumed..<buf.count))
                }
                // Стандартный FakeTLS (ee): клиент обязан отправить ChangeCipherSpec
                // перед первым ApplicationData-кадром (mtg/telemt/mtprotoproxy).
                var out = Data([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
                out.append(Self.wrapTLSRecord(proxyInit))
                let buffered = self.pendingPlain
                self.pendingPlain = Data()
                let proxyPayload = self.translateClientPlain(buffered)
                if !proxyPayload.isEmpty, let enc = self.proxyTxCipher?.update(proxyPayload) {
                    out.append(Self.wrapTLSRecords(enc))
                }
                EventLog.upBytes += UInt64(out.count)
                EventLog.append("ft:c\(self.connId):tx:buf=\(proxyPayload.count)B:dc=\(self.dcIdxRaw):p=0x\(String(self.proxyProtoTag, radix: 16))")
                conn.send(content: out, completion: .contentProcessed { [weak self] sendErr in
                    guard let self, !self.closed else { return }
                    if let sendErr {
                        self.finish("init_send_err:\(sendErr)")
                        return
                    }
                    self.onReady?()
                    self.drainTLSBuffer()
                    self.receiveLoop(conn: conn)
                })
                return
            }
            if isComplete || buf.count > 65536 {
                self.finish("hs_eof:len=\(buf.count)")
                return
            }
            self.readServerHandshake(conn: conn, clientRandom: clientRandom, acc: buf)
        }
    }

    private func receiveLoop(conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self, !self.closed else { return }
            if let data, !data.isEmpty {
                self.tlsRecvBuffer.append(data)
                self.drainTLSBuffer()
            }
            if let err {
                self.finish("rx_err:\(err)")
            } else if isComplete || data == nil {
                self.finish("rx_eof")
            } else {
                self.receiveLoop(conn: conn)
            }
        }
    }

    private func drainTLSBuffer() {
        while tlsRecvBuffer.count >= 5 {
            let type = tlsRecvBuffer[tlsRecvBuffer.startIndex]
            let len = (Int(tlsRecvBuffer[tlsRecvBuffer.startIndex + 3]) << 8)
                | Int(tlsRecvBuffer[tlsRecvBuffer.startIndex + 4])
            guard tlsRecvBuffer.count >= 5 + len else { break }
            let start = tlsRecvBuffer.startIndex + 5
            let payload = tlsRecvBuffer.subdata(in: start..<(start + len))
            tlsRecvBuffer.removeSubrange(tlsRecvBuffer.startIndex..<(start + len))

            switch type {
            case 0x17: // ApplicationData
                guard !payload.isEmpty else { continue }
                guard let plain = proxyRxCipher?.update(payload) else {
                    finish("rx_decrypt_fail")
                    return
                }
                let clientPlain = translateProxyPlain(plain)
                guard !clientPlain.isEmpty else { continue }
                guard let toClient = clientTxCipher?.update(clientPlain) else {
                    finish("rx_encrypt_fail")
                    return
                }
                onData?(toClient)
            case 0x14: // ChangeCipherSpec
                continue
            default:
                finish("rx_tls_type:\(type):len=\(len)")
                return
            }
        }
    }

    private func sendProxyPlain(_ plain: Data) {
        guard let conn, !closed else { return }
        let outPlain = translateClientPlain(plain)
        guard !outPlain.isEmpty else { return }
        guard let enc = proxyTxCipher?.update(outPlain) else {
            finish("tx_encrypt_fail")
            return
        }
        let records = Self.wrapTLSRecords(enc)
        EventLog.upBytes += UInt64(records.count)
        conn.send(content: records, completion: .contentProcessed { [weak self] err in
            if let err {
                self?.finish("tx_send_err:\(err)")
            }
        })
    }

    // MARK: - abridged (0xEFEFEFEF) <-> padded_intermediate (0xDDDDDDDD)

    private func translateClientPlain(_ data: Data) -> Data {
        guard translateAbridgedToPadded else { return data }
        clientPlainRecvBuf.append(data)
        var out = Data()
        while !clientPlainRecvBuf.isEmpty {
            let s = clientPlainRecvBuf.startIndex
            let first = clientPlainRecvBuf[s]
            let lenField = first & 0x7F
            let headerLen: Int
            let payloadLen: Int
            if lenField < 0x7F {
                headerLen = 1
                payloadLen = Int(lenField) * 4
            } else {
                guard clientPlainRecvBuf.count >= 4 else { break }
                headerLen = 4
                let w = Int(clientPlainRecvBuf[s + 1])
                    | (Int(clientPlainRecvBuf[s + 2]) << 8)
                    | (Int(clientPlainRecvBuf[s + 3]) << 16)
                payloadLen = w * 4
            }
            guard clientPlainRecvBuf.count >= headerLen + payloadLen else { break }
            let payload = clientPlainRecvBuf.subdata(in: (s + headerLen)..<(s + headerLen + payloadLen))
            clientPlainRecvBuf.removeSubrange(s..<(s + headerLen + payloadLen))

            let padLen = Int.random(in: 0...15)
            let totalLen = UInt32(payload.count + padLen)
            out.append(UInt8(totalLen & 0xFF))
            out.append(UInt8((totalLen >> 8) & 0xFF))
            out.append(UInt8((totalLen >> 16) & 0xFF))
            out.append(UInt8((totalLen >> 24) & 0xFF))
            out.append(payload)
            if padLen > 0 {
                out.append(contentsOf: Self.randomBytes(padLen))
            }
        }
        return out
    }

    private func translateProxyPlain(_ data: Data) -> Data {
        guard translateAbridgedToPadded else { return data }
        proxyPlainRecvBuf.append(data)
        var out = Data()
        while proxyPlainRecvBuf.count >= 4 {
            let s = proxyPlainRecvBuf.startIndex
            let rawLen = UInt32(proxyPlainRecvBuf[s])
                | (UInt32(proxyPlainRecvBuf[s + 1]) << 8)
                | (UInt32(proxyPlainRecvBuf[s + 2]) << 16)
                | (UInt32(proxyPlainRecvBuf[s + 3]) << 24)
            let quickAck = (rawLen & 0x80000000) != 0
            let frameLen = Int(rawLen & 0x7FFFFFFF)
            guard proxyPlainRecvBuf.count >= 4 + frameLen else { break }
            // MTProto payload всегда кратен 4 байтам; остаток — случайный padding.
            let alignedLen = frameLen & ~3
            let payload = proxyPlainRecvBuf.subdata(in: (s + 4)..<(s + 4 + alignedLen))
            proxyPlainRecvBuf.removeSubrange(s..<(s + 4 + frameLen))

            let words = payload.count / 4
            let flag: UInt8 = quickAck ? 0x80 : 0x00
            if words < 0x7F {
                out.append(UInt8(words) | flag)
            } else {
                out.append(0x7F | flag)
                out.append(UInt8(words & 0xFF))
                out.append(UInt8((words >> 8) & 0xFF))
                out.append(UInt8((words >> 16) & 0xFF))
            }
            out.append(payload)
        }
        return out
    }

    private func finish(_ reason: String = "close") {
        guard !closed else { return }
        closed = true
        EventLog.append("ft:c\(connId):\(reason)")
        conn?.cancel()
        conn = nil
        onClose?()
        onClose = nil
        onData = nil
        onReady = nil
    }

    // MARK: - Inner obfuscated2 init for proxy

    private func makeProxyInit() -> Data? {
        var initBytes = Self.randomBytes(64)
        // Избегаем зарезервированных первых байтов MTProto/HTTP.
        while initBytes[0] == 0xEF
                || initBytes.starts(with: [0x48, 0x45, 0x41, 0x44]) // HEAD
                || initBytes.starts(with: [0x50, 0x4F, 0x53, 0x54]) // POST
                || initBytes.starts(with: [0x47, 0x45, 0x54, 0x20]) // GET
                || initBytes.starts(with: [0xEE, 0xEE, 0xEE, 0xEE])
                || initBytes.starts(with: [0xDD, 0xDD, 0xDD, 0xDD])
                || initBytes[4..<8].elementsEqual([0, 0, 0, 0]) {
            initBytes = Self.randomBytes(64)
        }
        let txPreKey = Data(initBytes[8..<40])
        let txIV = Data(initBytes[40..<56])
        let rev = Data(initBytes[8..<56].reversed())
        let rxPreKey = Data(rev[0..<32])
        let rxIV = Data(rev[32..<48])

        let txKey = Self.sha256(txPreKey + secret16)
        let rxKey = Self.sha256(rxPreKey + secret16)

        guard let txCipher = AESCTR(key: txKey, iv: txIV),
              let rxCipher = AESCTR(key: rxKey, iv: rxIV) else {
            return nil
        }

        // Помещаем proto_tag (0xDDDDDDDD для FakeTLS `ee`) и dc_idx на смещения 56..62 и шифруем.
        initBytes[56] = UInt8(proxyProtoTag & 0xFF)
        initBytes[57] = UInt8((proxyProtoTag >> 8) & 0xFF)
        initBytes[58] = UInt8((proxyProtoTag >> 16) & 0xFF)
        initBytes[59] = UInt8((proxyProtoTag >> 24) & 0xFF)
        let dcU = UInt16(bitPattern: dcIdxRaw)
        initBytes[60] = UInt8(dcU & 0xFF)
        initBytes[61] = UInt8((dcU >> 8) & 0xFF)

        // Шифруем все 64 байта одним блочно-выровненным вызовом (4 × 16B),
        // чтобы CommonCrypto CTR гарантированно остался ровно на смещении 64.
        guard let fullEnc = txCipher.update(Data(initBytes)) else { return nil }
        let encBytes = [UInt8](fullEnc)
        for i in 0..<8 { initBytes[56 + i] = encBytes[56 + i] }

        // txCipher теперь ровно на позиции 64; rxCipher на позиции 0.
        self.proxyTxCipher = txCipher
        self.proxyRxCipher = rxCipher
        return Data(initBytes)
    }

    // MARK: - TLS Record / ClientHello builders

    private static func wrapTLSRecords(_ data: Data) -> Data {
        if data.count <= maxTLSRecordPayload {
            return wrapTLSRecord(data)
        }
        var out = Data()
        var off = 0
        while off < data.count {
            let end = min(off + maxTLSRecordPayload, data.count)
            out.append(wrapTLSRecord(data.subdata(in: off..<end)))
            off = end
        }
        return out
    }

    private static func wrapTLSRecord(_ payload: Data) -> Data {
        var out = Data(capacity: 5 + payload.count)
        out.append(0x17)
        out.append(0x03)
        out.append(0x03)
        out.append(UInt8((payload.count >> 8) & 0xFF))
        out.append(UInt8(payload.count & 0xFF))
        out.append(payload)
        return out
    }

    /// Строит `TLS 1.3 ClientHello` с валидным HMAC-SHA256 в поле `random`.
    static func buildClientHello(sni: String, secret16: Data) -> (record: Data, clientRandom: Data) {
        let sniBytes = [UInt8](sni.utf8)
        let greaseValues: [UInt16] = [
            0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
            0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA
        ]
        let greaseCipher = greaseValues.randomElement()!
        let greaseGroup = greaseValues.randomElement()!
        let greaseVer = greaseValues.randomElement()!

        // 0x0000: server_name (SNI)
        var sniExt = Data()
        let entryLen = 1 + 2 + sniBytes.count
        appendU16(&sniExt, entryLen)
        sniExt.append(0x00) // host_name
        appendU16(&sniExt, sniBytes.count)
        sniExt.append(contentsOf: sniBytes)

        // 0x000a: supported_groups (GREASE, x25519, secp256r1, secp384r1)
        var groups = Data()
        appendU16(&groups, 8)
        appendU16(&groups, Int(greaseGroup))
        appendU16(&groups, 0x001D)
        appendU16(&groups, 0x0017)
        appendU16(&groups, 0x0018)

        // 0x0010: ALPN (h2, http/1.1)
        var alpn = Data()
        let h2 = [UInt8]("h2".utf8)
        let http11 = [UInt8]("http/1.1".utf8)
        appendU16(&alpn, 1 + h2.count + 1 + http11.count)
        alpn.append(UInt8(h2.count)); alpn.append(contentsOf: h2)
        alpn.append(UInt8(http11.count)); alpn.append(contentsOf: http11)

        // 0x000d: signature_algorithms
        let sigAlgs: [UInt16] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
        var sigBody = Data()
        appendU16(&sigBody, sigAlgs.count * 2)
        for s in sigAlgs { appendU16(&sigBody, Int(s)) }

        // 0x002b: supported_versions (GREASE, TLS 1.3, TLS 1.2)
        var supVer = Data([0x06])
        appendU16(&supVer, Int(greaseVer))
        appendU16(&supVer, 0x0304)
        appendU16(&supVer, 0x0303)

        // 0x0033: key_share (GREASE 1B + x25519 random 32B)
        let pubKey = randomBytes(32)
        var ks = Data()
        appendU16(&ks, (2 + 2 + 1) + (2 + 2 + 32))
        appendU16(&ks, Int(greaseGroup))
        appendU16(&ks, 1)
        ks.append(0x00)
        appendU16(&ks, 0x001D)
        appendU16(&ks, 32)
        ks.append(contentsOf: pubKey)

        var extList: [(Int, Data)] = [
            (0x0000, sniExt),
            (0x0017, Data()),
            (0xFF01, Data([0x00])),
            (0x000A, groups),
            (0x000B, Data([0x01, 0x00])),
            (0x0010, alpn),
            (0x000D, sigBody),
            (0x002B, supVer),
            (0x002D, Data([0x01, 0x01])),
            (0x0033, ks),
        ]
        extList.shuffle()

        var exts = Data()
        for (extType, extBody) in extList {
            appendExt(&exts, type: extType, body: extBody)
        }

        // Handshake body
        var body = Data()
        body.append(contentsOf: [0x03, 0x03]) // legacy_version TLS 1.2
        body.append(Data(repeating: 0, count: 32)) // random placeholder
        let sessionID = randomBytes(32)
        body.append(UInt8(sessionID.count))
        body.append(contentsOf: sessionID)

        let ciphers: [UInt16] = [
            greaseCipher,
            0x1301, 0x1302, 0x1303,
            0xC02B, 0xC02F, 0xC02C, 0xC030,
            0xCCA9, 0xCCA8, 0xC013, 0xC014
        ]
        appendU16(&body, ciphers.count * 2)
        for c in ciphers { appendU16(&body, Int(c)) }
        body.append(contentsOf: [0x01, 0x00]) // compression: null

        // Добиваем padding до правдоподобных ~517 байт.
        let currentTotal = 5 + 4 + body.count + 2 + exts.count
        if currentTotal < 513 {
            let padLen = 513 - currentTotal - 4
            if padLen > 0 {
                appendExt(&exts, type: 0x0015, body: Data(repeating: 0, count: padLen))
            }
        }
        appendU16(&body, exts.count)
        body.append(exts)

        // Handshake header
        var hs = Data()
        hs.append(0x01) // ClientHello
        hs.append(UInt8((body.count >> 16) & 0xFF))
        hs.append(UInt8((body.count >> 8) & 0xFF))
        hs.append(UInt8(body.count & 0xFF))
        hs.append(body)

        // TLS record header
        var record = Data()
        record.append(contentsOf: [0x16, 0x03, 0x01])
        appendU16(&record, hs.count)
        record.append(hs)

        // Вычисляем HMAC-SHA256 с нулевым random, затем XOR timestamp в последние 4 байта.
        var digest = [UInt8](hmacSHA256(key: secret16, data: record))
        let ts = UInt32(Date().timeIntervalSince1970)
        digest[28] ^= UInt8(ts & 0xFF)
        digest[29] ^= UInt8((ts >> 8) & 0xFF)
        digest[30] ^= UInt8((ts >> 16) & 0xFF)
        digest[31] ^= UInt8((ts >> 24) & 0xFF)

        record.replaceSubrange(11..<43, with: digest)
        return (record, Data(digest))
    }

    private struct ParsedServerHello {
        let handshakeBytes: Data
        let serverRandomRange: Range<Int>
        let consumed: Int
    }

    private static func parseServerHandshake(_ data: Data) -> ParsedServerHello? {
        var offset = 0
        var seenServerHello = false
        var seenCCS = false
        var seenAppData = false
        var serverRandomRange: Range<Int>?

        while offset + 5 <= data.count {
            let type = data[offset]
            let len = (Int(data[offset + 3]) << 8) | Int(data[offset + 4])
            guard offset + 5 + len <= data.count else { return nil }
            if !seenServerHello {
                guard type == 0x16, len >= 38 else { return nil }
                seenServerHello = true
                serverRandomRange = (offset + 11)..<(offset + 43)
            } else if !seenCCS {
                guard type == 0x14 else { return nil }
                seenCCS = true
            } else if !seenAppData {
                guard type == 0x17 else { return nil }
                seenAppData = true
                offset += 5 + len
                break
            }
            offset += 5 + len
        }
        guard seenServerHello, seenCCS, seenAppData, let range = serverRandomRange else {
            return nil
        }
        return ParsedServerHello(
            handshakeBytes: data.subdata(in: 0..<offset),
            serverRandomRange: range,
            consumed: offset
        )
    }

    private static func verifyServerHandshake(
        clientRandom: Data,
        secret16: Data,
        handshakeBytes: Data,
        serverRandomRange: Range<Int>
    ) -> Bool {
        let serverRandom = handshakeBytes.subdata(in: serverRandomRange)
        var zeroed = handshakeBytes
        zeroed.replaceSubrange(serverRandomRange, with: Data(repeating: 0, count: 32))
        let expected = hmacSHA256(key: secret16, data: clientRandom + zeroed)
        return serverRandom == expected
    }

    // MARK: - Helpers

    private static func appendU16(_ d: inout Data, _ v: Int) {
        d.append(UInt8((v >> 8) & 0xFF))
        d.append(UInt8(v & 0xFF))
    }

    private static func appendExt(_ d: inout Data, type: Int, body: Data) {
        appendU16(&d, type)
        appendU16(&d, body.count)
        d.append(body)
    }

    private static func randomBytes(_ count: Int) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return bytes
    }

    private static func sha256(_ data: Data) -> Data {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes { ptr in
            _ = CC_SHA256(ptr.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash)
    }

    private static func hmacSHA256(key: Data, data: Data) -> Data {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        key.withUnsafeBytes { kPtr in
            data.withUnsafeBytes { dPtr in
                CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256),
                       kPtr.baseAddress, key.count,
                       dPtr.baseAddress, data.count,
                       &mac)
            }
        }
        return Data(mac)
    }
}
