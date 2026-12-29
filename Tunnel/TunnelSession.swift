import Foundation
import Network

/// Оркестратор одного соединения: lwIP TCP ↔ WS к kws-гейтвею.
/// Парсит init, коннектится к kws{dc}, мостит байты через MsgSplitter.
///
/// ponytail: ВСЕ lwIP-операции (write, close) идут через shared serial-очередь.
/// WS-колбэки приходят с потока URLSession — без очереди будет гонка.
class TunnelSession {
    let connId: UInt32
    let dcIP: UInt32
    let workerDomain: String?
    /// Прокси-режим: домен из TLS SNI (вариант B, реальные IP)
    /// ходит через SOCKS5/HTTP-прокси.
    let proxyEndpoint: ProxyEndpoint?
    /// Прокси для SNI-фолбэка (общий с FakeIP-режимом).
    let sniProxyEndpoint: ProxyEndpoint?
    /// Исходный порт назначения (из C-моста), нужен для DIRECT и CONNECT.
    let dstPort: UInt16
    /// Решение по SNI уже принято (чтобы не парсить каждый пакет).
    private var sniResolved = false
    /// Байты, накопленные до решения по SNI. Уйдут следом без потерь.
    private var sniPending = Data()
    /// Прямой исходящий поток, когда SNI НЕ в списке прокси.
    private var directStream: DirectStream?
    /// Прокси-поток после хендшейка (буферизует до готовности).
    private var proxyStream: ProxyStream?
    /// Байты, пришедшие до готовности прокси-хендшейка.
    private var proxyPending = Data()
    /// Override «DC → IP» из настроек: канонический DC-адрес → IP, который
    /// worker'у реально диалить. Пусто = как прилетело от Telegram.
    let dcOverride: [String: String]
    /// WSBridge Relay (см. relay/ в репо): домен + ключ авторизации.
    /// Заданы — сессия идёт через релей, init парсится на сервере.
    let relayHost: String?
    let relayKey: String?
    /// Тумблеры каскада kws: TLS-first и отключение CF-фронтов.
    let tlsFirst: Bool
    let frontsDisabled: Bool
    /// Новый основной режим для Telegram: FakeTLS MTProto (`ee`) и SOCKS5 с фрагментацией.
    let tgProxies: [ProxyEndpoint]
    let selectedTGProxyKey: String
    let fragmentEnabled: Bool
    let fragmentSplitMode: HandshakeFragmenter.SplitMode
    let fragmentDelayPreset: HandshakeFragmenter.DelayPreset
    /// Отдельно включаемые резервные / устаревшие транспорты (по умолчанию выключены).
    let legacyRelayEnabled: Bool
    let legacyWorkerEnabled: Bool
    let legacyKwsEnabled: Bool
    let networkProfile: String
    private var tgProxyAttemptIndex = 0
    private var tgOrderedProxies: [ProxyEndpoint] = []
    private var tgProxyStarted = false
    private var tgProxyFirstData = false
    private var tgProxyConnectStartedAt: Date?
    private var fakeTLSClient: FakeTLSMTProtoClient?
    private var tgPending = Data()
    let bridge: LWIPBridge
    let queue: DispatchQueue
    private var ws: WSClient?
    private var splitter: MsgSplitter?
    private var initBuffer = Data()
    private var initParsed = false
    private var wsConnected = false
    private var dataSent = false
    private var bytesDown = 0
    private var headLogged = false
    private var upHeadLogged = false
    private var pending: Data?
    private let createdAt = Date()
    /// Сессия закрыта; слот connId мог уйти новому соединению — писать/закрывать нельзя.
    private var dead = false
    private static var wfailLogged = 0

    init(connId: UInt32, dcIP: UInt32, workerDomain: String?, dcOverride: [String: String], bridge: LWIPBridge, queue: DispatchQueue,
         proxyEndpoint: ProxyEndpoint? = nil,
         proxyDomainMatcher: ((String) -> Bool)? = nil,
         sniProxyEndpoint: ProxyEndpoint? = nil,
         dstPort: UInt16 = 443,
         sniProxyUnconditional: Bool = false,
         relayHost: String? = nil,
         relayKey: String? = nil,
         tlsFirst: Bool = false,
         frontsDisabled: Bool = false,
         tgProxies: [ProxyEndpoint] = [],
         selectedTGProxyKey: String = "",
         fragmentEnabled: Bool = true,
         fragmentSplitMode: HandshakeFragmenter.SplitMode = .enhanced,
         fragmentDelayPreset: HandshakeFragmenter.DelayPreset = .auto,
         legacyRelayEnabled: Bool = false,
         legacyWorkerEnabled: Bool = false,
         legacyKwsEnabled: Bool = false,
         networkProfile: String = "unknown") {
        self.connId = connId
        self.dcIP = dcIP
        self.workerDomain = workerDomain
        self.dcOverride = dcOverride
        self.bridge = bridge
        self.queue = queue
        self.proxyEndpoint = proxyEndpoint
        self.sniProxyEndpoint = sniProxyEndpoint
        self.dstPort = dstPort == 0 ? 443 : dstPort
        self.sniProxyUnconditional = sniProxyUnconditional
        self.relayHost = relayHost
        self.relayKey = relayKey
        self.tlsFirst = tlsFirst
        self.frontsDisabled = frontsDisabled
        self.tgProxies = tgProxies
        self.selectedTGProxyKey = selectedTGProxyKey
        self.fragmentEnabled = fragmentEnabled
        self.fragmentSplitMode = fragmentSplitMode
        self.fragmentDelayPreset = fragmentDelayPreset
        self.legacyRelayEnabled = legacyRelayEnabled
        self.legacyWorkerEnabled = legacyWorkerEnabled
        self.legacyKwsEnabled = legacyKwsEnabled
        self.networkProfile = networkProfile
        // FakeIP-сессия уже знает домен — SNI-парсер ей не нужен.
        // Исключение: режим воркера (sniProxyUnconditional) — там SNI нужен,
        // чтобы достать имя для CONNECT.
        self.sniResolved = (proxyDomainMatcher == nil) && !sniProxyUnconditional
        self.sniMatcher = proxyDomainMatcher
    }

    /// nil = сессия не real-IP (FakeIP/Telegram) — SNI не парсим.
    private let sniMatcher: ((String) -> Bool)?
    /// true = воркер уже отфильтровал домены через matchDomains: SNI нужен
    /// только чтобы достать ИМЯ для CONNECT, проверять его не надо.
    private let sniProxyUnconditional: Bool

    /// Данные от клиента (Telegram) через lwIP. Вызывается на lwipQueue.
    func handleData(_ data: Data) {
        EventLog.rxBytes += UInt64(data.count)
        if !upHeadLogged {
            upHeadLogged = true
            let head = data.prefix(96).map { String(format: "%02x", $0) }.joined()
            postEvent("uphead:c\(connId):\(data.count):\(head)")
        }
        // SNI-фолбэк. Два режима:
        //  • sniMatcher != nil — real-IP, проверяем домен по спискам,
        //    не подошёл → DIRECT;
        //  • sniProxyUnconditional — метка от DoH-воркера: домены уже
        //    отфильтрованы matchDomains, SNI нужен только как ИМЯ для
        //    CONNECT, проверять нечего.
        // Буфер уходит следом, поэтому ClientHello не теряется.
        if !sniResolved, sniMatcher != nil || sniProxyUnconditional {
            sniPending.append(data)
            if let domain = TLSSNI.extract(from: sniPending) {
                sniResolved = true
                let buffered = sniPending
                sniPending = Data()
                let match = sniProxyUnconditional || (sniMatcher?(domain) ?? false)
                if match, let proxy = sniProxyEndpoint {
                    postEvent("sni_proxy:c\(connId):\(domain)")
                    startProxy(proxy: proxy, domain: domain, port: dstPort)
                    sendToProxy(buffered)
                    return
                }
                // Домен не в списке: выпускаем DIRECT на исходный IP:порт.
                postEvent("sni_direct:c\(connId):\(domain)")
                startDirect(firstData: buffered)
                return
            }
            // ClientHello может прийти несколькими сегментами. Ждём, но
            // не бесконечно: 2 КБ более чем достаточно для хендшейка.
            if sniPending.count < 2048 { return }
            sniResolved = true
            let buffered = sniPending
            sniPending = Data()
            if sniProxyUnconditional, let proxy = sniProxyEndpoint {
                // SNI не распознан (не TLS / ECH) — всё равно пробуем в
                // прокси по IP-метке, чтобы не ронять соединение молча.
                startProxy(proxy: proxy, domain: IPv4Addr.dotted(dcIP), port: dstPort)
                sendToProxy(buffered)
            } else {
                startDirect(firstData: buffered)
            }
            return
        }
        // DIRECT-поток уже установлен — остальные байты идут туда же.
        if let stream = directStream {
            stream.send(data)
            return
        }
        // Прокси-режим FakeIP: домен через SOCKS5/HTTP. Порт берём из
        // C-моста (lwip_bridge_get_dst_port), по умолчанию 443.
        if let proxy = proxyEndpoint, let domain = workerDomain {
            if proxyStream == nil { startProxy(proxy: proxy, domain: domain, port: dstPort) }
            sendToProxy(data)
            return
        }
        // Новый основной режим для Telegram: пул FakeTLS MTProto (`ee`) и SOCKS5 с фрагментацией.
        if !tgProxies.isEmpty {
            if let ft = fakeTLSClient {
                ft.sendClientBytes(data)
                return
            }
            if let ps = proxyStream {
                EventLog.upBytes += UInt64(data.count)
                ps.send(data) { [weak self] err in
                    if err != nil { self?.queue.async { self?.handleProxyFailure() } }
                }
                return
            }
            tgPending.append(data)
            if !tgProxyStarted {
                tgProxyStarted = true
                startNextTGProxy(allowLegacyFallback: true)
            }
            return
        }
        handleLegacyTelegramData(data)
    }

    private func handleLegacyTelegramData(_ data: Data) {
        // WSBridge Relay (отдельно включаемая резервная опция).
        if legacyRelayEnabled, let rh = relayHost, let rk = relayKey, !rh.isEmpty, !rk.isEmpty {
            if !wsConnected { startRelay(host: rh, key: rk) }
            forwardToWS(data)
            return
        }
        // Pipe-режим через CF worker (отдельно включаемая устаревшая опция).
        if legacyWorkerEnabled, workerDomain != nil {
            if !wsConnected { startPipe() }
            forwardToWS(data)
            return
        }
        // Старый kws-каскад (отдельно включаемая устаревшая опция).
        guard legacyKwsEnabled else {
            postEvent("tg:no_transport:c\(connId)")
            bridge.close(connId: connId)
            return
        }
        if !initParsed {
            initBuffer.append(data)
            if initBuffer.count >= InitParser.handshakeLen {
                let initData = initBuffer.prefix(InitParser.handshakeLen)
                if let parsed = InitParser.parse(Data(initData)) {
                    initParsed = true
                    startWS(parsed: parsed)
                    let rest = initBuffer.suffix(from: InitParser.handshakeLen)
                    if !rest.isEmpty {
                        forwardToWS(rest)
                    }
                } else {
                    NSLog("[WSBridge] conn \(connId): not a valid MTProto init, dropping")
                    bridge.close(connId: connId)
                }
            }
        } else {
            forwardToWS(data)
        }
    }

    private func startNextTGProxy(allowLegacyFallback: Bool) {
        guard !dead else { return }
        if tgOrderedProxies.isEmpty {
            let keys = tgProxies.map(\.healthKey)
            let (orderedKeys, _) = FrontHealthRegistry.orderAndFilter(keys)
            var ordered = orderedKeys.compactMap { k in tgProxies.first(where: { $0.healthKey == k }) }
            if ordered.isEmpty { ordered = tgProxies }
            if !selectedTGProxyKey.isEmpty,
               let pinned = tgProxies.first(where: { $0.healthKey == selectedTGProxyKey }) {
                ordered.removeAll { $0.healthKey == selectedTGProxyKey }
                ordered.insert(pinned, at: 0)
            }
            tgOrderedProxies = ordered
        }
        guard tgProxyAttemptIndex < tgOrderedProxies.count else {
            if allowLegacyFallback && (legacyRelayEnabled || legacyWorkerEnabled || legacyKwsEnabled) {
                let buffered = tgPending
                tgPending = Data()
                if !buffered.isEmpty {
                    handleLegacyTelegramData(buffered)
                    return
                }
            }
            postEvent("tg_proxy_all_failed:c\(connId)")
            bridge.close(connId: connId)
            return
        }
        let ep = tgOrderedProxies[tgProxyAttemptIndex]
        tgProxyAttemptIndex += 1
        tgProxyFirstData = false
        tgProxyConnectStartedAt = Date()

        switch ep.kind {
        case .mtprotoFakeTLS:
            guard tgPending.count >= InitParser.handshakeLen else {
                tgProxyAttemptIndex -= 1
                tgProxyStarted = false
                return
            }
            let initData = Data(tgPending.prefix(InitParser.handshakeLen))
            guard let parsed = InitParser.parse(initData),
                  let client = FakeTLSMTProtoClient(
                    connId: connId,
                    endpoint: ep,
                    clientInit: initData,
                    parsedInit: parsed,
                    fragmentEnabled: fragmentEnabled,
                    splitMode: fragmentSplitMode,
                    delayPreset: fragmentDelayPreset
                  ) else {
                FrontHealthRegistry.recordFailure(ep.healthKey, transport: "mtproto_faketls", networkProfile: networkProfile)
                startNextTGProxy(allowLegacyFallback: allowLegacyFallback)
                return
            }
            let rest = tgPending.suffix(from: InitParser.handshakeLen)
            fakeTLSClient = client
            // Критично: кладём `rest` в `pendingPlain` СРАЗУ после создания клиента,
            // ДО прихода следующего TCP-сегмента. Раньше `rest` уходил только в `onReady`,
            // из-за чего на многосегментных соединениях (c0) второй пакет обгонял первый!
            if !rest.isEmpty {
                client.sendClientBytes(Data(rest))
            }
            let tag = fragmentEnabled ? "ee+frag" : "ee"
            postEvent("tg_try:c\(connId):\(tag):\(ep.host):\(ep.port)")
            client.start(
                onReady: { [weak self] in
                    guard let self else { return }
                    self.queue.async {
                        guard !self.dead else { client.close(); return }
                        self.postEvent("tg_up:c\(self.connId):\(tag)")
                    }
                },
                onData: { [weak self] data in
                    guard let self else { return }
                    self.queue.async {
                        guard !self.dead, !data.isEmpty else { return }
                        if !self.tgProxyFirstData {
                            self.tgProxyFirstData = true
                            self.tgPending = Data()
                            let rtt = self.tgProxyConnectStartedAt.map { Int(Date().timeIntervalSince($0) * 1000) }
                            EventLog.activeProxyKey = ep.healthKey
                            if let rtt { EventLog.activeProxyRttMs = rtt }
                            FrontHealthRegistry.recordSuccess(ep.healthKey, transport: tag, rttMs: rtt, networkProfile: self.networkProfile)
                        }
                        EventLog.wsDown += UInt64(data.count)
                        _ = self.writeOrQueue(data)
                    }
                },
                onClose: { [weak self] in
                    guard let self else { return }
                    self.queue.async {
                        guard !self.dead else { return }
                        self.fakeTLSClient = nil
                        if !self.tgProxyFirstData {
                            FrontHealthRegistry.recordFailure(ep.healthKey, transport: tag, networkProfile: self.networkProfile)
                            self.startNextTGProxy(allowLegacyFallback: allowLegacyFallback)
                        } else {
                            self.bridge.close(connId: self.connId)
                        }
                    }
                }
            )

        case .socks5:
            var dst = String(format: "%d.%d.%d.%d", (dcIP >> 24) & 255, (dcIP >> 16) & 255, (dcIP >> 8) & 255, dcIP & 255)
            if let overrideIP = dcOverride[dst], !overrideIP.isEmpty {
                dst = overrideIP
            }
            let tag = fragmentEnabled ? "socks5+frag" : "socks5"
            let delayMs = fragmentDelayPreset.delayMs(forSOCKS5: true)
            postEvent("tg_try:c\(connId):\(tag):\(ep.host):\(ep.port)")
            ProxyClient.connect(
                endpoint: ep,
                domain: dst,
                port: dstPort,
                fragmentConnect: fragmentEnabled,
                fragmentSplitMode: fragmentSplitMode,
                fragmentDelayPreset: fragmentDelayPreset,
                fragmentDelayMs: delayMs
            ) { [weak self] stream in
                guard let self else { return }
                self.queue.async {
                    guard !self.dead else { stream?.close(); return }
                    guard let stream else {
                        FrontHealthRegistry.recordFailure(ep.healthKey, transport: tag, networkProfile: self.networkProfile)
                        self.startNextTGProxy(allowLegacyFallback: allowLegacyFallback)
                        return
                    }
                    self.proxyStream = stream
                    let rtt = self.tgProxyConnectStartedAt.map { Int(Date().timeIntervalSince($0) * 1000) }
                    EventLog.activeProxyKey = ep.healthKey
                    if let rtt { EventLog.activeProxyRttMs = rtt }
                    FrontHealthRegistry.recordSuccess(ep.healthKey, transport: tag, rttMs: rtt, networkProfile: self.networkProfile)
                    self.postEvent("tg_up:c\(self.connId):\(tag)")
                    let buffered = self.tgPending
                    self.tgPending = Data()
                    if !buffered.isEmpty {
                        EventLog.upBytes += UInt64(buffered.count)
                        stream.send(buffered) { [weak self] err in
                            if err != nil { self?.queue.async { self?.handleProxyFailure() } }
                        }
                    }
                    self.proxyReceiveLoop(stream)
                }
            }

        case .http:
            startNextTGProxy(allowLegacyFallback: allowLegacyFallback)
        }
    }

    private func startWS(parsed: InitParser.ParsedInit) {
        NSLog("[WSBridge] conn \(connId): DC\(parsed.dcId) media=\(parsed.isMedia) test=\(parsed.isTestDC) proto=0x\(String(parsed.protoTag, radix: 16))")
        postEvent("init:conn\(connId):DC\(parsed.dcId)")

        splitter = MsgSplitter(key: parsed.key, iv: parsed.iv, protoTag: parsed.protoTag)

        // 64-байтовый init — первый WS-фрейм. WSClient шлёт его на каждом домене
        // каскада, поэтому передаём сюда, а не отдельным send() после connect().
        let initData = Data(initBuffer.prefix(InitParser.handshakeLen))

        let ws = WSClient(tag: "c\(connId)")
        self.ws = ws
        ws.connect(dc: parsed.dcId, isMedia: parsed.isMedia, isTestDC: parsed.isTestDC, initFrame: initData, tlsFirst: tlsFirst, frontsDisabled: frontsDisabled, onMessage: { [weak self] data in
            self?.handleWSData(data)
        }, onClose: { [weak self] in
            self?.handleWSClose()
        })

        wsConnected = true
        postEvent("ws_sent")
    }

    /// WSBridge Relay (см. relay/ в репо): WSS на домен релея с ключом.
    /// Протокол: 101 → {"v":1,"token":…} → {"ok":true} → сырой MTProto-поток
    /// (оригинальный init парсит сервер). TLS терминирует nginx на 443.
    private func startRelay(host: String, key: String) {
        postEvent("relayws:conn\(connId):\(host)")
        let ws = WSClient(tag: "c\(connId)")
        self.ws = ws
        ws.connectBridge(host: host, token: key,
                         onMessage: { [weak self] data in self?.handleWSData(data) },
                         onClose: { [weak self] in self?.handleWSClose() })
        wsConnected = true
    }

    private func startPipe() {
        guard let workerDomain else { return }
        var dst = String(format: "%d.%d.%d.%d", (dcIP >> 24) & 255, (dcIP >> 16) & 255, (dcIP >> 8) & 255, dcIP & 255)
        // Android-совместимый «DC → IP»: если на этот канонический адрес DC
        // в настройках назначен другой IP — worker диалит его, а не исходный.
        if let overrideIP = dcOverride[dst], !overrideIP.isEmpty {
            postEvent("pipe_remap:\(dst)->\(overrideIP)")
            dst = overrideIP
        }
        postEvent("pipe:conn\(connId):\(dst)" + (dcIP == 0 ? ":raw=0" : ""))
        let ws = WSClient(tag: "c\(connId)")
        self.ws = ws
        let onMsg: (Data) -> Void = { [weak self] data in self?.handleWSData(data) }
        let onCls: () -> Void = { [weak self] in self?.handleWSClose() }
        // Только pipe-режим через CF worker. Legacy сырой TCP (host:port)
        // удалён: релей теперь WSBridge Relay (WSS + ключ, см. relay/).
        ws.connectPipe(workerDomain: workerDomain, dst: dst, onMessage: onMsg, onClose: onCls)
        wsConnected = true
    }

    private func postEvent(_ name: String) {
        EventLog.append(name)
        let cfName = "com.l1ratch.WSBridge.\(name)" as CFString
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(cfName),
            nil, nil, true
        )
    }

    // MARK: - Прокси-режим (SOCKS5 / HTTP CONNECT)

    /// Хендшейк с прокси: CONNECT domain:443. Ответы от прокси мостятся
    /// в lwIP как обычные данные сессии.
    private func startProxy(proxy: ProxyEndpoint, domain: String, port: UInt16 = 443) {
        postEvent("proxy_try:c\(connId):\(domain):\(port)")
        ProxyClient.connect(endpoint: proxy, domain: domain, port: port) { [weak self] stream in
            guard let self else { return }
            self.queue.async {
                guard !self.dead else { stream?.close(); return }
                guard let stream else {
                    self.postEvent("proxy_fail:c\(self.connId)")
                    self.bridge.close(connId: self.connId)
                    return
                }
                self.proxyStream = stream
                self.postEvent("proxy_up:c\(self.connId)")
                // Слив буфера, накопленного за хендшейк.
                let buffered = self.proxyPending
                self.proxyPending = Data()
                if !buffered.isEmpty {
                    stream.send(buffered) { [weak self] err in
                        if err != nil {
                            self?.queue.async { self?.handleProxyFailure() }
                        }
                    }
                }
                self.proxyReceiveLoop(stream)
            }
        }
    }

    /// Данные клиента → прокси (с буферизацией до готовности).
    private func sendToProxy(_ data: Data) {
        EventLog.upBytes += UInt64(data.count)
        if let stream = proxyStream {
            stream.send(data) { [weak self] err in
                if err != nil {
                    self?.queue.async { self?.handleProxyFailure() }
                }
            }
        } else {
            proxyPending.append(data)
        }
    }

    /// Приём из прокси → lwIP → клиент.
    private func proxyReceiveLoop(_ stream: ProxyStream) {
        stream.receive(min: 1, max: 65536) { [weak self] data, err in
            guard let self else { return }
            self.queue.async {
                guard !self.dead else { return }
                if let data, !data.isEmpty {
                    EventLog.wsDown += UInt64(data.count)
                    _ = self.writeOrQueue(data)
                    self.proxyReceiveLoop(stream)
                    return
                }
                if err != nil || data == nil {
                    self.handleProxyFailure()
                } else {
                    self.proxyReceiveLoop(stream)
                }
            }
        }
    }

    /// Прокси умер: закрываем сессию (клиент переподключится).
    private func handleProxyFailure() {
        guard !dead else { return }
        postEvent("proxy_close:c\(connId)")
        proxyStream?.close()
        proxyStream = nil
        bridge.close(connId: connId)
    }

    private func forwardToWS(_ data: Data) {
        guard wsConnected, let ws else { return }
        EventLog.upBytes += UInt64(data.count)
        // ws_data = клиентские данные (req_pq и т.д.) реально ушли на гейтвей.
        // Постится один раз на сессию — иначе спамит уведомлениями.
        if !dataSent {
            dataSent = true
            postEvent("ws_data:conn\(connId):\(data.count)B")
        }
        if let splitter {
            let parts = splitter.split(data)
            if parts.count == 1 {
                ws.send(parts[0])
            } else if parts.count > 1 {
                ws.sendBatch(parts)
            }
        } else {
            ws.send(data)
        }
    }

    /// Данные от kws-гейтвея → клиенту через lwIP.
    /// WS-колбэк приходит с потока URLSession — гоним через очередь.
    private var recvCount = 0

    private func handleWSData(_ data: Data) {
        // ponytail: ws_recv на КАЖДЫЙ кадр затапливал журнал (200 мест)
        // и слал Darwin-уведомление на фрейм — первые 3 и далее каждый 100-й.
        recvCount += 1
        if recvCount <= 3 || recvCount % 100 == 0 {
            postEvent("ws_recv:c\(connId):n\(recvCount):\(data.count)B")
        }
        if !headLogged {
            headLogged = true
            let head = data.prefix(16).map { String(format: "%02x", $0) }.joined()
            postEvent("ws_head:c\(connId):\(head)")
        }
        queue.async { [weak self] in
            // Сессия мертва — слот connId мог быть переиспользован новым
            // соединением; запоздалые байты отравят его шифрпоток.
            guard let self, !self.dead else { return }
            EventLog.wsDown += UInt64(data.count)
            _ = self.writeOrQueue(data)
        }
    }

    /// ponytail: tcp_write может вернуть ERR_MEM (окно/буфер забиты). Раньше байты
    /// просто дропались — дыра в шифрпотоке фатальна для MTProto. Теперь очередь:
    /// дожидается sent-колбэка и дописывает.
    /// C-мост принимает u16-длину: WS-кадр гейтвея может быть >64KB (большие
    /// MTProto-пакеты catch-up) — UInt16(count) трапил и убивал расширение
    /// (краш-лог 27.09: LWIPBridge.write brk#1). Режем на куски ≤65535; при
    /// ERR_MEM остаток (включая текущий кусок) уходит в pending одним блоком.
    private func writeOrQueue(_ data: Data) -> Bool {
        if pending != nil {
            pending?.append(data)
            EventLog.pendCur += UInt64(data.count)
            return false
        }
        let d = Data(data) // нормализуем slice-индексы (startIndex=0)
        var off = 0
        while off < d.count {
            let end = min(off + 65535, d.count)
            if bridge.write(connId: connId, data: d.subdata(in: off..<end)) {
                off = end
                continue
            }
            EventLog.writeFails += 1
            let rest = d.subdata(in: off..<d.count)
            pending = rest
            EventLog.pendCur += UInt64(rest.count)
            if Self.wfailLogged < 3 {
                Self.wfailLogged += 1
                var e: Int32 = 0, w: UInt32 = 0, b: UInt32 = 0, u: UInt32 = 0
                lwip_bridge_snd_dbg(connId, &e, &w, &b, &u)
                postEvent("wfail:c\(connId):err=\(e) wnd=\(w) buf=\(b) un=\(u)")
            }
            return false
        }
        return true
    }

    /// Освободилось место в send-буфере lwIP — дописываем очередь. Вызывается на lwipQueue.
    func handleSent() {
        EventLog.sentCb += 1
        guard let p = pending else { return }
        pending = nil
        EventLog.pendCur = 0 // writeOrQueue пересчитает, если снова ERR_MEM
        _ = writeOrQueue(p)
    }

    private func handleWSClose() {
        postEvent("ws_close:c\(connId)")
        queue.async { [weak self] in
            // Если сессию уже закрыл клиент (handleClose), слот мог уйти
            // новому соединению — bridge.close убил бы его.
            guard let self, !self.dead else { return }
            self.dead = true
            self.bridge.close(connId: self.connId)
        }
    }

    /// Соединение закрыто. reason: 0 = FIN клиента, 1 = stopTunnel,
    /// отрицательное = err_t lwIP (RST и т.п.). Вызывается на lwipQueue.
    func handleClose(reason: Int32 = 0) {
        dead = true
        let why = reason == 0 ? "fin" : "r\(reason)"
        postEvent("c\(connId):close:\(why):\(Int(Date().timeIntervalSince(createdAt)))s")
        ws?.close()
        ws = nil
        wsConnected = false
        fakeTLSClient?.close()
        fakeTLSClient = nil
        proxyStream?.close()
        proxyStream = nil
        directStream?.close()
        directStream = nil
    }

    // MARK: - DIRECT по SNI (обычный сайт на том же IP)

    /// Выпускаем поток напрямую к исходному IP:порту. Обязательно
    /// привязываем сокет к ФИЗИЧЕСКОМУ интерфейсу: иначе при добавлении
    /// CIDR в includedRoutes исходящий пакет снова уедет в utun и
    /// закольцуется.
    private func startDirect(firstData: Data) {
        let ip = String(format: "%d.%d.%d.%d",
                        (dcIP >> 24) & 255, (dcIP >> 16) & 255,
                        (dcIP >> 8) & 255, dcIP & 255)
        guard NWEndpoint.Port(rawValue: dstPort) != nil else {
            bridge.close(connId: connId)
            return
        }
        let stream = DirectStream(host: ip, port: dstPort)
        directStream = stream
        stream.start(firstData: firstData) { [weak self] data in
            guard let self else { return }
            self.queue.async {
                guard !self.dead, !data.isEmpty else { return }
                EventLog.wsDown += UInt64(data.count)
                _ = self.writeOrQueue(data)
            }
        } onClose: { [weak self] in
            guard let self else { return }
            self.queue.async {
                guard !self.dead else { return }
                self.bridge.close(connId: self.connId)
            }
        }
    }

    // MARK: - «DC → IP» маппинг (как в десктопном tg-ws-proxy)

    /// Канонические IPv4 главных датацентров. По ним узнаём, к какому DC
    /// идёт соединение по адресу назначения (в pipe-режиме init не парсится,
    /// DC-номер недоступен — матчим именно по адресу).
    static let canonicalIPs: [(dc: Int, ip: String)] = [
        (1, "149.154.175.50"),
        (2, "149.154.167.220"),
        (3, "149.154.175.100"),
        (4, "149.154.167.91"),
        (5, "91.108.56.130"),
    ]

    /// Из строк «номер:IP» (по одной на строку) строит карту
    /// канонический_IP_этого_DC → указанный_IP. Невалидные строки молча
    /// пропускаются — список руками правит пользователь, ошибки тут не фатальны.
    static func parseDCOverride(_ rawLines: [String]?) -> [String: String] {
        guard let rawLines else { return [:] }
        let canonByDC = Dictionary(uniqueKeysWithValues: canonicalIPs.map { ($0.dc, $0.ip) })
        var map: [String: String] = [:]
        for raw in rawLines {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let parts = line.split(separator: ":", maxSplits: 1)
            guard parts.count == 2,
                  let dc = Int(parts[0]),
                  let canon = canonByDC[dc] else { continue }
            let ip = parts[1].trimmingCharacters(in: .whitespaces)
            // IP грубо валидируем: 4 октета числами 0-255.
            let octets = ip.split(separator: ".").compactMap { Int($0) }
            guard octets.count == 4,
                  octets.allSatisfy({ $0 >= 0 && $0 <= 255 }) else { continue }
            map[canon] = ip
        }
        return map
    }
}

/// Прямой TCP-поток к реальному IP:порту. Используется, когда SNI НЕ
/// совпал со списком прокси: пакет попал в туннель по CIDR, но должен
/// уйти в интернет без проксирования.
///
/// ВАЖНО: requiredInterfaceType = .wifi / .cellular исключает utun и
/// предотвращает routing loop. NWParameters.prohibitConstrainedPaths
/// отключён — туннель не должен считаться «ограниченным» путём.
final class DirectStream {
    private let conn: NWConnection
    private var closed = false
    private var ready = false
    private var pending = Data()
    private let lock = NSLock()

    init(host: String, port: UInt16) {
        let params = NWParameters.tcp
        // Явно уводим исходящий сокет МИМО utun. NWConnection внутри
        // NEPacketTunnelProvider по умолчанию уже идёт через физический
        // интерфейс (не через packetFlow); prohibitConstrainedPaths=false
        // не даёт системе пометить туннель как «ограниченный» путь.
        // НЕ выставляем requiredInterfaceType: жёсткая привязка к .wifi
        // убьёт трафик на сотовой сети.
        params.prohibitConstrainedPaths = false
        conn = NWConnection(host: NWEndpoint.Host(host),
                            port: NWEndpoint.Port(rawValue: port)!,
                            using: params)
    }

    func start(firstData: Data,
               onData: @escaping (Data) -> Void,
               onClose: @escaping () -> Void) {
        pending = firstData
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.lock.lock()
                self.ready = true
                let buffered = self.pending
                self.pending = Data()
                self.lock.unlock()
                if !buffered.isEmpty {
                    self.conn.send(content: buffered, completion: .contentProcessed { err in
                        if err != nil { onClose(); return }
                        self.receiveLoop(onData: onData, onClose: onClose)
                    })
                } else {
                    self.receiveLoop(onData: onData, onClose: onClose)
                }
            case .failed, .cancelled:
                onClose()
            default:
                break
            }
        }
        conn.start(queue: .global(qos: .userInitiated))
    }

    func send(_ data: Data) {
        lock.lock()
        let isReady = ready
        if !isReady { pending.append(data) }
        lock.unlock()
        guard !closed, isReady else { return }
        conn.send(content: data, completion: .contentProcessed { _ in })
    }

    private func receiveLoop(onData: @escaping (Data) -> Void,
                             onClose: @escaping () -> Void) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, err in
            guard let self else { return }
            if let data, !data.isEmpty { onData(data) }
            if err != nil || isComplete || data == nil {
                onClose()
            } else {
                self.receiveLoop(onData: onData, onClose: onClose)
            }
        }
    }

    func close() {
        closed = true
        conn.cancel()
    }
}
