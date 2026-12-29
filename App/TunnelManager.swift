import Foundation
import Network
import NetworkExtension
import Security
import UserNotifications
import ActivityKit
import UIKit

/// Читает данные из расширения loopback TCP (127.0.0.1:51001,
/// JournalServer). Отправляет команду и отдаёт ПОЛНЫЙ ответ без обрезки.
/// Nonisolated: колбэки NWConnection приходят с произвольных потоков.
private final class JournalReader {
    private let command: String
    private let onText: (String) -> Void
    private var onDone: (() -> Void)?
    private var finished = false
    private var acc = Data()
    private var conn: NWConnection?

    init(command: String = "journal", onText: @escaping (String) -> Void) {
        self.command = command
        self.onText = onText
    }

    func run(onDone: @escaping () -> Void) {
        self.onDone = onDone
        let conn = NWConnection(host: "127.0.0.1", port: 51001, using: .tcp)
        self.conn = conn
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                guard let self else { return }
                // Команда + \n; сервер ответит и закроет соединение.
                conn.send(content: Data((self.command + "\n").utf8),
                          completion: .contentProcessed { _ in self.readMore() })
            case .failed(let err): self?.finish("журнал недоступен: conn: \(err.localizedDescription)")
            case .cancelled: self?.finish("журнал недоступен: cancelled")
            default: break
            }
        }
        conn.start(queue: .global(qos: .userInitiated))
        DispatchQueue.global().asyncAfter(deadline: .now() + 15) { [weak self] in
            self?.finish("журнал недоступен: timeout 15s")
        }
    }

    /// Отмена ридера, который ещё висит на таймауте/коннекте. Зовётся
    /// перед созданием нового, чтобы старый не перетёр результат.
    func cancel() {
        if finished { return }
        finished = true
        conn?.cancel()
        conn = nil
        onDone = nil
    }

    private func readMore() {
        conn?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty { self.acc.append(data) }
            if error != nil || isComplete || data == nil {
                self.finish(String(data: self.acc, encoding: .utf8) ?? "decode error")
            } else {
                self.readMore()
            }
        }
    }

    private func finish(_ text: String) {
        if finished { return }
        finished = true
        conn?.cancel()
        conn = nil
        onText(text)
        onDone?()
        onDone = nil
    }
}

/// Быстрая проверка «строка — IPv4» для разбора hosts-списков в app-слое.
enum IPv4AddrQuick {
    static func parse(_ str: String) -> Bool {
        let parts = str.split(separator: ".")
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { UInt32($0) != nil && UInt32($0)! <= 255 }
    }
}

// ponytail: глобальная ссылка для C-callback Darwin notifications
private var tunnelManagerRef: TunnelManager?
private let darwinEventNames = ["pkts", "accept", "init", "ws_sent", "ws_try", "ws_up", "ws_data", "ws_recv", "ws_close", "ws_fail"]

// MARK: - Пробы живости DNS и адресов списков

/// Результат пробы: доступность + задержка в мс.
/// - dead: соединение не установлено
/// - slow: слишком высокая задержка (нестабильно/почти недоступно)
/// - alive: жив и стабилен
enum ProbeResult: Equatable {
    case dead
    case slow(ms: Int)
    case alive(ms: Int)

    var ms: Int? {
        switch self {
        case .dead: return nil
        case .slow(let ms), .alive(let ms): return ms
        }
    }
}

/// Движок пробы адресов. TCP-коннект + замер времени (для DNS —
/// по порту транспорта: 853 DoT / 443 DoH / 53 UDP-обёртка TCP:53
/// эмулируем коннектом — честный UDP-пинг требует полного DNS-запроса,
/// поэтому для :53 делаем настоящий DNS-запрос и меряем круг).
/// Nonisolated: колбэки приходят с очередей NWConnection.
enum DNSProbe {
    /// Пороги: > 1000 мс — медленный (оранжевый).
    static let slowThresholdMS = 1000

    /// TCP-коннект к server:port с замером. Таймаут 4 с.
    static func tcp(_ server: String, port: UInt16) async -> ProbeResult {
        let start = DispatchTime.now()
        let ok: Bool = await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
            let conn = NWConnection(host: NWEndpoint.Host(server),
                                    port: NWEndpoint.Port(rawValue: port)!,
                                    using: .tcp)
            var resumed = false
            let lock = NSLock()
            func resumeOnce(_ v: Bool) {
                lock.lock(); defer { lock.unlock() }
                guard !resumed else { return }
                resumed = true
                conn.cancel()
                cont.resume(returning: v)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: resumeOnce(true)
                case .failed, .cancelled: resumeOnce(false)
                default: break
                }
            }
            conn.start(queue: .global(qos: .userInitiated))
            DispatchQueue.global().asyncAfter(deadline: .now() + 4) { resumeOnce(false) }
        }
        guard ok else { return .dead }
        let ms = Int((DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000)
        return ms > slowThresholdMS ? .slow(ms: ms) : .alive(ms: ms)
    }

    /// Проба DNS-конфига по его транспорту: DoT — 853, DoH — 443,
    /// UDP — полный DNS-запрос на :53 (честная задержка резолва).
    static func dns(_ config: TunnelManager.DNSConfig, mode: TunnelManager.DNSMode) async -> ProbeResult {
        guard let server = config.servers.first else { return .dead }
        switch mode {
        case .dot:
            return await tcp(server, port: 853)
        case .doh:
            return await tcp(server, port: 443)
        case .udp:
            return await udpResolve(server)
        }
    }

    /// Полный DNS-запрос через UDP: меряем круг запрос-ответ.
    static func udpResolve(_ server: String) async -> ProbeResult {
        let start = DispatchTime.now()
        // Минимальный DNS-запрос A для "example.com" (стандартный байтовый
        // шаблон, ID произвольный).
        var query = Data()
        query.append(contentsOf: [0x12, 0x34])              // ID
        query.append(contentsOf: [0x01, 0x00])              // RD=1
        query.append(contentsOf: [0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        query.append(contentsOf: [0x07])                     // "example"
        query.append(Data("example".utf8))
        query.append(contentsOf: [0x03])                     // "com"
        query.append(Data("com".utf8))
        query.append(contentsOf: [0x00])                     // конец имени
        query.append(contentsOf: [0x00, 0x01, 0x00, 0x01])  // A, IN
        let ok: Bool = await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
            DispatchQueue.global(qos: .userInitiated).async {
                let sock = socket(AF_INET, SOCK_DGRAM, 0)
                guard sock >= 0 else { cont.resume(returning: false); return }
                defer { close(sock) }
                var tv = timeval(tv_sec: 4, tv_usec: 0)
                setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = in_port_t(53).bigEndian
                guard inet_pton(AF_INET, server, &addr.sin_addr) == 1 else {
                    cont.resume(returning: false); return
                }
                let sent = query.withUnsafeBytes { ptr in
                    withUnsafePointer(to: &addr) { aPtr in
                        aPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                            sendto(sock, ptr.baseAddress, query.count, 0, saPtr,
                                   socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
                guard sent == query.count else { cont.resume(returning: false); return }
                var buf = [UInt8](repeating: 0, count: 512)
                let received = recvfrom(sock, &buf, buf.count, 0, nil, nil)
                cont.resume(returning: received > 12)
            }
        }
        guard ok else { return .dead }
        let ms = Int((DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000)
        return ms > slowThresholdMS ? .slow(ms: ms) : .alive(ms: ms)
    }
}

private extension Array {
    subscript(safe index: Int) -> Element? {
        indices.contains(index) ? self[index] : nil
    }
}

@MainActor
final class TunnelManager: ObservableObject {
    // ponytail: bundle id может измениться при переподписи GBox — выводим из
    // фактического id приложения, а не хардкода. Работает и с исходным, и с
    // переподписанным бандлом. Расширение по-прежнему ищется как "<app id>.tunnel".
    static let providerBundleId: String = {
        let app = Bundle.main.bundleIdentifier ?? "com.l1ratch.WSBridge"
        return app + ".tunnel"
    }()

    @Published private(set) var status: NEVPNStatus = .invalid {
        didSet {
            guard oldValue != status else { return }
            statusHistory.append(
                "\(Self.netTimeFmt.string(from: Date())) \(oldValue) -> \(status)")
            if statusHistory.count > 40 {
                statusHistory.removeFirst(statusHistory.count - 40)
            }
            // Глобальная статистика: фиксируем включение/выключение сессии
            // (это единственное место, где мы гарантированно видим переход).
            noteSessionEvent()
        }
    }
    /// История переходов статуса — диагностика «мёртвой кнопки».
    @Published private(set) var statusHistory: [String] = []
    @Published private(set) var stats: String?
    /// Текущий прогон (только он показывается на странице «Журнал»).
    @Published private(set) var journalText: String?
    /// Список файлов прогонов для страницы «Все логи журнала».
    @Published private(set) var journalFiles: [JournalFile] = []
    /// Содержимое выбранного файла прогона.
    @Published private(set) var journalFileText: String?
    struct JournalFile: Codable, Identifiable, Equatable {
        var name: String
        var size: Int
        var date: String
        var id: String { name }
    }
    @Published private(set) var lastPacketSignal: Date?
    @Published private(set) var lastEvent: String?
    @Published private(set) var lastEventTime: Date?
    @Published private(set) var lastAccept: Date?
    @Published var errorMessage: String?
    /// Домен собственного CF worker'а пользователя (резерв/устаревшее).
    /// Несколько доменов — через запятую (балансировка round-robin в расширении).
    @Published var workerDomain: String = UserDefaults.standard.string(forKey: "workerDomain") ?? "" {
        didSet { UserDefaults.standard.set(workerDomain, forKey: "workerDomain") }
    }
    /// Новый основной пул прокси для Telegram: `tg://proxy?...` (`ee`) и `socks5://...`.
    @Published var tgProxyURLs: [String] = UserDefaults.standard.stringArray(forKey: "tgProxyURLs") ?? [] {
        didSet { UserDefaults.standard.set(tgProxyURLs, forKey: "tgProxyURLs") }
    }
    /// Результаты пробы `tgProxyURLs` (RTT в мс или `nil`).
    @Published var tgProxyProbe: [String: Int?] = [:]
    @Published var tgProxyProbeRunning: Bool = false
    /// Выбранный прокси Telegram: "" = Авто (по здоровью), иначе `ep.healthKey`.
    @Published var selectedTGProxyKey: String = UserDefaults.standard.string(forKey: "selectedTGProxyKey") ?? "" {
        didSet { UserDefaults.standard.set(selectedTGProxyKey, forKey: "selectedTGProxyKey") }
    }
    /// Живое состояние из расширения (обновляется через `"stats"` IPC).
    @Published var activeTGProxyKey: String = ""
    @Published var activeTGProxyRttMs: Int = 0
    /// Фрагментация исходящих хендшейков (`ClientHello` / `SOCKS5 CONNECT`).
    @Published var fragmentEnabled: Bool = (UserDefaults.standard.object(forKey: "fragmentEnabled") as? Bool) ?? true {
        didSet { UserDefaults.standard.set(fragmentEnabled, forKey: "fragmentEnabled") }
    }
    /// Режим резки: `"enhanced"` (Улучшенный, по умолчанию) / `"normal"` (Обычный).
    @Published var fragmentSplitMode: String = {
        let saved = UserDefaults.standard.string(forKey: "fragmentSplitMode") ?? "enhanced"
        return saved == "normal" ? "normal" : "enhanced"
    }() {
        didSet { UserDefaults.standard.set(fragmentSplitMode, forKey: "fragmentSplitMode") }
    }
    @Published var fragmentDelayMode: String = UserDefaults.standard.string(forKey: "fragmentDelayMode") ?? "auto" {
        didSet { UserDefaults.standard.set(fragmentDelayMode, forKey: "fragmentDelayMode") }
    }
    /// Отдельно включаемые резервные / устаревшие транспорты (по умолчанию выключены).
    @Published var legacyRelayEnabled: Bool = UserDefaults.standard.bool(forKey: "legacyRelayEnabled") {
        didSet { UserDefaults.standard.set(legacyRelayEnabled, forKey: "legacyRelayEnabled") }
    }
    @Published var legacyWorkerEnabled: Bool = UserDefaults.standard.bool(forKey: "legacyWorkerEnabled") {
        didSet { UserDefaults.standard.set(legacyWorkerEnabled, forKey: "legacyWorkerEnabled") }
    }
    @Published var legacyKwsEnabled: Bool = UserDefaults.standard.bool(forKey: "legacyKwsEnabled") {
        didSet { UserDefaults.standard.set(legacyKwsEnabled, forKey: "legacyKwsEnabled") }
    }

    func probeTGProxies() async {
        guard !tgProxyURLs.isEmpty else { return }
        tgProxyProbeRunning = true
        defer { tgProxyProbeRunning = false }
        var results: [String: Int?] = [:]
        for raw in tgProxyURLs {
            if let ep = ProxyEndpoint.parse(raw) {
                results[raw] = await ProxyTester.probe(ep)
            } else {
                results[raw] = nil
            }
        }
        tgProxyProbe = results
    }

    /// «DC → IP» маппинг (как в десктопном tg-ws-proxy): строки «номер:IP»
    /// по одной на строку. Пусто = как прилетело от Telegram.
    @Published var dcMapText: String = UserDefaults.standard.string(forKey: "dcMap") ?? "" {
        didSet { UserDefaults.standard.set(dcMapText, forKey: "dcMap") }
    }

    /// WSBridge Relay: домен своего сервера (Docker, см. relay/ в репо).
    /// Приоритетнее CF Worker: если задан — Telegram-сессии идут через релей.
    @Published var relayHost: String = UserDefaults.standard.string(forKey: "relayHost") ?? "" {
        didSet { UserDefaults.standard.set(relayHost, forKey: "relayHost") }
    }

    /// Тумблеры каскада kws (аналоги no_secure/cfproxy из tg-ws-proxy).
    /// TLS-first: если 80 фильтруется — не жечь таймауты на ws://…:80,
    /// идти сразу на wss://…:443. По умолчанию выключен (адаптивный
    /// порядок сам учится по успехам — см. WSClient.orderTransports).
    @Published var tlsFirst: Bool = UserDefaults.standard.bool(forKey: "tlsFirst") {
        didSet { UserDefaults.standard.set(tlsFirst, forKey: "tlsFirst") }
    }

    /// Отключить CF-фронты: каскад пойдёт сразу gateway IP → kws{dc}.
    /// Для сетей, где фронты заблокированы волной и каждый старт жжёт
    /// 12 таймаутов на мёртвых доменах.
    @Published var frontsDisabled: Bool = UserDefaults.standard.bool(forKey: "frontsDisabled") {
        didSet { UserDefaults.standard.set(frontsDisabled, forKey: "frontsDisabled") }
    }

    /// Ключ авторизации релея. Хранится в Keychain (не в UserDefaults —
    /// это секрет, а не настройка): бэкапы UserDefaults его не унесут.
    @Published var relayKey: String = TunnelManager.keychainGet() {
        didSet { TunnelManager.keychainSet(relayKey) }
    }

    /// Keychain: сервис WSBridge, аккаунт relayKey. Класс kSecClassGenericPassword.
    private static func keychainGet() -> String {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "WSBridge",
            kSecAttrAccount as String: "relayKey",
            kSecReturnData as String: true,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return "" }
        return String(data: data, encoding: .utf8) ?? ""
    }

    private static func keychainSet(_ value: String) {
        let data = Data(value.utf8)
        let base: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "WSBridge",
            kSecAttrAccount as String: "relayKey",
        ]
        let attrs: [String: Any] = [kSecValueData as String: data]
        let status = SecItemUpdate(base as CFDictionary, attrs as CFDictionary)
        if status == errSecItemNotFound {
            var add = base
            add[kSecValueData as String] = data
            add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            SecItemAdd(add as CFDictionary, nil)
        }
    }

    /// Live Activity (Dynamic Island / локскрин): молния + таймер аптайма.
    /// Выключено = активность не стартует, живая гасится сразу.
    @Published var liveActivityEnabled: Bool =
        UserDefaults.standard.object(forKey: "liveActivityEnabled") as? Bool ?? true {
        didSet {
            UserDefaults.standard.set(liveActivityEnabled, forKey: "liveActivityEnabled")
            if !liveActivityEnabled { endAllLiveActivities() }
        }
    }

    // MARK: - DNS

    struct DNSConfig: Codable, Identifiable, Equatable {
        var id: String
        var name: String
        var description: String
        var servers: [String]       // IP-адреса (bootstrap + plain fallback)
        var dohURL: String?         // DNS-over-HTTPS URL
        var dotHostname: String?    // DNS-over-TLS hostname (SNI)
        var isPreset: Bool
        var site: String?           // офсайт провайдера (обязателен для пресетов)

        /// Какие транспорты конфиг умеет.
        var supportsDoT: Bool {
            !(dotHostname ?? "").trimmingCharacters(in: .whitespaces).isEmpty
        }
        var supportsDoH: Bool {
            !(dohURL ?? "").trimmingCharacters(in: .whitespaces).isEmpty
        }

        /// Короткая метка транспортов для списков.
        var transportsLabel: String {
            if servers.isEmpty { return "как в системе" }
            switch (supportsDoT, supportsDoH) {
            case (true, true): return "DoT · DoH"
            case (true, false): return "DoT"
            case (false, true): return "DoH"
            default: return "без шифрования"
            }
        }
    }

    /// Транспорт DNS. По умолчанию DoT: коннект идёт напрямую к IP:853
    /// с SNI и не требует бутстрап-резолва имени сервера, который
    /// система делает уже под туннелем (эта ступень и ломала DoH).
    /// UDP — plain :53 без шифрования: нужен как upstream локального
    /// DNS (обычный выборщик приложения).
    enum DNSMode: String, CaseIterable {
        case dot, doh, udp

        var title: String {
            switch self {
            case .dot: "DNS-over-TLS"
            case .doh: "DNS-over-HTTPS"
            case .udp: "UDP (порт 53)"
            }
        }
        var shortTitle: String {
            switch self {
            case .dot: "DoT"
            case .doh: "DoH"
            case .udp: "UDP"
            }
        }
        var hint: String {
            switch self {
            case .dot: "Порт 853. Прямой коннект к IP сервера — без резолва имени под туннелем."
            case .doh: "Порт 443. Маскируется под обычный HTTPS, но требует резолва имени сервера."
            case .udp: "Порт 53, без шифрования. Провайдер видит и может подменить ответы. Нужен только как upstream Локального DNS — иначе выбирайте DoT/DoH."
            }
        }
    }

    /// Пресеты: не удаляются и не редактируются. Подписи статичные и
    /// короткие: базовые резолверы — «без фильтрации», остальные — альтернативные.
    static let dnsPresets: [DNSConfig] = [
        DNSConfig(id: "system", name: "Системный",
                  description: "DNS устройства, туннель его не трогает",
                  servers: [], dohURL: nil, dotHostname: nil, isPreset: true, site: nil),
        DNSConfig(id: "cloudflare", name: "Cloudflare",
                  description: "Базовый, без фильтрации",
                  servers: ["1.1.1.1", "1.0.0.1"],
                  dohURL: "https://cloudflare-dns.com/dns-query",
                  dotHostname: "one.one.one.one", isPreset: true,
                  site: "https://one.one.one.one/"),
        DNSConfig(id: "google", name: "Google",
                  description: "Базовый, без фильтрации",
                  servers: ["8.8.8.8", "8.8.4.4"],
                  dohURL: "https://dns.google/dns-query",
                  dotHostname: "dns.google", isPreset: true,
                  site: "https://developers.google.com/speed/public-dns"),
        DNSConfig(id: "comss", name: "Comss.one",
                  description: "Альтернативный резолвер",
                  servers: ["83.220.169.155", "212.109.195.93"],
                  dohURL: "https://dns.comss.one/dns-query",
                  dotHostname: "dns.comss.one", isPreset: true,
                  site: "https://www.comss.ru/page.php?id=7315"),
        DNSConfig(id: "malw", name: "Malw.link",
                  description: "Альтернативный резолвер",
                  servers: ["179.254.166.171", "164.5.224.81"],
                  dohURL: "https://dns.malw.link/dns-query",
                  dotHostname: "dns.malw.link", isPreset: true,
                  site: "https://info.dns.malw.link/"),
        DNSConfig(id: "geohide", name: "GeoHide",
                  description: "Альтернативный резолвер",
                  // 159.194.200.33 из офсписка мёртв (53/853/443 закрыты) — не тащим.
                  servers: ["193.233.112.68", "193.233.112.67", "193.233.112.88",
                            "37.230.192.51"],
                  dohURL: "https://geohide.ru/dns-query",
                  dotHostname: "geohide.ru", isPreset: true,
                  site: "https://geohide.ru/"),
        DNSConfig(id: "xbox", name: "XBox DNS",
                  description: "Альтернативный резолвер",
                  // .55/853 живой, .54 — нет; .56/.57 — то, куда резолвится офхост.
                  servers: ["111.88.96.55", "111.88.96.54"],
                  dohURL: "https://xbox-dns.ru/dns-query",
                  dotHostname: "xbox-dns.ru", isPreset: true,
                  site: "https://xbox-dns.ru/#faq"),
        DNSConfig(id: "malw-gateway", name: "Alt Malw.link",
                  description: "Альтернативный резолвер",
                  servers: ["162.159.36.5", "162.159.36.20"],
                  dohURL: "https://5u35p8m9i7.cloudflare-gateway.com/dns-query",
                  dotHostname: "5u35p8m9i7.cloudflare-gateway.com", isPreset: true,
                  site: "https://info.dns.malw.link/"),
    ]

    /// Выбранный транспорт шифрованного DNS (по умолчанию DoT).
    @Published var dnsModeRaw: String =
        UserDefaults.standard.string(forKey: "dnsMode") ?? DNSMode.dot.rawValue {
        didSet { UserDefaults.standard.set(dnsModeRaw, forKey: "dnsMode") }
    }

    var dnsMode: DNSMode { DNSMode(rawValue: dnsModeRaw) ?? .dot }

    /// Единая точка записи selectedDNSId (UI зовёт только её).
    func setDNSMode(_ id: String) { selectedDNSId = id }

    /// Фактический транспорт для выбранного конфига: если предпочитаемый
    /// недоступен у конфига — берём второй, если и его нет — nil (plain :53).
    /// UDP для конфигов с IP всегда доступен.
    var effectiveDNSMode: DNSMode? {
        switch dnsMode {
        case .dot: return selectedDNS.supportsDoT ? .dot
            : (selectedDNS.supportsDoH ? .doh : nil)
        case .doh: return selectedDNS.supportsDoH ? .doh
            : (selectedDNS.supportsDoT ? .dot : nil)
        case .udp: return selectedDNS.servers.isEmpty ? nil : .udp
        }
    }

    /// Свои DNS-конфиги (хранятся в UserDefaults).
    @Published var customDNS: [DNSConfig] = {
        guard let data = UserDefaults.standard.data(forKey: "customDNS"),
              let configs = try? JSONDecoder().decode([DNSConfig].self, from: data) else { return [] }
        return configs
    }() {
        didSet {
            if let data = try? JSONEncoder().encode(customDNS) {
                UserDefaults.standard.set(data, forKey: "customDNS")
            }
        }
    }

    /// ID выбранного DNS ("system" по умолчанию — ничего не отваливается
    /// без ведома пользователя). Реальные резолверы — остальные ID из allDNS.
    @Published var selectedDNSId: String = UserDefaults.standard.string(forKey: "selectedDNSId") ?? "system" {
        didSet { UserDefaults.standard.set(selectedDNSId, forKey: "selectedDNSId") }
    }

    /// Все DNS: пресеты + свои.
    var allDNS: [DNSConfig] { Self.dnsPresets + customDNS }

    /// Выбранный DNS-конфиг.
    var selectedDNS: DNSConfig {
        allDNS.first { $0.id == selectedDNSId } ?? Self.dnsPresets[0]
    }

    /// IP-адреса для туннеля (пусто = системный).
    var activeDNSServers: [String] { selectedDNS.servers }

    /// Режим прокси-доменов: выключен = домены не перенаправляются
    /// через прокси (прокси в настройках остаются, но не используются).
    @Published var proxyDomainsEnabled: Bool = UserDefaults.standard.object(forKey: "proxyDomainsEnabled") as? Bool ?? false {
        didSet { UserDefaults.standard.set(proxyDomainsEnabled, forKey: "proxyDomainsEnabled") }
    }

    /// Список прокси-доменов: пресеты (itdoginfo/allow-domains) + свои.
    struct ProxyDomainList: Codable, Identifiable, Equatable {
        var id: String
        var name: String
        /// URL файла с доменами (по одному в строке).
        var url: String
        var isPreset: Bool
    }

    /// Пресеты списков прокси-доменов (itdoginfo/allow-domains, raw-формат).
    static let proxyListPresets: [ProxyDomainList] = [
        ProxyDomainList(id: "geoblock", name: "Russia outside (заблокированы в РФ)",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst",
                        isPreset: true),
        ProxyDomainList(id: "youtube", name: "YouTube",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst",
                        isPreset: true),
        ProxyDomainList(id: "discord", name: "Discord",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/discord.lst",
                        isPreset: true),
        ProxyDomainList(id: "meta", name: "Meta (Instagram, Facebook)",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/meta.lst",
                        isPreset: true),
        ProxyDomainList(id: "twitter", name: "Twitter (X)",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/twitter.lst",
                        isPreset: true),
        ProxyDomainList(id: "tiktok", name: "TikTok",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/tiktok.lst",
                        isPreset: true),
        ProxyDomainList(id: "google-ai", name: "Google AI (Gemini)",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/google_ai.lst",
                        isPreset: true),
        ProxyDomainList(id: "hdrezka", name: "HDRezka",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/hdrezka.lst",
                        isPreset: true),
        ProxyDomainList(id: "telegram", name: "Telegram (домены)",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/telegram.lst",
                        isPreset: true),
        ProxyDomainList(id: "google-play", name: "Google Play",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/google_play.lst",
                        isPreset: true),
        ProxyDomainList(id: "cloudflare", name: "Cloudflare",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/cloudflare.lst",
                        isPreset: true),
        ProxyDomainList(id: "roblox", name: "Roblox",
                        url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/roblox.lst",
                        isPreset: true),
    ]

    /// Свои списки прокси-доменов.
    @Published var customProxyLists: [ProxyDomainList] = {
        guard let data = UserDefaults.standard.data(forKey: "customProxyLists"),
              let lists = try? JSONDecoder().decode([ProxyDomainList].self, from: data) else { return [] }
        return lists
    }() {
        didSet {
            if let data = try? JSONEncoder().encode(customProxyLists) {
                UserDefaults.standard.set(data, forKey: "customProxyLists")
            }
        }
    }

    var allProxyLists: [ProxyDomainList] { Self.proxyListPresets + customProxyLists }

    /// Включённые списки прокси-доменов (ID). Пусто = проксирование
    /// доменов выключено (прокси, однако, может остаться для теста).
    @Published var enabledProxyListIds: [String] = UserDefaults.standard.stringArray(forKey: "enabledProxyListIds") ?? [] {
        didSet { UserDefaults.standard.set(enabledProxyListIds, forKey: "enabledProxyListIds") }
    }


    /// Прокси: строки socks5://[user:pass@]host:port или http://...
    @Published var proxyURLs: [String] = UserDefaults.standard.stringArray(forKey: "proxyURLs") ?? [] {
        didSet { UserDefaults.standard.set(proxyURLs, forKey: "proxyURLs") }
    }

    /// Выбранный прокси (индекс в proxyURLs) или автовыбор (-1).
    @Published var selectedProxyIndex: Int = UserDefaults.standard.object(forKey: "selectedProxyIndex") as? Int ?? -1 {
        didSet { UserDefaults.standard.set(selectedProxyIndex, forKey: "selectedProxyIndex") }
    }

    /// Активный прокси: выбранный руками или лучший из живых (nil = нет).
    var activeProxyURL: String? {
        guard !proxyURLs.isEmpty else { return nil }
        if selectedProxyIndex >= 0, selectedProxyIndex < proxyURLs.count {
            return proxyURLs[selectedProxyIndex]
        }
        return proxyURLs.first
    }

    /// Загружает домены ВКЛЮЧЁННЫХ списков (параллельно). Возвращает
    /// объединённый дедуплицированный массив. Обрезки нет: варианту B
    /// не нужен пул FakeIP, домены идут прямо в SNI-матчер.
    /// Пресет `telegram` исключён: MTProto обрабатывается WSBridge по IP
    /// датацентров и НЕ должен уходить в socks5 (§4 концепции).
    func loadProxyDomains() async -> [String] {
        var domains: [String] = []
        var seen = Set<String>()
        await withTaskGroup(of: [String]?.self) { group in
            for list in allProxyLists where enabledProxyListIds.contains(list.id) && list.id != "telegram" {
                group.addTask {
                    guard let url = URL(string: list.url) else { return nil }
                    var request = URLRequest(url: url)
                    request.timeoutInterval = 15
                    request.cachePolicy = .reloadIgnoringLocalCacheData
                    do {
                        let (data, response) = try await URLSession.shared.data(for: request)
                        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { return nil }
                        let text = String(data: data, encoding: .utf8) ?? ""
                        return text.split(separator: "\n")
                            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                            .filter { !$0.isEmpty && !$0.hasPrefix("#") && $0.count <= 253 }
                    } catch { return nil }
                }
            }
            for await batch in group {
                guard let batch else { continue }
                for d in batch where !seen.contains(d) {
                    seen.insert(d)
                    domains.append(d)
                }
            }
        }
        return domains
    }

    // MARK: - Вариант B: реальные IP + SNI (без подмены DNS)

    /// Резолвит домены включённых списков и превращает их в компактный
    /// набор CIDR для `NEIPv4Settings.includedRoutes`.
    ///
    /// Принцип (как `nft set` в Podkop, только на iOS): мы НЕ трогаем
    /// системный DNS и НЕ подменяем адреса. Мы заранее говорим ядру,
    /// какие подсети завернуть в utun; уже внутри туннеля `TLSSNI`
    /// читает домен из ClientHello и решает: прокси или direct.
    /// Резолв идёт в Main App (памяти гигабайты), extension получает
    /// готовые строки и не держит списки в своих 50 МБ.
    static func resolveToCIDRs(_ domains: [String]) async -> [String] {
        // Один домен → несколько A-записей; /24 собирает рядом лежащие
        // адреса одного CDN и резко сокращает число маршрутов.
        // Никакой агрегации до eTLD+1: только точные IP из getaddrinfo.
        var cidrs = Set<String>()
        await withTaskGroup(of: [String]?.self) { group in
            for domain in domains {
                group.addTask {
                    var hints = addrinfo()
                    hints.ai_family = AF_INET
                    hints.ai_socktype = SOCK_STREAM
                    var res: UnsafeMutablePointer<addrinfo>?
                    guard domain.withCString({ getaddrinfo($0, nil, &hints, &res) }) == 0,
                          let res else { return nil }
                    defer { freeaddrinfo(res) }
                    var out: [String] = []
                    var cur: UnsafeMutablePointer<addrinfo>? = res
                    while let ai = cur {
                        if ai.pointee.ai_family == AF_INET, let sa = ai.pointee.ai_addr {
                            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                            sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                                var addr = sin.pointee.sin_addr
                                if inet_ntop(AF_INET, &addr, &buf, socklen_t(buf.count)) != nil {
                                    let ip = String(cString: buf)
                                    let parts = ip.split(separator: ".").compactMap { UInt32($0) }
                                    if parts.count == 4 {
                                        out.append("\(parts[0]).\(parts[1]).\(parts[2]).0/24")
                                    }
                                }
                            }
                        }
                        cur = ai.pointee.ai_next
                    }
                    return out.isEmpty ? nil : out
                }
            }
            for await batch in group {
                guard let batch else { continue }
                for c in batch { cidrs.insert(c) }
            }
        }
        return cidrs.sorted()
    }

    // MARK: - Тест прокси

    /// Результаты теста прокси: URL → (жив, мс).
    @Published private(set) var proxyProbe: [String: Int?] = [:]
    @Published private(set) var proxyProbeRunning = false

    /// Пробит все прокси: полный SOCKS5/HTTP-хендшейк к example.com,
    /// замер задержки.
    func probeProxies() async {
        guard !proxyProbeRunning else { return }
        proxyProbeRunning = true
        proxyProbe = [:]
        defer { proxyProbeRunning = false }
        await withTaskGroup(of: (String, Int?).self) { group in
            for raw in proxyURLs {
                guard let endpoint = ProxyEndpoint.parse(raw) else {
                    proxyProbe[raw] = nil
                    continue
                }
                group.addTask {
                    let ms = await ProxyTester.probe(endpoint)
                    return (raw, ms)
                }
            }
            for await (url, ms) in group {
                proxyProbe[url] = ms
            }
        }
    }

    /// Лучший живой прокси по последней пробе (для автовыбора).
    var bestProxyURL: String? {
        proxyProbe.filter { $0.value != nil }
            .sorted { ($0.value ?? 0) < ($1.value ?? 0) }
            .first?.key
    }

    // MARK: - Пробы живости (выборщик DNS)

    /// Результаты пробы DNS-серверов выборщика: id конфига → результат.
    /// Прогоняется при открытии DNSView.
    @Published private(set) var dnsProbes: [String: ProbeResult] = [:]

    /// Идет ли прогон проб выборщика.
    @Published private(set) var dnsProbesRunning = false

    /// Прогоняет пробы всех конфигов с серверами (выборщик DNS).
    /// Параллельно, результаты капают по мере готовности.
    func probeDNSConfigs() async {
        guard !dnsProbesRunning else { return }
        dnsProbesRunning = true
        dnsProbes = [:]
        defer { dnsProbesRunning = false }
        await withTaskGroup(of: (String, ProbeResult).self) { group in
            for config in allDNS where !config.servers.isEmpty {
                group.addTask {
                    let r = await DNSProbe.dns(config, mode: .udp)
                    return (config.id, r)
                }
            }
            for await (id, result) in group {
                dnsProbes[id] = result
            }
        }
    }

    // MARK: - Фронты (hot-обновление без пересборки)

    /// Актуальный список фронтов (базовые домены, без kws{dc}. префикса).
    /// Пусто = встроенный из CFDomains. Хранится в UserDefaults.
    @Published private(set) var frontBases: [String] = {
        guard let saved = UserDefaults.standard.stringArray(forKey: "frontBases"),
              !saved.isEmpty else { return [] }
        return saved
    }() {
        didSet { UserDefaults.standard.set(frontBases, forKey: "frontBases") }
    }

    /// Дата последнего успешного обновления списка фронтов.
    @Published private(set) var frontsUpdatedAt: Date? {
        didSet { UserDefaults.standard.set(frontsUpdatedAt, forKey: "frontsUpdatedAt") }
    }

    /// Статус последнего обновления (для UI).
    @Published var frontsUpdateMessage: String?

    /// URL списка фронтов. Апстрим (main + master для совместимости) и
    /// зеркала jsDelivr — GitHub в РФ плавает.
    private static let frontListURLs = [
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt",
        "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/master/.github/cfproxy-domains.txt",
        "https://cdn.jsdelivr.net/gh/Flowseal/tg-ws-proxy@main/.github/cfproxy-domains.txt",
        "https://fastly.jsdelivr.net/gh/Flowseal/tg-ws-proxy@main/.github/cfproxy-domains.txt",
    ]

    /// _dd() из proxy/config.py офф tg-ws-proxy: сдвиговый шифр на буквах
    /// имени + замена ".com" → ".co.uk". Апстрим намеренно хранит фронты
    /// в зашифрованном виде, чтобы их не выпиливали по реестру доменов.
    static func decodeFrontDomain(_ s: String) -> String? {
        guard s.hasSuffix(".com"), s.count > 4 else { return nil }
        let body = String(s.dropLast(4))
        let n = body.unicodeScalars.filter { CharacterSet.letters.contains($0) }.count
        var out = ""
        for ch in body {
            let scalars = Array(String(ch).unicodeScalars)
            guard let v = scalars.first, v.value < 128 else { return nil }
            let u = UInt8(v.value)
            if (u >= 97 && u <= 122) || (u >= 65 && u <= 90) {
                let base: UInt8 = u > 96 ? 97 : 65
                let shifted = (Int(u) - Int(base) - n) % 26
                let norm = (shifted + 26) % 26
                out.append(Character(UnicodeScalar(UInt8(base) + UInt8(norm))))
            } else {
                out.append(ch)
            }
        }
        return out + ".co.uk"
    }

    /// Обновляет список фронтов: скачивает шифротекст апстрима и
    /// расшифровывает его (_dd). НИКАКИХ сетевых проб и параллельных
    /// TLS-соединений: «0 из 20» никогда не мешало Telegram (он работал
    /// и с ним), а пачка probeFront() на старте убивала исходящие
    /// соединения расширения на сотовой сети. Проверку живости делает
    /// сам WS-каскад при подключении, как в рабочей версии 0.3.x.
    @discardableResult
    func updateFronts() async -> Bool {
        frontsUpdateMessage = "Обновление…"
        var rejection: String?
        for urlString in Self.frontListURLs {
            guard let url = URL(string: urlString) else { continue }
            var request = URLRequest(url: url)
            request.timeoutInterval = 10
            request.cachePolicy = .reloadIgnoringLocalCacheData
            do {
                let (data, response) = try await URLSession.shared.data(for: request)
                guard let http = response as? HTTPURLResponse, http.statusCode == 200 else { continue }
                let text = String(data: data, encoding: .utf8) ?? ""
                let encoded = text
                    .split(separator: "\n")
                    .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                    .filter { !$0.isEmpty && !$0.hasPrefix("#")
                              && $0.range(of: "^[a-z0-9][a-z0-9.-]*$", options: .regularExpression) != nil }
                guard encoded.count >= 3 else {
                    rejection = "битый файл (\(encoded.count) записей)"; continue
                }
                let decoded = encoded.compactMap { Self.decodeFrontDomain($0) }
                guard decoded.count >= 3 else {
                    rejection = "не удалось расшифровать"; continue
                }
                frontBases = Array(Set(decoded)).sorted()
                frontsUpdatedAt = Date()
                frontsUpdateMessage = "Обновлено: \(frontBases.count) доменов"
                return true
            } catch { continue }
        }
        if let rejection {
            frontsUpdateMessage = "Источник ответил, но список негодный: \(rejection). Оставил прежний."
        } else {
            frontsUpdateMessage = "Не удалось обновить (нет сети или источники недоступны)"
        }
        return false
    }

    // ── Смена сети: догонялка через журнал ──────────────────────
    /// In-app алерт «сеть менялась, пока туннель был включен».
    @Published var showNetChangeAlert = false
    /// UN.delegate — слабый; держим презентера навсегда.
    private static let bannerPresenter = BannerPresenter()
    private var lastToggleAt = Date.distantPast
    /// Растёт на каждый toggle/restart: сторож старта сравнивает своё
    /// поколение с текущим и не срабатывает на устаревших запусках.
    private var toggleGeneration = 0
    /// Выдана команда stop, подтверждение ещё идёт. Защищает быстрый
    // второй тап по «выкл» от превращения в старт.
    private var pendingStopIssued = false
    private var lastActiveAt = Date()
    private static let netTimeFmt: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    /// Вызывается при выходе приложения на передний план.
    func noteActive() {
        let since = lastActiveAt
        lastActiveAt = Date()
        // Кэш NETunnelProviderManager после фона устаревает — перечитываем,
        // иначе первый тап после возврата уйдёт не в ту сторону.
        Task { await reload() }
        // Сверка Live Activity: если туннель умер в фоне, активность могла
        // залипнуть «включено» — гасим при первом же пробуждении.
        syncLiveActivity()
        // Догоняем статистику: копим дельту байтов и секунды работы
        // (таймеров нет — только по событию возврата в foreground).
        Task { await recordUsageSnapshot() }
        // Если уведомления разрешены — их постит расширение (UN работают
        // и в фоне, и в форграунде через willPresent). Догонялка через
        // журнал — только при отказе в разрешении, иначе двойные алерты.
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            guard settings.authorizationStatus == .denied else { return }
            DispatchQueue.main.async {
                self.fetchStats()
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                    self.alertMissedNetChanges(since: since)
                }
            }
        }
    }

    private func alertMissedNetChanges(since: Date) {
        guard status == .connected, let text = journalText else { return }
        let cal = Calendar.current
        for line in text.split(separator: "\n") where line.contains("net_change:") {
            guard let head = line.split(separator: " ").first,
                  let t = Self.netTimeFmt.date(from: String(head)) else { continue }
            var dt = cal.date(
                bySettingHour: cal.component(.hour, from: t),
                minute: cal.component(.minute, from: t),
                second: cal.component(.second, from: t),
                of: Date()) ?? t
            if dt < since.addingTimeInterval(-43_200) { dt.addTimeInterval(86_400) }
            if dt > since {
                showNetChangeAlert = true
                return
            }
        }
    }

    /// Перезапуск: стоп → старт. Без saveToPreferences в фазе стопа:
    /// сохранение конфигурации включенного туннеля заставляет iOS
    /// пересоздать сессию (см. комментарий у stop).
    func restartTunnel() async {
        toggleGeneration += 1
        let gen = toggleGeneration
        let m = await refreshManager() ?? freshManager()
        let s = m.connection.status
        if s == .connected || s == .connecting || s == .reasserting {
            pendingStopIssued = true
            await stop(m, generation: gen)
        }
        // Ждём фактической смерти старой сессии: старт поверх dying
        // iOS не примет.
        for _ in 0..<40 {
            guard toggleGeneration == gen else { return }
            let cur = m.connection.status
            if cur == .disconnected || cur == .invalid { break }
            try? await Task.sleep(nanoseconds: 250_000_000)
        }
        guard toggleGeneration == gen else { return }
        do {
            try await start(m, needsFrontsUpdate: false, generation: gen)
        } catch {
            NSLog("[WSBridge] restart error: %@", error.localizedDescription)
            errorMessage = error.localizedDescription
            status = m.connection.status
        }
    }

    private var manager: NETunnelProviderManager?
    private var darwinObserver: CFRunLoopObserver?
    nonisolated(unsafe) private static var currentReader: JournalReader?

    init() {
        tunnelManagerRef = self
        NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let conn = note.object as? NEVPNConnection else { return }
            Task { @MainActor in self?.status = conn.status }
        }
        observeDarwinNotifications()
        // Статус может рассинхрониться с NEVPNStatusDidChange — кнопка
        // «выключить» мертвеет при залипшем .connecting (баг 81/82).
        // Самолечимся: читаем connection.status каждые 5 с, пока живо приложение.
        Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            guard let self, let m = self.manager else { return }
            let s = m.connection.status
            DispatchQueue.main.async {
                if self.status != s { self.status = s }
            }
        }
        UNUserNotificationCenter.current().delegate = Self.bannerPresenter
        Task { await reload() }
    }

    /// ponytail: Darwin notifications — единственный IPC без entitlements.
    /// Расширение постит события на каждом этапе; приложение слушает.
    private func observeDarwinNotifications() {
        for (index, event) in darwinEventNames.enumerated() {
            let name = "com.l1ratch.WSBridge.\(event)" as CFString
            CFNotificationCenterAddObserver(
                CFNotificationCenterGetDarwinNotifyCenter(),
                UnsafeRawPointer(bitPattern: index + 1),
                { _, observer, _, _, _ in
                    DispatchQueue.main.async {
                        guard let ref = tunnelManagerRef else { return }
                        let idx = (Int(bitPattern: observer) ?? 1) - 1
                        let eventName = darwinEventNames[safe: idx] ?? "unknown"
                        // ponytail: pkts и accept не должны перетирать WS-стадию —
                        // пробы Telegram плодят accept'ы без продолжения и прячут
                        // реальную стадию живой сессии.
                        if eventName == "pkts" {
                            ref.lastPacketSignal = Date()
                        } else if eventName == "accept" {
                            ref.lastAccept = Date()
                        } else {
                            ref.lastEvent = eventName
                            ref.lastEventTime = Date()
                        }
                        ref.updateStatsDisplay()
                    }
                },
                name,
                nil,
                .deliverImmediately
            )
        }
    }

    func updateStatsDisplay() {
        var parts: [String] = []
        if let event = lastEvent, let time = lastEventTime {
            let age = Int(Date().timeIntervalSince(time))
            parts.append("WS-стадия: \(event) (\(age)с назад)")
        } else {
            parts.append("WS-стадия: событий не было")
        }
        if let signal = lastPacketSignal {
            let age = Int(Date().timeIntervalSince(signal))
            parts.append(age < 3 ? "трафик течёт" : "последний трафик \(age)с назад")
        }
        if let accept = lastAccept {
            parts.append("accept: \(Int(Date().timeIntervalSince(accept)))с назад")
        }
        stats = parts.isEmpty ? "сигналов от расширения не было" : parts.joined(separator: "\n")
    }

    func fetchStats() {
        updateStatsDisplay()
        // История: тянем снапшот счётчиков у расширения и капаем дельту в
        // дневную агрегацию (событийно, без таймеров — батарея не страдает).
        Task { await recordUsageSnapshot() }
        // ponytail: журнал читается loopback TCP с 127.0.0.1:51001 — расширение
        // держит там NWListener (JournalServer). Loopback в туннель не попадает,
        // песочницы сокетам между процессами не мешают.
        journalText = "журнал: читаю…"
        // Отменяем ПРЕДЫДУЩИЙ ридер: noteActive() дергается на каждом
        // возврате в foreground, и без cancel() старый 5-секундный таймаут
        // обнулял currentReader уже НОВОГО ридера — журнал зависал на
        // «читаю…», а пачка Tasks подвешивала кнопку туннеля.
        Self.currentReader?.cancel()
        let reader = JournalReader { [weak self] text in
            Task { @MainActor in self?.journalText = text }
        }
        Self.currentReader = reader
        reader.run { [weak reader] in
            if Self.currentReader === reader { Self.currentReader = nil }
        }
    }

    /// Список всех файлов прогонов (страница «Все логи журнала»).
    func fetchJournalFiles() {
        Self.currentReader?.cancel()
        let reader = JournalReader(command: "list") { [weak self] text in
            let items = (try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [[String: Any]]) ?? []
            let files = items.compactMap { d -> JournalFile? in
                guard let n = d["name"] as? String else { return nil }
                return JournalFile(name: n,
                                   size: (d["size"] as? NSNumber)?.intValue ?? 0,
                                   date: d["date"] as? String ?? "")
            }
            Task { @MainActor in self?.journalFiles = files }
        }
        Self.currentReader = reader
        reader.run { [weak reader] in
            if Self.currentReader === reader { Self.currentReader = nil }
        }
    }

    /// Содержимое одного прогона. Экспорт делается системным ShareLink
    /// из UI (файл уже лежит в контейнере расширения, но мы отдаём текст,
    /// чтобы не возиться с межпроцессным доступом к ФС).
    func fetchJournalFile(name: String) {
        Self.currentReader?.cancel()
        journalFileText = "читаю…"
        let reader = JournalReader(command: "file:" + name) { [weak self] text in
            Task { @MainActor in self?.journalFileText = text }
        }
        Self.currentReader = reader
        reader.run { [weak reader] in
            if Self.currentReader === reader { Self.currentReader = nil }
        }
    }

    // MARK: - Глобальная статистика по дням

    /// Один день истории. Всё в «сырых» единицах (байты, секунды) —
    /// форматирование на экране.
    struct DayUsage: Codable, Equatable {
        var upBytes: UInt64 = 0        // от клиента (rxBytes расширения)
        var downBytes: UInt64 = 0      // к клиенту
        var seconds: TimeInterval = 0  // время в .connected
        var sessions: Int = 0          // сколько раз включали
    }

    /// Опубликованная история для графиков: [yyyy-MM-dd: DayUsage].
    @Published private(set) var usageHistory: [String: DayUsage] = TunnelManager.loadHistory()

    /// Последний снапшот счётчиков от расширения (монотонные, в рамках
    /// текущего запуска туннеля) — от него считаются дельты.
    private var lastSnapshot: (up: UInt64, down: UInt64, at: Date)?
    private var lastStatsSessionId: Int?
    private var statsPollTask: Task<Void, Never>?
    /// Время, когда туннель стал .connected в этот раз.
    private var connectedSince: Date?

    private static let historyKey = "usageHistory"
    private static let historyDays = 90

    private static func loadHistory() -> [String: DayUsage] {
        guard let data = UserDefaults.standard.data(forKey: historyKey),
              let dict = try? JSONDecoder().decode([String: DayUsage].self, from: data)
        else { return [:] }
        return dict
    }

    private static func dayKey(_ date: Date = Date()) -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        return f.string(from: date)
    }

    private static func saveHistory(_ dict: [String: DayUsage]) {
        // Ротация: старше 90 дней — вон.
        let cutoff = Calendar.current.date(byAdding: .day, value: -historyDays, to: Date()) ?? Date()
        let filtered = dict.filter { key, _ in
            guard let d = dayDate(from: key) else { return false }
            return d >= cutoff
        }
        if let data = try? JSONEncoder().encode(filtered) {
            UserDefaults.standard.set(data, forKey: historyKey)
        }
    }

    private static func dayDate(from key: String) -> Date? {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        return f.date(from: key)
    }

    /// Дневной слот (создаёт при первом обращении).
    private func day(_ key: String) -> DayUsage {
        usageHistory[key] ?? DayUsage()
    }

    private func mutateDay(_ key: String, _ body: (inout DayUsage) -> Void) {
        var d = day(key)
        body(&d)
        usageHistory[key] = d
        Self.saveHistory(usageHistory)
    }

    /// Событийный снапшот: опрашивает расширение через providerMessage,
    /// капает дельту байтов в сегодняшний слот. Вызывается: открытие экрана
    /// статистики, смена статуса, возврат приложения в foreground.
    /// Таймеров НЕТ — батарея не страдает, точности «по дням» хватает.
    func recordUsageSnapshot() async {
        // connectedSince, а не status: stop() зовёт снапшот, когда статус уже
        // оптимистично .disconnecting — сессию ещё можно опросить.
        guard let session = manager?.connection as? NETunnelProviderSession,
              connectedSince != nil
        else { return }
        // Uptime капаем здесь же: секунды, проведённые в .connected с
        // последнего снапшота (день сменился — пишется в новый слот).
        if let since = connectedSince {
            let now = Date()
            var seconds = now.timeIntervalSince(since)
            if seconds > 0 {
                // При переходе через полночь делим пропорционально.
                let key = Self.dayKey(now)
                let startKey = Self.dayKey(since)
                if key == startKey {
                    mutateDay(key) { $0.seconds += seconds }
                } else {
                    let midnight = Calendar.current.startOfDay(for: now)
                    let beforeMidnight = midnight.timeIntervalSince(since)
                    if beforeMidnight > 0 {
                        mutateDay(startKey) { $0.seconds += beforeMidnight }
                        seconds -= beforeMidnight
                    }
                    mutateDay(key) { $0.seconds += max(seconds, 0) }
                }
                connectedSince = now
            }
        }
        let reply: Data? = await withCheckedContinuation { cont in
            do {
                try session.sendProviderMessage(Data("stats".utf8)) { data in
                    cont.resume(returning: data)
                }
            } catch {
                cont.resume(returning: nil)
            }
        }
        guard let reply,
              let json = try? JSONSerialization.jsonObject(with: reply) as? [String: Any]
        else { return }
        if let active = json["activeProxy"] as? String {
            activeTGProxyKey = active
        }
        if let rttNum = json["activeProxyRtt"] as? NSNumber {
            activeTGProxyRttMs = rttNum.intValue
        }
        let up = ((json["txBytes"] ?? json["rxBytes"]) as? NSNumber)?.uint64Value ?? 0
        let down = ((json["wsDown"]) as? NSNumber)?.uint64Value ?? 0
        let sessionId = (json["sessionId"] as? NSNumber)?.intValue
        let now = Date()
        if sessionId != lastStatsSessionId {
            // Новый запуск туннеля: считаем все байты с нуля, не теряя первый снапшот.
            lastStatsSessionId = sessionId
            lastSnapshot = (0, 0, now)
        }
        let last = lastSnapshot ?? (0, 0, now)
        let dUp = up >= last.up ? up - last.up : up
        let dDown = down >= last.down ? down - last.down : down
        if dUp > 0 || dDown > 0 {
            mutateDay(Self.dayKey(now)) {
                $0.upBytes += dUp
                $0.downBytes += dDown
            }
        }
        lastSnapshot = (up, down, now)
    }

    private func startStatsPolling() {
        guard statsPollTask == nil else { return }
        statsPollTask = Task { [weak self] in
            while let self, !Task.isCancelled {
                await self.recordUsageSnapshot()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    private func stopStatsPolling() {
        statsPollTask?.cancel()
        statsPollTask = nil
    }

    /// Смена статуса: фиксируем включение/выключение сессии.
    func noteSessionEvent() {
        switch status {
        case .connected:
            if connectedSince == nil { connectedSince = Date() }
            mutateDay(Self.dayKey()) { $0.sessions += 1 }
            lastSnapshot = nil
            lastStatsSessionId = nil
            startStatsPolling()
        case .disconnected, .invalid:
            stopStatsPolling()
            activeTGProxyKey = ""
            activeTGProxyRttMs = 0
            // Финальный снапшот байтов — асинхронно, сколько успеем.
            Task { await recordUsageSnapshot() }
            connectedSince = nil
            lastSnapshot = nil
            lastStatsSessionId = nil
        default:
            break
        }
        syncLiveActivity()
    }

    // MARK: - Live Activity

    /// Сверяет активность с реальным статусом. Вызывается на каждую смену
    /// статуса и при выходе на передний план ( сверка после сна/смерти
    /// туннеля в фоне). Таймер внутри активности рисует система — мы лишь
    /// стартуем/обновляем/гасим её по статусу.
    func syncLiveActivity() {
        guard liveActivityEnabled else {
            endAllLiveActivities()
            return
        }
        let acts = Activity<TunnelActivityAttributes>.activities
        switch status {
        case .connecting, .reasserting:
            if acts.isEmpty {
                startLiveActivity(phase: .starting, start: Date())
            }
        case .connected:
            let start = connectedSince ?? Date()
            if let first = acts.first {
                updateLiveActivity(first, phase: .on, start: start)
                for extra in acts.dropFirst() { endLiveActivity(extra) }
            } else {
                startLiveActivity(phase: .on, start: start)
            }
        case .disconnected, .invalid:
            endAllLiveActivities()
        default:
            break
        }
    }

    private func startLiveActivity(phase: TunnelActivityAttributes.Phase, start: Date) {
        guard ActivityAuthorizationInfo().areActivitiesEnabled else { return }
        let content = ActivityContent(
            state: TunnelActivityAttributes.ContentState(phase: phase, startDate: start),
            staleDate: nil)
        do {
            _ = try Activity.request(
                attributes: TunnelActivityAttributes(), content: content, pushType: nil)
            logStatusEvent("live:start:\(phase.rawValue)")
        } catch {
            logStatusEvent("live:err:\(error.localizedDescription)")
        }
    }

    private func updateLiveActivity(
        _ activity: Activity<TunnelActivityAttributes>,
        phase: TunnelActivityAttributes.Phase,
        start: Date
    ) {
        let state = TunnelActivityAttributes.ContentState(phase: phase, startDate: start)
        Task { await activity.update(using: state) }
    }

    private func endLiveActivity(_ activity: Activity<TunnelActivityAttributes>) {
        Task {
            await activity.end(activity.content, dismissalPolicy: .immediate)
        }
    }

    private func endAllLiveActivities() {
        for a in Activity<TunnelActivityAttributes>.activities {
            endLiveActivity(a)
        }
    }

    /// Для экрана: отсортированные дни за N последних; 0 = за всё время.
    func usageDays(_ n: Int) -> [(day: String, usage: DayUsage)] {
        let keys = n <= 0
            ? usageHistory.keys.sorted()
            : Array(usageHistory.keys.sorted().suffix(n))
        return keys.map { ($0, usageHistory[$0]!) }
    }

    func reload() async {
        let all = (try? await NETunnelProviderManager.loadAllFromPreferences()) ?? []
        if all.count > 1 { await dedupeConfigs(all) }
        manager = (try? await NETunnelProviderManager.loadAllFromPreferences())?.first
        status = manager?.connection.status ?? .invalid
    }

    /// За годы сборок каждый «первый запуск» мог создать свою конфигурацию —
    /// в preferences копились дубликаты VPN-профиля. Живой держим один
    /// (первый, тот же, что видит System Settings); остальные выключенные
    /// удаляем, иначе их соединения путают direction-детект и «поднимают»
    /// туннель неожиданно.
    private func dedupeConfigs(_ all: [NETunnelProviderManager]) async {
        // Живой оставляем активный, иначе первый.
        let active = all.first { m in
            let s = m.connection.status
            return s == .connected || s == .connecting || s == .reasserting
        }
        guard let survivor = active ?? all.first else { return }
        for m in all {
            guard m !== survivor else { continue }
            let s = m.connection.status
            // Удаляем только заведомо неактивные дубликаты — чужую
            // работающую сессию не трогаем.
            guard s == .disconnected || s == .invalid else { continue }
            logStatusEvent("dedupe:remove:\(m.localizedDescription ?? "-")")
            try? await m.removeFromPreferences()
        }
    }

    /// Свежий менеджер из preferences. После фона/сна кэш устаревает:
    /// старый NEVPNConnection перестаёт управлять сессией, и stopVPNTunnel()
    /// тихо уходит в никуда — это и была «мёртвая кнопка».
    private func refreshManager() async -> NETunnelProviderManager? {
        if let fresh = try? await NETunnelProviderManager.loadAllFromPreferences().first {
            manager = fresh
        }
        return manager
    }

    func toggle(force: Bool = false) async {
        // Дебаунс минимальный — глотает только случайный дабл-тап. Быстрый
        // «выкл→вкл» — нормальный сценарий, он не должен съедаться.
        let tapAt = Date()
        let gap = tapAt.timeIntervalSince(lastToggleAt)
        guard force || gap > 0.4 else { return }
        lastToggleAt = tapAt
        errorMessage = nil
        toggleGeneration += 1
        let gen = toggleGeneration

        // МГНОВЕННЫЙ отклик UI: намерение выставляется синхронно, ДО первого
        // await. Иначе между тапом и реакцией экрана стоит IPC
        // loadAllPreferences (сотни мс) — кнопка выглядит «тупой».
        let cached = manager?.connection.status ?? status
        switch cached {
        case .connected, .connecting, .reasserting:
            status = .disconnecting
        default:
            status = .connecting // включая .disconnecting: тап = «включить»
        }

        let m = await refreshManager() ?? freshManager()
        // Направление — ТОЛЬКО по живому статусу, не по published.
        switch m.connection.status {
        case .connected, .connecting, .reasserting:
            pendingStopIssued = true
            await stop(m, generation: gen) // НЕ блокирует: команду отдали и вышли
        case .disconnecting:
            // Сессия ещё умирает. Тап в первые 0.8 с после «выкл» — это
            // дабл-тап по той же кнопке, игнорируем; позже — намерение «вкл»,
            // start() сам дождётся смерти старой сессии.
            if pendingStopIssued && gap < 0.8 {
                logStatusEvent("toggle:dup-stop:ignored")
                return
            }
            pendingStopIssued = false
            do {
                let needsFrontsUpdate =
                    (frontsUpdatedAt?.timeIntervalSinceNow ?? -3600) < -1800
                try await start(m, needsFrontsUpdate: needsFrontsUpdate, generation: gen)
            } catch {
                NSLog("[WSBridge] start error: %@", error.localizedDescription)
                errorMessage = error.localizedDescription
                status = m.connection.status
            }
        default:
            pendingStopIssued = false
            do {
                let needsFrontsUpdate =
                    (frontsUpdatedAt?.timeIntervalSinceNow ?? -3600) < -1800
                try await start(m, needsFrontsUpdate: needsFrontsUpdate, generation: gen)
            } catch {
                NSLog("[WSBridge] start error: %@", error.localizedDescription)
                errorMessage = error.localizedDescription
                status = m.connection.status
            }
        }
    }

    /// Первый запуск: конфигурации ещё нет. Сохранять менеджер без
    /// protocolConfiguration нельзя (NEVPNError 1), но start() заполняет
    /// его до saveToPreferences — поэтому просто отдаём пустой объект.
    private func freshManager() -> NETunnelProviderManager {
        let fresh = NETunnelProviderManager()
        fresh.localizedDescription = "WSBridge"
        return fresh
    }

    /// Выключение НЕ БЛОКИРУЕТ тап: команда stopVPNTunnel отдаётся системе и
    /// toggle возвращается — кнопка свободна сразу, быстрый «выкл→вкл»
    /// работает. Подтверждение отключения, борьба с «переподнялся сам» и
    // last-resort идут фоном под защитой поколения: новый тап гасит старый
    /// вотчер. НИ ОДНОГО saveToPreferences на живом туннеле: сохранение
    /// конфигурации активной сессии пересоздаёт её (симптом «выключил — сам
    /// включился, со второго раза выключается»).
    private func stop(_ m: NETunnelProviderManager, generation: Int) async {
        // Финальный снапшот статистики ДО остановки: после stopVPNTunnel
        // расширение уже не ответит, и последняя дельта байтов потерялась бы.
        await recordUsageSnapshot()
        m.connection.stopVPNTunnel()
        status = .disconnecting
        logStatusEvent("stop:issued:\(m.connection.status)")
        Task { @MainActor [weak self] in
            await self?.confirmStop(m, generation: generation)
        }
    }

    /// Фоновое подтверждение остановки: до 3 попыток, контрольный взгляд на
    /// «воскресение», в самом конце — выключение конфигурации (isEnabled
    /// вернёт start() при следующем включении).
    private func confirmStop(_ m: NETunnelProviderManager, generation: Int) async {
        for attempt in 1...3 {
            var wentDown = false
            for _ in 0..<24 {
                guard toggleGeneration == generation else { return }
                let s = m.connection.status
                if s == .disconnected || s == .invalid {
                    status = s
                    wentDown = true
                    break
                }
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
            guard toggleGeneration == generation else { return }
            if wentDown {
                // Контрольный взгляд через секунду: если сессия поднялась
                // обратно — это и есть «переподнялся сам», гасим ещё раз.
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard toggleGeneration == generation else { return }
                let s = m.connection.status
                if s == .disconnected || s == .invalid {
                    pendingStopIssued = false
                    logStatusEvent("stop:done")
                    return
                }
                logStatusEvent("stop:resurrected:\(s)")
                m.connection.stopVPNTunnel()
                continue
            }
            logStatusEvent("stop:timeout:\(m.connection.status)")
            _ = await refreshManager()
        }
        guard toggleGeneration == generation else { return }
        if let m2 = await refreshManager(),
           m2.connection.status != .disconnected, m2.connection.status != .invalid {
            guard toggleGeneration == generation else { return }
            logStatusEvent("stop:disableConfig")
            m2.isEnabled = false
            try? await m2.saveToPreferences()
            try? await m2.loadFromPreferences()
            status = m2.connection.status
            logStatusEvent("stop:disableConfig->\(status)")
        }
        pendingStopIssued = false
        if status == .connected || status == .connecting || status == .reasserting {
            errorMessage = "Туннель не выключился. Попробуй ещё раз."
        }
    }

    /// Строка в историю статусов (видна в Меню → Статистика) — благодаря
    /// ей следующий отчёт «кнопка не работает» будет с фактами, а не с
    /// догадками.
    private func logStatusEvent(_ text: String) {
        statusHistory.append("\(Self.netTimeFmt.string(from: Date())) \(text)")
        if statusHistory.count > 40 {
            statusHistory.removeFirst(statusHistory.count - 40)
        }
    }

    /// Включение: конфигурация пересоздаётся (worker/fronts/DNS доезжают
    /// до расширения только так), затем старт.
    private func start(
        _ m: NETunnelProviderManager,
        needsFrontsUpdate: Bool,
        generation: Int = 0
    ) async throws {
        // Быстрый «выкл→вкл»: старая сессия могла ещё умирать. iOS не
        // поднимет новую поверх dying — дожидаемся слота, оптимистичный
        // .connecting уже показывает намерение на экране.
        for _ in 0..<40 {
            if m.connection.status != .disconnecting { break }
            try? await Task.sleep(nanoseconds: 250_000_000)
        }
        guard toggleGeneration == generation else { return }
        if status != .connected {
            UNUserNotificationCenter.current()
                .requestAuthorization(options: [.alert]) { _, _ in }
        }
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleId
        proto.serverAddress = "WSBridge"
        let wd = workerDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        var config: [String: NSObject] = [:]
        if !wd.isEmpty { config["worker"] = wd as NSString }
        // Новые прокси Telegram (FakeTLS MTProto `ee` и SOCKS5) + фрагментация.
        let validTGProxies = tgProxyURLs.filter {
            guard let ep = ProxyEndpoint.parse($0) else { return false }
            return ep.kind == .mtprotoFakeTLS || ep.kind == .socks5
        }
        if !validTGProxies.isEmpty {
            config["tgProxies"] = validTGProxies as NSArray
        }
        if !selectedTGProxyKey.isEmpty {
            config["selectedTGProxyKey"] = selectedTGProxyKey as NSString
        }
        config["fragmentEnabled"] = fragmentEnabled as NSNumber
        config["fragmentSplitMode"] = fragmentSplitMode as NSString
        config["fragmentDelay"] = fragmentDelayMode as NSString
        config["legacyRelayEnabled"] = legacyRelayEnabled as NSNumber
        config["legacyWorkerEnabled"] = legacyWorkerEnabled as NSNumber
        config["legacyKwsEnabled"] = legacyKwsEnabled as NSNumber
        // WSBridge Relay: домен + ключ. Приоритетнее worker: расширение
        // при заданном relayHost шлёт Telegram-сессии через релей.
        // Ключ передаётся в providerConfiguration (доступен расширению),
        // но хранится в Keychain приложения, не в UserDefaults.
        let rh = relayHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let rk = relayKey.trimmingCharacters(in: .whitespacesAndNewlines)
        if !rh.isEmpty && !rk.isEmpty {
            config["relayHost"] = rh as NSString
            config["relayKey"] = rk as NSString
        }
        // «DC → IP»: по строке «номер:IP», невалидные расширение отбросит.
        let dcLines = dcMapText
            .split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        if !dcLines.isEmpty { config["dcMap"] = dcLines as NSArray }
        if !frontBases.isEmpty { config["fronts"] = frontBases as NSArray }
        // Тумблеры каскада: TLS-first и отключение CF-фронтов.
        if tlsFirst { config["tlsFirst"] = true as NSNumber }
        if frontsDisabled { config["frontsDisabled"] = true as NSNumber }
        // ── Вариант B: прокси по доменам через реальные IP + SNI ──────
        // DNS системы НЕ трогаем: сайты и Telegram резолвятся как обычно.
        // Домены включённых списков резолвим здесь, в Main App, и кладём
        // компактный набор CIDR в includedRoutes. Внутри туннеля TLSSNI
        // читает имя из ClientHello и решает: прокси или direct.
        if proxyDomainsEnabled {
            let domainList = await loadProxyDomains()
            let cidrs = await Self.resolveToCIDRs(domainList)
            let activeProxy: String?
            if selectedProxyIndex >= 0, selectedProxyIndex < proxyURLs.count {
                activeProxy = proxyURLs[selectedProxyIndex]
            } else if let best = bestProxyURL {
                activeProxy = best
            } else {
                activeProxy = proxyURLs.first
            }
            if !domainList.isEmpty, !cidrs.isEmpty, let activeProxy,
               ProxyEndpoint.parse(activeProxy) != nil {
                config["proxyDomains"] = domainList as NSArray
                config["routeCIDRs"] = cidrs as NSArray
                config["proxies"] = [activeProxy] as NSArray
                NSLog("[WSBridge] routeB: domains=%d cidrs=%d", domainList.count, cidrs.count)
            }
        }
        if !activeDNSServers.isEmpty {
            config["dns"] = activeDNSServers as NSArray
            // Транспорт выбирает пользователь (свитчер). Передаём РОВНО
            // один ключ: расширение ничего не додумывает за него.
            switch effectiveDNSMode {
            case .doh:
                if let doh = selectedDNS.dohURL { config["doh"] = doh as NSString }
            case .dot:
                if let dot = selectedDNS.dotHostname { config["dot"] = dot as NSString }
            case .udp:
                break // plain :53 — без шифрования
            case nil:
                break // ни DoT, ни DoH — plain :53
            }
        }
        proto.providerConfiguration = config.isEmpty ? nil : config
        m.protocolConfiguration = proto
        try await m.saveToPreferences()
        try await m.loadFromPreferences()
        // NEVPNErrorDomain error 2 (configurationDisabled): менеджер по умолчанию
        // сохраняется выключенным — включаем конфигурацию до старта туннеля.
        if !m.isEnabled {
            m.isEnabled = true
            try await m.saveToPreferences()
            try await m.loadFromPreferences()
        }
        manager = m
        try m.connection.startVPNTunnel()
        status = m.connection.status
        // Сторож: статус не сдвинулся за 20 с — расширение умерло молча.
        Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 20_000_000_000)
            guard let self, self.toggleGeneration == generation,
                  self.status == .connecting || self.status == .reasserting
            else { return }
            self.errorMessage = "Туннель не запустился. Попробуй ещё раз."
            if let conn = self.manager?.connection {
                self.status = conn.status
            }
        }
    }
}

/// ponytail: без willPresent UN-уведомления, пришедшие при открытом
/// приложении, молча дропаются системой — а смена сети случается именно
/// когда телефон в руках и приложение на экране. TunnelManager не NSObject,
/// поэтому конформность живёт в отдельном объекте; delegate слабый —
/// держим его в static let навсегда.
final class BannerPresenter: NSObject, UNUserNotificationCenterDelegate {
    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner]
    }
}
