import Foundation

/// Описание прокси: общий тип для app (настройки, парсинг, тест)
/// и extension (коннект).
/// Поддерживаются:
/// - `socks5://[user:pass@]host:port`
/// - `http://[user:pass@]host:port`
/// - `tg://proxy?server=...&port=...&secret=ee...` (FakeTLS MTProto)
/// - `https://t.me/proxy?server=...&port=...&secret=ee...`
struct ProxyEndpoint: Equatable, Codable {
    enum Kind: String, Equatable, Codable {
        case socks5
        case http
        case mtprotoFakeTLS
    }

    var kind: Kind
    var host: String
    var port: UInt16
    var user: String?
    var password: String?
    /// Полный hex-секрет для `mtprotoFakeTLS` (начинается с `ee`).
    var secretHex: String?
    /// Декодированный 16-байтовый ключ MTProto из `ee`-секрета.
    var mtprotoSecret: Data?
    /// Извлечённый SNI-домен для FakeTLS `ClientHello`.
    var fakeTLSSNI: String?

    /// Парсинг строки. `nil` = битый формат или неподдерживаемый секрет (например, не `ee`).
    static func parse(_ raw: String) -> ProxyEndpoint? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = s.lowercased()
        if lower.hasPrefix("tg://proxy?") || lower.hasPrefix("https://t.me/proxy?") {
            return parseMTProto(s)
        }
        let kind: Kind
        var rest = s
        if lower.hasPrefix("socks5://") {
            kind = .socks5; rest = String(s.dropFirst(9))
        } else if lower.hasPrefix("http://") {
            kind = .http; rest = String(s.dropFirst(7))
        } else {
            return nil
        }
        // [user:pass@]host:port
        var hostPort = rest
        var creds: String?
        if let at = rest.lastIndex(of: "@") {
            creds = String(rest[rest.startIndex..<at])
            hostPort = String(rest[rest.index(after: at)...])
        }
        var user: String? = nil
        var password: String? = nil
        if let creds {
            let parts = creds.split(separator: ":", maxSplits: 1)
            if parts.count == 2 {
                user = String(parts[0]); password = String(parts[1])
            } else {
                user = creds
            }
        }
        let hp = hostPort.split(separator: ":")
        guard hp.count == 2, let port = UInt16(hp[1]), !hp[0].isEmpty else { return nil }
        return ProxyEndpoint(kind: kind, host: String(hp[0]), port: port,
                             user: user, password: password)
    }

    /// Проверяет, что строка является `tg://proxy` / `t.me/proxy` ссылкой без FakeTLS (`ee`).
    static func isLegacyMTProtoLink(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard s.hasPrefix("tg://proxy?") || s.hasPrefix("https://t.me/proxy?") else { return false }
        return parseMTProto(raw) == nil
    }

    private static func parseMTProto(_ raw: String) -> ProxyEndpoint? {
        guard let comps = URLComponents(string: raw),
              let items = comps.queryItems else { return nil }
        let dict = Dictionary(items.compactMap { item in
            item.value.map { (item.name.lowercased(), $0.trimmingCharacters(in: .whitespacesAndNewlines)) }
        }, uniquingKeysWith: { first, _ in first })

        guard let server = dict["server"], !server.isEmpty,
              let portStr = dict["port"], let port = UInt16(portStr), port > 0,
              let secretRaw = dict["secret"]?.lowercased() else {
            return nil
        }
        // FakeTLS MTProto: 0xEE (1 байт) + 16 байт ключа + UTF-8 домен в hex.
        guard secretRaw.hasPrefix("ee"),
              secretRaw.count >= 2 + 32 + 2,
              let secretBytes = Data(hexString: secretRaw),
              secretBytes.count >= 18 else {
            return nil
        }
        let key16 = Data(secretBytes[1..<17])
        let sniBytes = Data(secretBytes[17...])
        guard let sni = String(data: sniBytes, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(),
              !sni.isEmpty else {
            return nil
        }
        return ProxyEndpoint(
            kind: .mtprotoFakeTLS,
            host: server,
            port: port,
            user: nil,
            password: nil,
            secretHex: secretRaw,
            mtprotoSecret: key16,
            fakeTLSSNI: sni
        )
    }

    /// Стабильный ключ для реестра здоровья.
    var healthKey: String {
        switch kind {
        case .socks5: return "socks5://\(host):\(port)"
        case .http: return "http://\(host):\(port)"
        case .mtprotoFakeTLS: return "ee://\(host):\(port)"
        }
    }

    /// Короткая подпись для UI (пароль и секрет маскируются).
    var display: String {
        switch kind {
        case .socks5:
            let auth = user != nil ? "***@" : ""
            return "socks5://\(auth)\(host):\(port)"
        case .http:
            let auth = user != nil ? "***@" : ""
            return "http://\(auth)\(host):\(port)"
        case .mtprotoFakeTLS:
            let sni = fakeTLSSNI ?? "faketls"
            return "mtproto(ee)://\(host):\(port) [\(sni)]"
        }
    }
}

private extension Data {
    init?(hexString: String) {
        let len = hexString.count
        guard len % 2 == 0 else { return nil }
        var data = Data(capacity: len / 2)
        var idx = hexString.startIndex
        for _ in 0..<(len / 2) {
            let next = hexString.index(idx, offsetBy: 2)
            guard let b = UInt8(hexString[idx..<next], radix: 16) else { return nil }
            data.append(b)
            idx = next
        }
        self = data
    }
}
