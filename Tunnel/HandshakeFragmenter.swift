import Foundation
import Network

/// Хелпер фрагментации исходящего TCP-хендшейка (без зависимостей).
/// Применяется ТОЛЬКО к первому хендшейку нового TCP-соединения:
/// - `FakeTLS MTProto`: режет `TLS ClientHello` посреди поля `SNI` (2 сегмента).
/// - `SOCKS5`: режет пакет `CONNECT` на `[:4]` + пауза + `[4:]`.
/// Критично выставлять `TCP_NODELAY` (`NWProtocolTCP.Options.noDelay = true`),
/// чтобы алгоритм Нейгла не склеил два `send()` обратно в один сегмент.
enum HandshakeFragmenter {
    enum DelayPreset: String, CaseIterable {
        /// Авто: случайная пауза 15–35 мс (для FakeTLS).
        case auto
        /// Мягко: случайная пауза 15–30 мс.
        case soft
        /// Как в статье Habr 1124888: фиксированная пауза 50 мс.
        case article

        func delayMs(forSOCKS5: Bool) -> Int {
            switch self {
            case .auto:
                return forSOCKS5 ? 50 : Int.random(in: 15...35)
            case .soft:
                return Int.random(in: 15...30)
            case .article:
                return 50
            }
        }
    }

    /// TCP-параметры с выключенным алгоритмом Нейгла (`TCP_NODELAY`).
    static func makeTCPParameters(noDelay: Bool = true) -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = noDelay
        let params = NWParameters(tls: nil, tcp: tcp)
        params.prohibitConstrainedPaths = false
        return params
    }

    /// Делит `TLS ClientHello` на 2 сегмента прямо посреди имени хоста SNI.
    /// Если SNI не найден, fallback на разрез сразу после заголовка TLS-записи (байт 5).
    static func splitTLSClientHello(_ data: Data) -> (Data, Data) {
        if let range = TLSSNI.sniRange(in: data), range.count >= 2 {
            let mid = range.lowerBound + (range.count / 2)
            return (data.subdata(in: 0..<mid), data.subdata(in: mid..<data.count))
        }
        if data.count > 6 {
            let cut = 5
            return (data.subdata(in: 0..<cut), data.subdata(in: cut..<data.count))
        }
        return (data, Data())
    }

    /// Делит `SOCKS5 CONNECT` (`0x05 0x01 0x00 <ATYP> ...`) на `[:4]` и `[4:]`.
    static func splitSOCKS5Connect(_ data: Data) -> (Data, Data) {
        guard data.count > 4 else { return (data, Data()) }
        return (data.subdata(in: 0..<4), data.subdata(in: 4..<data.count))
    }

    /// Последовательно отправляет две части с паузой `delayMs` между ними.
    static func sendFragmented(
        conn: NWConnection,
        parts: (Data, Data),
        delayMs: Int,
        queue: DispatchQueue = .global(qos: .userInitiated),
        completion: @escaping (Error?) -> Void
    ) {
        guard !parts.1.isEmpty else {
            conn.send(content: parts.0, completion: .contentProcessed { err in
                completion(err)
            })
            return
        }
        conn.send(content: parts.0, completion: .contentProcessed { err in
            if let err {
                completion(err)
                return
            }
            queue.asyncAfter(deadline: .now() + .milliseconds(max(0, delayMs))) {
                conn.send(content: parts.1, completion: .contentProcessed { err2 in
                    completion(err2)
                })
            }
        })
    }
}
