import Foundation
import Network

/// Хелпер фрагментации исходящего TCP-хендшейка (без зависимостей).
/// Применяется ТОЛЬКО к первому хендшейку нового TCP-соединения:
/// - Режим `normal`: 2 сегмента (`ClientHello` посреди `SNI`, `SOCKS5 CONNECT` на `[:4]+[4:]`).
/// - Режим `extreme`: 3–5 случайных сегментов (минимум один разрез внутри `SNI`
///   для `ee`, первый разрез в `2..4` байта для `SOCKS5`) со случайным jitter.
/// Критично выставлять `TCP_NODELAY` (`NWProtocolTCP.Options.noDelay = true`),
/// чтобы алгоритм Нейгла не склеил сегменты обратно в один пакет.
enum HandshakeFragmenter {
    enum SplitMode: String, CaseIterable {
        case normal
        case enhanced

        static func parse(_ raw: String?) -> SplitMode {
            switch raw?.lowercased() {
            case "normal": return .normal
            case "enhanced", "extreme": return .enhanced
            default: return .enhanced
            }
        }

        var title: String {
            switch self {
            case .normal: return "Обычный"
            case .enhanced: return "Улучшенный"
            }
        }
    }

    enum DelayPreset: String, CaseIterable {
        /// Авто: случайная пауза 15–35 мс (для FakeTLS) / 50 мс (для SOCKS5).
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

        func extremeDelayMs() -> Int {
            switch self {
            case .auto:
                return Int.random(in: 10...45)
            case .soft:
                return Int.random(in: 10...30)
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

    static func splitTLSClientHelloChunks(_ data: Data, mode: SplitMode) -> [Data] {
        guard mode == .enhanced, data.count >= 12 else {
            let (p1, p2) = splitTLSClientHello(data)
            return p2.isEmpty ? [p1] : [p1, p2]
        }
        let targetChunks = Int.random(in: 3...5)
        let neededCuts = targetChunks - 1
        var cuts = Set<Int>()
        if let range = TLSSNI.sniRange(in: data), range.count >= 2 {
            cuts.insert(Int.random(in: (range.lowerBound + 1)..<range.upperBound))
        } else {
            cuts.insert(5)
        }
        var tries = 0
        while cuts.count < neededCuts && tries < 32 {
            cuts.insert(Int.random(in: 5..<(data.count - 1)))
            tries += 1
        }
        return slice(data, cuts: cuts.sorted())
    }

    /// Делит `SOCKS5 CONNECT` (`0x05 0x01 0x00 <ATYP> ...`) на `[:4]` и `[4:]`.
    static func splitSOCKS5Connect(_ data: Data) -> (Data, Data) {
        guard data.count > 4 else { return (data, Data()) }
        return (data.subdata(in: 0..<4), data.subdata(in: 4..<data.count))
    }

    static func splitSOCKS5ConnectChunks(_ data: Data, mode: SplitMode) -> [Data] {
        guard mode == .enhanced, data.count >= 6 else {
            let (p1, p2) = splitSOCKS5Connect(data)
            return p2.isEmpty ? [p1] : [p1, p2]
        }
        let targetChunks = min(Int.random(in: 3...5), data.count)
        let neededCuts = targetChunks - 1
        var cuts = Set<Int>()
        let firstMax = min(4, data.count - 1)
        let firstCut = Int.random(in: 2...firstMax)
        cuts.insert(firstCut)
        var tries = 0
        while cuts.count < neededCuts && firstCut + 1 < data.count && tries < 32 {
            cuts.insert(Int.random(in: (firstCut + 1)..<data.count))
            tries += 1
        }
        return slice(data, cuts: cuts.sorted())
    }

    private static func slice(_ data: Data, cuts: [Int]) -> [Data] {
        var out: [Data] = []
        var prev = 0
        for c in cuts where c > prev && c < data.count {
            out.append(data.subdata(in: prev..<c))
            prev = c
        }
        out.append(data.subdata(in: prev..<data.count))
        return out
    }

    /// Последовательно отправляет две части с паузой `delayMs` между ними.
    static func sendFragmented(
        conn: NWConnection,
        parts: (Data, Data),
        delayMs: Int,
        queue: DispatchQueue = .global(qos: .userInitiated),
        completion: @escaping (Error?) -> Void
    ) {
        let list = parts.1.isEmpty ? [parts.0] : [parts.0, parts.1]
        sendChunks(
            conn: conn,
            chunks: list,
            splitMode: .normal,
            delayPreset: delayMs == 50 ? .article : .auto,
            forSOCKS5: false,
            queue: queue,
            completion: completion
        )
    }

    static func sendChunks(
        conn: NWConnection,
        chunks: [Data],
        splitMode: SplitMode,
        delayPreset: DelayPreset,
        forSOCKS5: Bool,
        queue: DispatchQueue = .global(qos: .userInitiated),
        completion: @escaping (Error?) -> Void
    ) {
        let filtered = chunks.filter { !$0.isEmpty }
        guard !filtered.isEmpty else {
            completion(nil)
            return
        }
        func sendAt(_ idx: Int) {
            conn.send(content: filtered[idx], completion: .contentProcessed { err in
                if let err {
                    completion(err)
                    return
                }
                if idx + 1 >= filtered.count {
                    completion(nil)
                    return
                }
                let delay = (splitMode == .enhanced)
                    ? delayPreset.extremeDelayMs()
                    : delayPreset.delayMs(forSOCKS5: forSOCKS5)
                queue.asyncAfter(deadline: .now() + .milliseconds(max(0, delay))) {
                    sendAt(idx + 1)
                }
            })
        }
        sendAt(0)
    }
}
