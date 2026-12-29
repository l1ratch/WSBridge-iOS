import SwiftUI

/// Новый основной экран настройки прокси для Telegram (без личного VDS):
/// - `tg://proxy?server=...&port=...&secret=ee...` (FakeTLS MTProto)
/// - `socks5://[user:pass@]host:port`
/// + тумблер и режим задержки фрагментации хендшейка (`ClientHello` / `SOCKS5 CONNECT`).
struct TGProxiesView: View {
    @ObservedObject var tunnel: TunnelManager
    @State private var showAdd = false

    private var isLocked: Bool {
        tunnel.status == .connected || tunnel.status == .connecting || tunnel.status == .reasserting
    }

    var body: some View {
        Form {
            Section("Фрагментация хендшейка (DPI bypass)") {
                Toggle("Включить фрагментацию", isOn: $tunnel.fragmentEnabled)
                    .disabled(isLocked)
                if tunnel.fragmentEnabled {
                    Picker("Режим резки", selection: $tunnel.fragmentSplitMode) {
                        Text("Обычный").tag("normal")
                        Text("Улучшенный").tag("enhanced")
                    }
                    .pickerStyle(.segmented)
                    .disabled(isLocked)
                    Picker("Задержка между сегментами", selection: $tunnel.fragmentDelayMode) {
                        Text("Авто (15–35 / 50 мс)").tag("auto")
                        Text("Мягко (15–30 мс)").tag("soft")
                        Text("Как в статье (50 мс)").tag("article")
                    }
                    .disabled(isLocked)
                }
                Text("Для FakeTLS MTProto (`ee`) режет TLS ClientHello посреди SNI. Для SOCKS5 режет CONNECT на первые 4 байта + остаток с TCP_NODELAY.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Список прокси Telegram") {
                if tunnel.tgProxyURLs.isEmpty {
                    Text("Добавьте `tg://proxy?…&secret=ee…` или `socks5://[user:pass@]host:port`.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    Button {
                        tunnel.selectedTGProxyKey = ""
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Авто")
                                    .foregroundStyle(.primary)
                                Text("Сам выбирает рабочий прокси и переключается при сбое")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if tunnel.selectedTGProxyKey.isEmpty {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .disabled(isLocked)
                }
                ForEach(tunnel.tgProxyURLs.indices, id: \.self) { idx in
                    let raw = tunnel.tgProxyURLs[idx]
                    let parsed = ProxyEndpoint.parse(raw)
                    let key = parsed?.healthKey ?? ""
                    let isSelected = !key.isEmpty && tunnel.selectedTGProxyKey == key
                    let isActive = !key.isEmpty && tunnel.status == .connected && tunnel.activeTGProxyKey == key
                    Button {
                        if !key.isEmpty { tunnel.selectedTGProxyKey = key }
                    } label: {
                        HStack(spacing: 10) {
                            Circle()
                                .fill(isActive ? Color.green : Color.secondary.opacity(0.35))
                                .frame(width: 8, height: 8)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(parsed.map { "\($0.host):\($0.port)" } ?? raw)
                                    .font(.callout.monospaced())
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                HStack(spacing: 6) {
                                    if isActive {
                                        Text(tunnel.activeTGProxyRttMs > 0 ? "Активен · \(tunnel.activeTGProxyRttMs) мс" : "Активен")
                                            .font(.caption)
                                            .foregroundStyle(.green)
                                    } else if let probeOpt = tunnel.tgProxyProbe[raw] {
                                        if let ms = probeOpt {
                                            Text("\(ms) мс")
                                                .font(.caption)
                                                .foregroundStyle(ms > 1000 ? .orange : .green)
                                        } else {
                                            Text("недоступен")
                                                .font(.caption)
                                                .foregroundStyle(.red)
                                        }
                                    } else if let ep = parsed {
                                        Text(ep.kind == .mtprotoFakeTLS ? "FakeTLS" : "SOCKS5")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                            }
                            Spacer()
                            if isSelected {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(Color.accentColor)
                            }
                        }
                    }
                    .disabled(isLocked)
                }
                .onDelete { offsets in
                    for i in offsets {
                        let k = ProxyEndpoint.parse(tunnel.tgProxyURLs[i])?.healthKey
                        if k == tunnel.selectedTGProxyKey { tunnel.selectedTGProxyKey = "" }
                    }
                    tunnel.tgProxyURLs.remove(atOffsets: offsets)
                }
                .disabled(isLocked)

                Button {
                    showAdd = true
                } label: {
                    Label("Добавить прокси", systemImage: "plus.circle")
                }
                .disabled(isLocked)

                Button {
                    Task { await tunnel.probeTGProxies() }
                } label: {
                    HStack {
                        Label("Проверить доступность", systemImage: "bolt.horizontal")
                        if tunnel.tgProxyProbeRunning {
                            Spacer()
                            ProgressView()
                        }
                    }
                }
                .disabled(tunnel.tgProxyProbeRunning || tunnel.tgProxyURLs.isEmpty)
            }

            if isLocked {
                Section {
                    Text("Выключите туннель, чтобы изменить список прокси или параметры фрагментации.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Прокси Telegram")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                EditButton()
            }
        }
        .sheet(isPresented: $showAdd) {
            NavigationStack {
                TGProxyAddView(tunnel: tunnel)
            }
        }
    }
}

struct TGProxyAddView: View {
    @ObservedObject var tunnel: TunnelManager
    @Environment(\.dismiss) private var dismiss
    @State private var raw = ""

    private var trimmed: String {
        raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var parsed: ProxyEndpoint? {
        guard let ep = ProxyEndpoint.parse(trimmed),
              ep.kind == .mtprotoFakeTLS || ep.kind == .socks5 else {
            return nil
        }
        return ep
    }

    var body: some View {
        Form {
            Section("Ссылка или адрес прокси") {
                TextField("tg://proxy?server=…&port=443&secret=ee… или socks5://…", text: $raw, axis: .vertical)
                    .lineLimit(2...5)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .font(.callout.monospaced())

                if !trimmed.isEmpty {
                    if let ep = parsed {
                        Text("Распознано: \(ep.display)")
                            .font(.caption)
                            .foregroundStyle(.green)
                    } else if ProxyEndpoint.isLegacyMTProtoLink(trimmed) {
                        Text("Поддерживаются только FakeTLS MTProto ссылки с секретом `ee…` (обычные и `dd…` не проходят DPI).")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    } else {
                        Text("Ожидается `tg://proxy?…&secret=ee…`, `https://t.me/proxy?…&secret=ee…` или `socks5://[user:pass@]host:port`.")
                            .font(.caption)
                            .foregroundStyle(.orange)
                    }
                }
            }
            Section {
                Button("Сохранить") {
                    guard parsed != nil else { return }
                    if !tunnel.tgProxyURLs.contains(trimmed) {
                        tunnel.tgProxyURLs.append(trimmed)
                    }
                    dismiss()
                }
                .disabled(parsed == nil)
            }
        }
        .navigationTitle("Новый прокси Telegram")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("Отмена") { dismiss() }
            }
        }
    }
}
