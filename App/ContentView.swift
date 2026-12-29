import SwiftUI
import NetworkExtension
import UIKit
import Charts

/// Главный экран: только молния-кнопка. Меню — системный ellipsis сверху справа.
/// iOS 26: настоящий Liquid Glass (glassEffect); 17-25: деградация в material.
struct ContentView: View {
    @StateObject private var tunnel = TunnelManager()
    @State private var showMenu = false
    @State private var boltFill = false
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @State private var showDNS = false
    /// DNS-выборщик заблокирован при живом туннеле: показываем алерт.
    @State private var showDNSBlockedAlert = false

    var body: some View {
        NavigationStack {
            ZStack {
                // Точка слияния: тёмная тема — глубокий navy, светлая — мягкий серо-голубой.
                Color(hex: colorScheme == .dark ? 0x0D1526 : 0xE8EDF5).ignoresSafeArea()

                // Верхнее свечение: одинаковое в обеих темах.
                // ponytail: blur 110 — дорогая операция. Раньше ЦВЕТ свечения
                // анимировался на каждый статус = перерисовка blur каждый кадр
                // (лаги на слабых устройствах, «кнопка тупит»). Теперь два
                // статичных blur-слоя кроссфейдятся по opacity — blur рендерится
                // один раз и кэшируется, анимируется только дешёвая прозрачность.
                ZStack {
                    Ellipse()
                        .fill(Color(hex: 0x1E3A6E))
                        .frame(width: 560, height: 520)
                        .blur(radius: 110)
                        .opacity(tunnel.status == .connected ? 0 : (colorScheme == .dark ? 0.55 : 0.45))
                    Ellipse()
                        .fill(Color(hex: 0x17A05E))
                        .frame(width: 560, height: 520)
                        .blur(radius: 110)
                        .opacity(tunnel.status == .connected ? (colorScheme == .dark ? 0.55 : 0.45) : 0)
                }
                .offset(y: -250)
                .animation(.easeInOut(duration: 0.8), value: tunnel.status)
                .ignoresSafeArea()

                // Нижняя глубина: тёмная тема — почти чёрный, светлая — мягкий тёплый серый.
                Ellipse()
                    .fill(Color(hex: colorScheme == .dark ? 0x040810 : 0xD5DAE4))
                    .frame(width: 700, height: 480)
                    .blur(radius: 130)
                    .opacity(colorScheme == .dark ? 0.85 : 0.6)
                    .offset(y: 400)
                    .ignoresSafeArea()

                VStack(spacing: 20) {
                    // Молния — и индикатор, и кнопка: тап включает/выключает.
                    // Анимация: цвет «заливает» молнию сверху вниз.
                    Button {
                        Task { await tunnel.toggle() }
                    } label: {
                        ZStack {
                            // База: серая молния
                            Image(systemName: "bolt.fill")
                                .font(.system(size: 170, weight: .bold))
                                .foregroundStyle(Color(.systemGray3))

                            // Заливка: зелёная, растёт сверху вниз
                            Image(systemName: "bolt.fill")
                                .font(.system(size: 170, weight: .bold))
                                .foregroundStyle(Color(hex: 0x17A05E))
                                .mask(alignment: .top) {
                                    Rectangle()
                                        .frame(height: boltFill ? 240 : 0)
                                        .animation(.easeOut(duration: 0.5), value: boltFill)
                                }
                        }
                        .shadow(color: boltFill ? Color(hex: 0x17A05E).opacity(0.6) : .black.opacity(0.2),
                                radius: boltFill ? 40 : 8)
                        .padding(48)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    // НЕ disabled ни в каком статусе: залипший published-статус
                    // не должен убивать тап (баг билдов 81-84). Направление
                    // решения toggle() читает живой connection.status,
                    // от дабл-тапов защищает дебаунс внутри toggle().
                    .onChange(of: tunnel.status) { _, newStatus in
                        boltFill = (newStatus == .connected)
                    }
                    .onAppear {
                        boltFill = (tunnel.status == .connected)
                    }

                    // Компактная плашка активного режима Telegram (заменила выбор DNS,
                    // который в режиме FakeTLS/SOCKS5 без VDS больше не нужен на главной).
                    Button {
                        if tunnel.status == .connected
                            || tunnel.status == .connecting
                            || tunnel.status == .reasserting {
                            showDNSBlockedAlert = true
                        } else {
                            showDNS = true
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: activeModeIcon)
                            Text(activeModeLabel)
                                .font(.body)
                            Circle()
                                .fill(activeModeReady ? Color(hex: 0x17A05E) : Color(.systemGray3))
                                .frame(width: 8, height: 8)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                    }
                    .modifier(DNSButtonStyle())
                    .controlSize(.large)

                    // Статус скрыт по просьбе владельца (не удалён).
                    Text(statusText)
                        .font(.headline)
                        .foregroundStyle(.secondary)
                        .hidden()

                    if let errorMessage = tunnel.errorMessage {
                        Text(errorMessage)
                            .font(.caption)
                            .foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal, 20)
                            .padding(.vertical, 10)
                            .glassCapsule()
                    }
                }

                // Версия и копирайт — одна строка, почти над «Домой».
                // Везде одна версия V.V.N: отдельного номера сборки в
                // скобках нет.
                Text("v\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?") · © 2026 l1ratch")
                    .font(.caption2)
                    .foregroundStyle(.secondary.opacity(0.5))
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
                    .padding(.bottom, 8)
            }
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showMenu = true
                    } label: {
                        Image(systemName: "ellipsis")
                            .font(.title3.weight(.semibold))
                    }
                }
            }
            .sheet(isPresented: $showMenu) {
                MenuView(tunnel: tunnel)
            }
            .sheet(isPresented: $showDNS) {
                NavigationStack {
                    TGProxiesView(tunnel: tunnel)
                }
            }
            .task { await tunnel.reload() }
            .onChange(of: scenePhase) { _, new in
                // noteActive сам перечитывает менеджер и статус.
                if new == .active { tunnel.noteActive() }
            }
            .alert("Сеть сменилась", isPresented: $tunnel.showNetChangeAlert) {
                Button("Перезапустить туннель") {
                    Task { await tunnel.restartTunnel() }
                }
                Button("Позже", role: .cancel) {}
            } message: {
                Text("Если интернет тормозит — перезапусти туннель.")
            }
            .alert("Туннель включен", isPresented: $showDNSBlockedAlert) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("Для изменения прокси выключите туннель.")
            }
        }
    }

    private var statusText: String {
        switch tunnel.status {
        case .connected: "Туннель активен"
        case .connecting: "Подключение…"
        case .reasserting: "Переподключение…"
        case .disconnecting: "Отключение…"
        default: "Туннель выключен"
        }
    }

    private var activeModeReady: Bool {
        !tunnel.tgProxyURLs.isEmpty || tunnel.legacyRelayEnabled || tunnel.legacyWorkerEnabled || tunnel.legacyKwsEnabled
    }

    private var activeModeIcon: String {
        if !tunnel.tgProxyURLs.isEmpty {
            return tunnel.fragmentEnabled ? "shield.lefthalf.filled" : "paperplane.fill"
        }
        if tunnel.legacyRelayEnabled { return "point.3.connected.trianglepath.dotted" }
        if tunnel.legacyWorkerEnabled { return "cloud" }
        if tunnel.legacyKwsEnabled { return "network" }
        return "plus.circle"
    }

    private var activeModeLabel: String {
        let count = tunnel.tgProxyURLs.count
        if count > 0 {
            let rtt = (tunnel.status == .connected && tunnel.activeTGProxyRttMs > 0)
                ? " · \(tunnel.activeTGProxyRttMs) мс"
                : ""
            if tunnel.selectedTGProxyKey.isEmpty {
                return "Авто\(rtt)"
            }
            if let ep = tunnel.tgProxyURLs.compactMap({ ProxyEndpoint.parse($0) })
                .first(where: { $0.healthKey == tunnel.selectedTGProxyKey }) {
                let short = ep.host.split(separator: ".").first.map(String.init) ?? ep.host
                return "\(short)\(rtt)"
            }
            return "Авто\(rtt)"
        }
        if tunnel.legacyRelayEnabled { return "Резерв: реле" }
        if tunnel.legacyWorkerEnabled { return "Резерв: Worker" }
        if tunnel.legacyKwsEnabled { return "Резерв: kws" }
        return "Добавить прокси"
    }
}

/// Меню: компактный корень, редкие и устаревшие настройки убраны в подменю.
struct MenuView: View {
    @ObservedObject var tunnel: TunnelManager
    @Environment(\.dismiss) private var dismiss
    @State private var showLiveInfo = false

    var body: some View {
        NavigationStack {
            Form {
                Section("Основное") {
                    NavigationLink {
                        TGProxiesView(tunnel: tunnel)
                    } label: {
                        HStack {
                            Label("Прокси Telegram", systemImage: "shield.lefthalf.filled")
                            Spacer()
                            Text(tunnel.tgProxyURLs.isEmpty ? "не задано" : "\(tunnel.tgProxyURLs.count)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    NavigationLink {
                        StatsView(tunnel: tunnel)
                    } label: {
                        Label("Статистика", systemImage: "chart.bar")
                    }
                    NavigationLink {
                        JournalView(tunnel: tunnel)
                    } label: {
                        Label("Журнал туннеля", systemImage: "doc.text")
                    }
                    Toggle(isOn: $tunnel.liveActivityEnabled) {
                        HStack(spacing: 6) {
                            Label("Live Activity", systemImage: "bolt.badge.clock")
                            Image(systemName: "info.circle")
                                .font(.body.weight(.medium))
                                .foregroundStyle(Color.accentColor.opacity(0.8))
                                .onTapGesture { showLiveInfo = true }
                                .popover(isPresented: $showLiveInfo) {
                                    Text("Молния и таймер аптайма в Dynamic Island и на экране блокировки. Таймер рисует система, на батарею не влияет.")
                                        .font(.callout)
                                        .fixedSize(horizontal: false, vertical: true)
                                        .padding(14)
                                        .frame(width: 240)
                                        .presentationCompactAdaptation(.popover)
                                }
                        }
                    }
                }
                Section {
                    NavigationLink {
                        AdvancedSettingsView(tunnel: tunnel)
                    } label: {
                        Label("Дополнительно", systemImage: "slider.horizontal.3")
                    }
                    NavigationLink {
                        LegacySettingsView(tunnel: tunnel)
                    } label: {
                        HStack {
                            Label("Резерв / Устаревшее", systemImage: "archivebox")
                            Spacer()
                            if tunnel.legacyRelayEnabled || tunnel.legacyWorkerEnabled || tunnel.legacyKwsEnabled {
                                Text("вкл")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                    }
                }
                Section {
                    NavigationLink {
                        AboutView()
                    } label: {
                        Label("О программе", systemImage: "info.circle")
                    }
                }
            }
            .navigationTitle("Меню")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Готово") { dismiss() }
                }
            }
        }
    }
}

/// Подменю редких настроек: DNS, маршрутизация доменов и архив логов.
struct AdvancedSettingsView: View {
    @ObservedObject var tunnel: TunnelManager

    var body: some View {
        Form {
            Section("Сеть и маршрутизация") {
                NavigationLink {
                    DNSView(tunnel: tunnel)
                } label: {
                    HStack {
                        Label("Активный DNS", systemImage: "network")
                        Spacer()
                        Text(tunnel.selectedDNS.name)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                NavigationLink {
                    DNSManageView(tunnel: tunnel)
                } label: {
                    Label("DNS-серверы", systemImage: "list.bullet.rectangle")
                }
                NavigationLink {
                    LocalDNSView(tunnel: tunnel)
                } label: {
                    Label("Прокси по доменам", systemImage: "server.rack")
                }
            }
            Section("Диагностика") {
                NavigationLink {
                    AllJournalView(tunnel: tunnel)
                } label: {
                    Label("Все логи журнала", systemImage: "doc.text.fill")
                }
            }
        }
        .navigationTitle("Дополнительно")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Подменю резервных/устаревших транспортов (выключены по умолчанию).
struct LegacySettingsView: View {
    @ObservedObject var tunnel: TunnelManager

    var body: some View {
        Form {
            Section("Транспорты") {
                Toggle(isOn: $tunnel.legacyRelayEnabled) {
                    Label("Реле (VDS)", systemImage: "point.3.connected.trianglepath.dotted")
                }
                .disabled(tunnel.status == .connected)
                Toggle(isOn: $tunnel.legacyWorkerEnabled) {
                    Label("CF Worker (pipe)", systemImage: "cloud")
                }
                .disabled(tunnel.status == .connected)
                Toggle(isOn: $tunnel.legacyKwsEnabled) {
                    Label("kws-фронты (старый каскад)", systemImage: "network.badge.shield.half.filled")
                }
                .disabled(tunnel.status == .connected)
            }
            Section("Параметры") {
                NavigationLink {
                    WorkerView(tunnel: tunnel)
                } label: {
                    Label("Релей и воркер", systemImage: "antenna.radiowaves.left.and.right")
                }
                Button {
                    Task { await tunnel.updateFronts() }
                } label: {
                    Label("Обновить список фронтов", systemImage: "arrow.triangle.2.circlepath")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                if tunnel.frontsUpdateMessage != nil || tunnel.frontsUpdatedAt != nil {
                    VStack(alignment: .leading, spacing: 2) {
                        if let msg = tunnel.frontsUpdateMessage {
                            Text(msg)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        if let updated = tunnel.frontsUpdatedAt {
                            Text("Список обновлён: \(updated.formatted(date: .abbreviated, time: .shortened))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Section {
                Text("Эти механизмы оставлены только как резерв и выключены по умолчанию. Используются, если основной пул прокси Telegram пуст или полностью недоступен.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Резерв / Устаревшее")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// CF Worker: настройка собственного worker'а + «DC → IP» (формат тгвспрокси).
/// WSBridge Relay: домен + ключ авторизации (см. relay/ в репозитории).
struct WorkerView: View {
    @ObservedObject var tunnel: TunnelManager

    var body: some View {
        Form {
            Section {
                TextField("worker.example.com, второй.doma.in", text: $tunnel.workerDomain)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(tunnel.status == .connected)
                Text(workerHint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } header: {
                Text("CF Worker")
            } footer: {
                Text("Домен вашего воркера в Cloudflare. Несколько — через запятую, распределение round-robin. Пусто — kws-фронты Cloudflare.")
            }
            Section {
                TextField("relay.example.com", text: $tunnel.relayHost)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .disabled(tunnel.status == .connected)
                SecureField("Ключ авторизации", text: $tunnel.relayKey)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(tunnel.status == .connected)
                Text(relayHint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                if !tunnel.relayHost.isEmpty && tunnel.relayKey.isEmpty {
                    Label("Без ключа релей не пустит", systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
                Link(destination: URL(string: "https://github.com/l1ratch/WSBridge-iOS/tree/main/relay")!) {
                    Label("Готовый Docker-набор WSBridge Relay", systemImage: "shippingbox")
                        .font(.caption)
                }
            } header: {
                Text("WSBridge Relay")
            } footer: {
                Text("Свой сервер (Docker) с ключом подтверждения. Приоритетнее CF Worker. Ключ выдаётся один раз при первом запуске контейнера.")
            }
            Section("Датацентры Telegram (DC → IP)") {
                TextEditor(text: $tunnel.dcMapText)
                    .font(.system(.body, design: .monospaced))
                    .frame(minHeight: 80)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .disabled(tunnel.status == .connected)
                Text("По одному правилу на строку, формат «номер:IP». Перенаправляет dial worker'а: соединение к DC с этим номером пойдёт на указанный IP. Пусто — как выбрал Telegram. Работает только в режиме CF Worker.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Text("Канонические адреса: DC2 — 149.154.167.220, DC4 — 149.154.167.91. Пример: «2:149.154.167.220»")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
            Section {
                Toggle("Сначала TLS (без ws://…:80)", isOn: $tunnel.tlsFirst)
                    .disabled(tunnel.status == .connected)
                Toggle("Отключить CF-фронты", isOn: $tunnel.frontsDisabled)
                    .disabled(tunnel.status == .connected)
            } header: {
                Text("Каскад kws (фронты)")
            } footer: {
                Text("Действуют в режиме kws-каскада (когда релей и воркер не заданы). TLS: если порт 80 фильтруется — не тратить попытки на ws://…:80. Отключение фронтов: сразу прямые IP гейтвеев — когда фронты заблокированы волной. По умолчанию оба выключены: порядок транспортов подстраивается сам по успехам.")
            }
        }
        .navigationTitle("Релей и воркер")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var workerHint: String {
        let wd = tunnel.workerDomain.trimmingCharacters(in: .whitespaces)
        if wd.isEmpty {
            return tunnel.relayHost.isEmpty ? "Пусто = kws-фронты Cloudflare (основной режим)."
                                            : "Не используется: задан WSBridge Relay."
        }
        let count = wd.split(separator: ",").filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
        if count > 1 {
            return "Pipe-режим, \(count) домена: соединения распределяются round-robin."
        }
        return "Pipe-режим через свой CF worker."
    }

    private var relayHint: String {
        let h = tunnel.relayHost.trimmingCharacters(in: .whitespaces)
        if h.isEmpty { return "Пусто — релей не используется." }
        if !h.contains(".") { return "Похоже на неполный домен." }
        if tunnel.relayKey.isEmpty { return "Введите ключ авторизации." }
        return "Подключение: wss://\(h)/bridge с ключом."
    }
}

/// Журнал ТЕКУЩЕГО прогона. Автопрокрутка к низу (свежее внизу),
/// плавающая кнопка «вниз/вверх» в зависимости от положения.
struct JournalView: View {
    @ObservedObject var tunnel: TunnelManager
    @State private var atBottom = true

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    Color.clear.frame(height: 1).id("journalTop")
                    Text(tunnel.journalText ?? "")
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding()
                    // Якорь для автопрокрутки к самому свежему.
                    Color.clear.frame(height: 1).id("journalBottom")
                }
            }
            // Автопрокрутка к низу при каждом обновлении лога, пока
            // пользователь сам не нажал «К началу» (atBottom = false).
            .onChange(of: tunnel.journalText) { _, _ in
                guard atBottom else { return }
                withAnimation(.easeOut(duration: 0.2)) {
                    proxy.scrollTo("journalBottom", anchor: .bottom)
                }
            }
            .onAppear {
                if tunnel.journalText == nil { tunnel.fetchStats() }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) {
                    proxy.scrollTo("journalBottom", anchor: .bottom)
                }
            }
            // Кнопка: внизу → листаем к началу, не внизу → к свежему.
            .overlay(alignment: .bottomTrailing) {
                Button {
                    withAnimation(.easeOut(duration: 0.25)) {
                        if atBottom {
                            proxy.scrollTo("journalTop", anchor: .top)
                        } else {
                            proxy.scrollTo("journalBottom", anchor: .bottom)
                        }
                        atBottom.toggle()
                    }
                } label: {
                    Image(systemName: atBottom ? "arrow.up.circle.fill" : "arrow.down.circle.fill")
                        .font(.title2)
                        .symbolRenderingMode(.hierarchical)
                        .padding(10)
                        .background(.ultraThinMaterial, in: Circle())
                }
                .padding(.trailing, 16)
                .padding(.bottom, 16)
                .accessibilityLabel(atBottom ? "К началу" : "К свежему")
            }
        }
        .navigationTitle("Журнал")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .bottomBar) {
                Button {
                    tunnel.fetchStats()
                } label: {
                    Label("Обновить", systemImage: "arrow.clockwise")
                }
                Spacer()
                Button {
                    UIPasteboard.general.string = tunnel.journalText ?? ""
                } label: {
                    Label("Скопировать", systemImage: "doc.on.doc")
                }
                .disabled((tunnel.journalText ?? "").isEmpty)
                Spacer()
                if let url = exportFileURL {
                    ShareLink(item: url) {
                        Label("Поделиться", systemImage: "square.and.arrow.up")
                    }
                }
            }
        }
    }

    private var exportFileURL: URL? {
        guard let text = tunnel.journalText, !text.isEmpty else { return nil }
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("WSBridge-journal-current.log")
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
            return url
        } catch { return nil }
    }
}

// MARK: - Все логи журнала

/// Список файлов прогонов. Каждый можно открыть и посмотреть, либо
/// экспортировать системным «Поделиться».
struct AllJournalView: View {
    @ObservedObject var tunnel: TunnelManager

    var body: some View {
        List {
            Section {
                Text("Каждое включение туннеля пишется в отдельный файл целиком, без обрезания. Хранятся последние 20 прогонов.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("Файлы") {
                ForEach(tunnel.journalFiles) { file in
                    NavigationLink {
                        JournalFileView(tunnel: tunnel, file: file)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 3) {
                                Text(file.name)
                                    .font(.system(.caption, design: .monospaced))
                                Text("\(Self.humanSize(file.size)) · \(file.date)")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                        }
                    }
                }
                if tunnel.journalFiles.isEmpty {
                    Text("Логов пока нет")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle("Все логи журнала")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    tunnel.fetchJournalFiles()
                } label: { Label("Обновить", systemImage: "arrow.clockwise") }
            }
        }
        .onAppear { tunnel.fetchJournalFiles() }
    }

    static func humanSize(_ bytes: Int) -> String {
        if bytes < 1024 { return "\(bytes) Б" }
        if bytes < 1024 * 1024 { return "\(bytes / 1024) КБ" }
        return String(format: "%.1f МБ", Double(bytes) / 1024 / 1024)
    }
}

/// Просмотр одного файла прогона + системный экспорт.
struct JournalFileView: View {
    @ObservedObject var tunnel: TunnelManager
    let file: TunnelManager.JournalFile

    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                Text(tunnel.journalFileText ?? "")
                    .font(.system(.caption2, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding()
                    .id("top")
                Color.clear.frame(height: 1).id("bottom")
            }
            .overlay(alignment: .bottomTrailing) {
                Button {
                    withAnimation { proxy.scrollTo("bottom", anchor: .bottom) }
                } label: {
                    Image(systemName: "arrow.down.circle.fill")
                        .font(.title2).symbolRenderingMode(.hierarchical)
                        .padding(10).background(.ultraThinMaterial, in: Circle())
                }
                .padding(16)
            }
        }
        .navigationTitle(file.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .bottomBar) {
                Button {
                    tunnel.fetchJournalFile(name: file.name)
                } label: { Label("Обновить", systemImage: "arrow.clockwise") }
                Spacer()
                if let url = exportURL {
                    ShareLink(item: url) {
                        Label("Поделиться", systemImage: "square.and.arrow.up")
                    }
                }
            }
        }
        .onAppear { tunnel.fetchJournalFile(name: file.name) }
    }

    private var exportURL: URL? {
        guard let text = tunnel.journalFileText, !text.isEmpty,
              !text.hasPrefix("файл недоступен"), text != "читаю…" else { return nil }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(file.name)
        do { try text.write(to: url, atomically: true, encoding: .utf8); return url }
        catch { return nil }
    }
}

/// Статистика живого туннеля (Darwin-события от расширения).
struct StatsView: View {
    @ObservedObject var tunnel: TunnelManager
    @State private var rangeDays = 7
    /// Свежий снапшот с расширения при открытии экрана.
    @State private var refreshed = false

    private var days: [(day: String, usage: TunnelManager.DayUsage)] {
        tunnel.usageDays(rangeDays)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                rangePicker
                summaryCards
                directionRatioCard
                trafficChart
                uptimeChart
                livePulse
                diagnosticsSection
            }
            .padding(.vertical)
        }
        .navigationTitle("Статистика")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            tunnel.fetchStats()
            // Опрос счётчиков у расширения — чтобы текущая сессия попала
            // в историю ещё до выключения.
            if !refreshed {
                refreshed = true
                Task { await tunnel.recordUsageSnapshot() }
            }
        }
    }

    /// Период — сегмент-контрол в контенте, НЕ в тулбаре: на iOS 26 тулбар
    /// сам стеклянный, и Picker поверх него рисовал второе стекло.
    private var rangePicker: some View {
        Picker("", selection: $rangeDays) {
            Text("7 дней").tag(7)
            Text("30 дней").tag(30)
            Text("90 дней").tag(90)
            Text("Всё").tag(0)
        }
        .pickerStyle(.segmented)
        .padding(.horizontal)
    }

    // MARK: - Сводка (честно считается по выбранному периоду)

    private var totalUp: UInt64 { days.reduce(0) { $0 + $1.usage.upBytes } }
    private var totalDown: UInt64 { days.reduce(0) { $0 + $1.usage.downBytes } }
    private var totalTraffic: UInt64 { totalUp + totalDown }
    private var totalSeconds: TimeInterval { days.reduce(0) { $0 + $1.usage.seconds } }
    private var totalSessions: Int { days.reduce(0) { $0 + $1.usage.sessions } }
    private var activeDayCount: Int {
        max(days.filter { $0.usage.upBytes + $0.usage.downBytes > 0 || $0.usage.seconds > 0 }.count, 1)
    }
    private var avgDailyTraffic: UInt64 { totalTraffic / UInt64(activeDayCount) }
    private var avgDailySeconds: TimeInterval { totalSeconds / Double(activeDayCount) }

    private var summaryCards: some View {
        VStack(spacing: 10) {
            HStack(spacing: 10) {
                statCard(
                    title: "Трафик",
                    value: Self.bytes(totalTraffic),
                    subtitle: "≈ \(Self.bytes(avgDailyTraffic))/день",
                    icon: "arrow.up.arrow.down", tint: 0x17A05E)
                statCard(
                    title: "Время работы",
                    value: Self.duration(totalSeconds),
                    subtitle: totalSessions > 0 ? "\(totalSessions) вкл. · ≈ \(Self.duration(avgDailySeconds))/д" : "—",
                    icon: "clock", tint: 0x4A7BD0)
            }
            if tunnel.status == .connected {
                Text("Текущая сессия активна — итог обновляется по снимкам и при выключении.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 4)
            }
        }
        .padding(.horizontal)
    }

    private var directionRatioCard: some View {
        let downShare: Double = totalTraffic > 0 ? Double(totalDown) / Double(totalTraffic) : 0.5
        let downPct = Int((downShare * 100).rounded())
        let upPct = totalTraffic > 0 ? (100 - downPct) : 0
        return VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Баланс ↑ / ↓")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("↓ \(Self.bytes(totalDown)) (\(totalTraffic > 0 ? "\(downPct)%" : "—"))  ·  ↑ \(Self.bytes(totalUp)) (\(totalTraffic > 0 ? "\(upPct)%" : "—"))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            GeometryReader { geo in
                HStack(spacing: 2) {
                    RoundedRectangle(cornerRadius: 4)
                        .fill(Color(hex: 0x17A05E).gradient)
                        .frame(width: max(0, geo.size.width * downShare))
                    RoundedRectangle(cornerRadius: 4)
                        .fill(Color(hex: 0x4A7BD0).gradient)
                }
            }
            .frame(height: 8)
            .clipShape(Capsule())
        }
        .padding(12)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))
        .padding(.horizontal)
    }

    private func statCard(title: String, value: String, subtitle: String,
                          icon: String, tint: UInt32) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 5) {
                Image(systemName: icon)
                    .font(.caption2.weight(.semibold))
                Text(title)
                    .font(.caption2.weight(.semibold))
            }
            .foregroundStyle(Color(hex: tint).opacity(0.9))
            Text(value)
                .font(.system(.title3, design: .rounded).weight(.semibold))
                .minimumScaleFactor(0.7)
                .lineLimit(1)
            Text(subtitle)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 14))
    }

    // MARK: - Графики

    private var labelStride: Int {
        if days.count <= 8 { return 1 }
        if days.count <= 31 { return 5 }
        return 14
    }

    private var visibleLabels: Set<String> {
        var out = Set<String>()
        for (idx, item) in days.enumerated() where idx % labelStride == 0 || idx == days.count - 1 {
            out.insert(Self.shortDay(item.day))
        }
        return out
    }

    private var trafficChart: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Трафик по дням")
                    .font(.headline)
                Spacer()
                if totalTraffic > 0 {
                    Text(Self.bytes(totalTraffic))
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            if days.allSatisfy({ $0.usage.upBytes + $0.usage.downBytes == 0 }) {
                emptyHint("Пока пусто — данные появятся после работы туннеля.")
            } else {
                let labels = visibleLabels
                Chart(days, id: \.day) { item in
                    let xLabel = Self.shortDay(item.day)
                    BarMark(
                        x: .value("День", xLabel),
                        y: .value("МБ", Double(item.usage.downBytes) / 1_048_576.0)
                    )
                    .foregroundStyle(by: .value("Направление", "Входящий"))
                    .cornerRadius(4)
                    BarMark(
                        x: .value("День", xLabel),
                        y: .value("МБ", Double(item.usage.upBytes) / 1_048_576.0)
                    )
                    .foregroundStyle(by: .value("Направление", "Исходящий"))
                    .cornerRadius(4)
                }
                .chartForegroundStyleScale([
                    "Входящий": Color(hex: 0x17A05E),
                    "Исходящий": Color(hex: 0x4A7BD0),
                ])
                .chartXAxis {
                    AxisMarks { value in
                        if let s = value.as(String.self), labels.contains(s) {
                            AxisValueLabel()
                        }
                    }
                }
                .chartYAxis {
                    AxisMarks(position: .leading)
                }
                .chartYAxisLabel("МБ")
                .chartLegend(position: .bottom, spacing: 8)
                .frame(height: 200)
            }
        }
        .padding(14)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16))
        .padding(.horizontal)
    }

    private var uptimeChart: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Время работы")
                    .font(.headline)
                Spacer()
                if totalSeconds > 0 {
                    Text("ср. \(Self.duration(avgDailySeconds))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            if days.allSatisfy({ $0.usage.seconds == 0 }) {
                emptyHint("Пока пусто — данные появятся после работы туннеля.")
            } else {
                let labels = visibleLabels
                let avgHours = avgDailySeconds / 3600.0
                Chart {
                    ForEach(days, id: \.day) { item in
                        BarMark(
                            x: .value("День", Self.shortDay(item.day)),
                            y: .value("Часы", item.usage.seconds / 3600.0)
                        )
                        .foregroundStyle(Color(hex: 0x17A05E).gradient)
                        .cornerRadius(4)
                    }
                    if avgHours > 0 {
                        RuleMark(y: .value("Среднее", avgHours))
                            .lineStyle(StrokeStyle(lineWidth: 1, dash: [4, 4]))
                            .foregroundStyle(.secondary.opacity(0.7))
                    }
                }
                .chartXAxis {
                    AxisMarks { value in
                        if let s = value.as(String.self), labels.contains(s) {
                            AxisValueLabel()
                        }
                    }
                }
                .chartYAxis {
                    AxisMarks(position: .leading)
                }
                .chartYAxisLabel("часы")
                .frame(height: 160)
            }
        }
        .padding(14)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 16))
        .padding(.horizontal)
    }

    private func emptyHint(_ text: String) -> some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: - Живой пульс (бывшая «статистика туннеля»)

    private var livePulse: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Живой пульс")
                .font(.headline)
            Text(tunnel.stats ?? "Нет данных — туннель не запущен")
                .font(.system(.footnote, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(12)
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12))
        }
        .padding(.horizontal)
    }

    // MARK: - Диагностика

    private var diagnosticsSection: some View {
        Group {
            if !tunnel.statusHistory.isEmpty {
                DisclosureGroup("История статусов (\(tunnel.statusHistory.count))") {
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(tunnel.statusHistory.enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(.caption2, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.top, 6)
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .padding(.horizontal)
            }
        }
    }

    // MARK: - Форматирование

    static func bytes(_ b: UInt64) -> String {
        let mb = Double(b) / 1_048_576.0
        if mb >= 1024 { return String(format: "%.2f ГБ", mb / 1024) }
        if mb >= 1 { return String(format: "%.1f МБ", mb) }
        return String(format: "%.0f КБ", Double(b) / 1024.0)
    }

    static func duration(_ s: TimeInterval) -> String {
        let h = Int(s) / 3600
        let m = (Int(s) % 3600) / 60
        if h > 0 { return "\(h) ч \(m) мин" }
        return "\(m) мин"
    }

    static func shortDay(_ key: String) -> String {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd"
        guard let d = f.date(from: key) else { return key }
        let out = DateFormatter()
        out.dateFormat = "d MMM"
        out.locale = Locale(identifier: "ru_RU")
        return out.string(from: d)
    }
}


/// О программе: суть, версия, разработчик, ссылка на исходник.
struct AboutView: View {
    var body: some View {
        ScrollView {
            VStack(spacing: 24) {
                // Иконка
                Image(systemName: "bolt.fill")
                    .font(.system(size: 64, weight: .bold))
                    .foregroundStyle(Color(hex: 0x17A05E))
                    .padding(.top, 32)

                Text("WSBridge")
                    .font(.title.weight(.bold))

                Text(versionString)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)

                // Суть — короткое саммари текущего README.
                VStack(alignment: .leading, spacing: 12) {
                    Text("WSBridge — лёгкий split-туннель только для Telegram на iOS. Приложение перехватывает IPv4-трафик датацентров Telegram через локальный TUN и встроенный стек lwIP.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                    Text("Основной режим работает без личного VDS: поддерживаются FakeTLS MTProto (ee) с фрагментацией ClientHello посреди SNI и SOCKS5 с нарезкой CONNECT, а также автоматический failover с реестром здоровья по сетям.")
                        .font(.body)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 24)

                Divider().padding(.horizontal, 24)

                // Ссылки — без блока «разработчик».
                VStack(alignment: .leading, spacing: 10) {
                    Link(destination: URL(string: "https://github.com/l1ratch/WSBridge-iOS")!) {
                        Label("Исходный код", systemImage: "chevron.left.forwardslash.chevron.right")
                    }
                    Link(destination: URL(string: "https://github.com/Flowseal/tg-ws-proxy")!) {
                        Label("Оригинал: tg-ws-proxy (Flowseal)", systemImage: "arrow.up.right.square")
                    }
                    Text("Лицензия MIT")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 24)

                Spacer(minLength: 40)
            }
        }
        .navigationTitle("О программе")
        .navigationBarTitleDisplayMode(.inline)
    }

    private var versionString: String {
        // V.V.N — единый формат везде: версия.пачт.сборка.
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
    }
}

/// Выбор DNS: только выбор + кнопка «Настройки DNS» внизу.
struct DNSView: View {
    @ObservedObject var tunnel: TunnelManager
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section {
                Text("Изменения применятся при следующем включении туннеля.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            // Транспорт: для обычных серверов — DoT/DoH/UDP. Правило:
            // выбор «Локальный» ниже фиксирует транспорт на UDP; уход
            // с UDP сбрасывает режим на «Системный».
            Section("Транспорт") {
                Picker("Транспорт", selection: Binding(
                    get: { tunnel.dnsModeRaw },
                    set: { tunnel.dnsModeRaw = $0 }
                )) {
                    ForEach(TunnelManager.DNSMode.allCases, id: \.rawValue) { mode in
                        Text(mode.shortTitle).tag(mode.rawValue)
                    }
                }
                .pickerStyle(.segmented)
                Text(tunnel.dnsMode.hint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                DNSModeFallbackNote(tunnel: tunnel)
            }

            // ЕДИНЫЙ список: «Системный» → серверы.
            Section("DNS") {
                Button {
                    tunnel.setDNSMode("system")
                } label: {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Системный")
                                .foregroundStyle(.primary)
                            Text("DNS устройства, туннель его не трогает")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if tunnel.selectedDNSId == "system" {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(.green)
                        }
                    }
                }
                .buttonStyle(.plain)
                ForEach(tunnel.allDNS.filter { $0.id != "system" }) { config in
                    Button {
                        tunnel.setDNSMode(config.id)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(config.name)
                                    .foregroundStyle(.primary)
                                Text("\(config.description) · \(config.transportsLabel)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            HealthBadge(result: tunnel.dnsProbes[config.id])
                            if tunnel.selectedDNSId == config.id {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(.green)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            }

            Section {
                NavigationLink {
                    DNSManageView(tunnel: tunnel)
                } label: {
                    Label("Настройки DNS", systemImage: "gearshape")
                }
            }
        }
        .navigationTitle("DNS")
        .navigationBarTitleDisplayMode(.inline)
        .task {
            // При открытии выборщика — прогон живости серверов.
            await tunnel.probeDNSConfigs()
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Готово") { dismiss() }
            }
        }
    }
}

/// Бейдж живости: капсула с заливкой и мигающей точкой цвета.
/// Зелёный — жив, оранжевый — высокая задержка, красный — недоступен.
struct HealthBadge: View {
    let result: ProbeResult?

    var body: some View {
        HStack(spacing: 4) {
            Circle()
                .fill(dotColor)
                .frame(width: 7, height: 7)
            if let ms = result?.ms {
                Text("\(ms) мс")
                    .font(.caption2.weight(.semibold).monospacedDigit())
            } else if result != nil {
                Text("нет")
                    .font(.caption2.weight(.semibold))
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(Capsule().fill(badgeColor.opacity(0.18)))
        .overlay(Capsule().strokeBorder(badgeColor.opacity(0.35)))
        .opacity(result == nil ? 0.35 : 1)
    }

    private var badgeColor: Color {
        switch result {
        case .none: return Color(.systemGray3)
        case .dead: return .red
        case .slow: return .orange
        case .alive: return Color(hex: 0x17A05E)
        }
    }

    private var dotColor: Color {
        switch result {
        case .alive, .slow: return badgeColor
        default: return badgeColor
        }
    }
}

/// Если у выбранного сервера нет предпочитаемого транспорта — честно
/// говорим, что пойдёт запасной, а не делаем вид, что всё по свитчеру.
private struct DNSModeFallbackNote: View {
    @ObservedObject var tunnel: TunnelManager

    var body: some View {
        // Пустой список = «Системный»: туннель не трогает DNS,
        // либо обрабатывает сам — подсказка про транспорты не про них.
        if !tunnel.activeDNSServers.isEmpty,
           tunnel.effectiveDNSMode != tunnel.dnsMode,
           tunnel.dnsMode != .udp {
            Text(tunnel.effectiveDNSMode == nil
                 ? "У этого сервера нет ни DoT, ни DoH — запросы пойдут простым DNS (порт 53)."
                 : "У этого сервера нет \(tunnel.dnsMode.shortTitle) — будет использован \(tunnel.effectiveDNSMode!.shortTitle).")
                .font(.caption)
                .foregroundStyle(.orange)
        }
    }
}

/// Управление DNS: просмотр, добавление, редактирование, удаление.
struct DNSManageView: View {
    @ObservedObject var tunnel: TunnelManager
    @State private var showAdd = false
    @State private var editConfig: TunnelManager.DNSConfig?
    @State private var viewConfig: TunnelManager.DNSConfig?

    var body: some View {
        Form {
            Section("Пресеты") {
                ForEach(TunnelManager.dnsPresets) { config in
                    Button {
                        viewConfig = config
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(config.name)
                                    .foregroundStyle(.primary)
                                Text("\(config.description) · \(config.transportsLabel)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .buttonStyle(.plain)
                }
            }

            Section("Свои серверы") {
                ForEach(tunnel.customDNS) { config in
                    Button {
                        editConfig = config
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(config.name)
                                    .foregroundStyle(.primary)
                                Text("\(config.description) · \(config.transportsLabel)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "chevron.right")
                                .font(.footnote.weight(.semibold))
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .buttonStyle(.plain)
                }
                Button {
                    showAdd = true
                } label: {
                    Label("Добавить DNS", systemImage: "plus.circle")
                }
            }
        }
        .navigationTitle("Настройки DNS")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $showAdd) {
            NavigationStack {
                DNSEditorView(tunnel: tunnel, config: nil)
            }
        }
        .sheet(item: $editConfig) { config in
            NavigationStack {
                DNSEditorView(tunnel: tunnel, config: config)
            }
        }
        .sheet(item: $viewConfig) { config in
            NavigationStack {
                DNSDetailView(config: config)
            }
        }
    }
}

/// Прокси по доменам: настройки списков и socks5/http.
/// Прокси по доменам (вариант B): списки доменов + SOCKS5/HTTP-прокси.
/// DNS системы не трогается — маршрутизация идёт по реальным IP + SNI.
struct LocalDNSView: View {
    @ObservedObject var tunnel: TunnelManager

    private var tunnelUp: Bool {
        tunnel.status == .connected || tunnel.status == .connecting || tunnel.status == .reasserting
    }

    var body: some View {
        Form {
            Section {
                Text("Домены из включённых списков резолвятся в IP, их подсети заворачиваются в туннель, а имя сайта читается из TLS SNI. Всё остальное идёт напрямую. DNS телефона не меняется.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("Режим") {
                Toggle(isOn: $tunnel.proxyDomainsEnabled) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Прокси-домены")
                        Text("Выбранные домены ходят через SOCKS5/HTTP-прокси")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                .disabled(tunnelUp)
            }
            Section("Списки и прокси") {
                NavigationLink {
                    ProxyDomainsView(tunnel: tunnel)
                } label: {
                    Label("Списки доменов и прокси", systemImage: "list.bullet")
                }
            }
            Section {
                Text("Telegram всегда обрабатывается встроенным WSBridge и не уходит в прокси, даже если пресет telegram включён.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Прокси по доменам")
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Просмотр DNS-конфига (только чтение).
struct DNSDetailView: View {
    let config: TunnelManager.DNSConfig
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section("Информация") {
                LabeledContent("Название", value: config.name)
                if !config.description.isEmpty {
                    LabeledContent("Описание", value: config.description)
                }
                LabeledContent("Транспорты", value: config.transportsLabel)
                if let site = config.site, let url = URL(string: site) {
                    Link(destination: url) {
                        Label("Сайт провайдера", systemImage: "safari")
                    }
                }
            }
            if !config.servers.isEmpty {
                Section("Серверы") {
                    ForEach(config.servers, id: \.self) { ip in
                        Text(ip)
                            .font(.system(.body, design: .monospaced))
                    }
                }
            }
            if let doh = config.dohURL {
                Section("DNS-over-HTTPS") {
                    Text(doh)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            if let dot = config.dotHostname {
                Section("DNS-over-TLS") {
                    Text(dot)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
        }
        .navigationTitle(config.name)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Готово") { dismiss() }
            }
        }
    }
}

/// Конструктор / редактор DNS-конфига (только свои).
struct DNSEditorView: View {
    @ObservedObject var tunnel: TunnelManager
    let config: TunnelManager.DNSConfig?

    @State private var name = ""
    @State private var description = ""
    @State private var servers: [String] = []
    @State private var dohURL = ""
    @State private var dotHostname = ""
    /// Лимит описания: подписи короткие, разъезжаются по строкам иначе.
    private static let descriptionLimit = 60
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            Section("Название") {
                TextField("Например: Мой DNS", text: $name)
                TextField("Описание (необязательно)", text: $description)
                    .onChange(of: description) { _, new in
                        if new.count > Self.descriptionLimit {
                            description = String(new.prefix(Self.descriptionLimit))
                        }
                    }
                Text("\(description.count)/\(Self.descriptionLimit)")
                    .font(.caption2)
                    .foregroundStyle(description.count >= Self.descriptionLimit ? .orange : .secondary)
            }
            Section("Серверы (IP)") {
                ForEach(servers.indices, id: \.self) { i in
                    HStack {
                        TextField("IP-адрес", text: Binding(
                            get: { servers[i] },
                            set: { servers[i] = $0 }
                        ))
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .keyboardType(.numbersAndPunctuation)
                        Button {
                            servers.remove(at: i)
                        } label: {
                            Image(systemName: "minus.circle.fill")
                                .foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                Button {
                    servers.append("")
                } label: {
                    Label("Добавить сервер", systemImage: "plus.circle")
                }
            }
            Section("DNS-over-TLS (обязательно)") {
                TextField("dns.example.com", text: $dotHostname)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                Text("Имя хоста сервера для SNI. Коннект идёт напрямую к IP:853 — резолв имени под туннелем не нужен, поэтому DoT самый надёжный вариант.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Section("DNS-over-HTTPS (по желанию)") {
                TextField("https://example.com/dns-query", text: $dohURL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                Text("Нужен, только если хотите работать через DoH: порт 443, маскировка под обычный HTTPS.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            if dotHostname.trimmingCharacters(in: .whitespaces).isEmpty {
                Section {
                    Label("Укажите DoT-хост: свой DNS без TLS не принимается — незашифрованный резолв перехватывается провайдером.", systemImage: "exclamationmark.triangle")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }
            }
            if config != nil {
                Section {
                    Button("Удалить DNS", role: .destructive) {
                        tunnel.customDNS.removeAll { $0.id == config?.id }
                        if tunnel.selectedDNSId == config?.id {
                            tunnel.selectedDNSId = "system"
                        }
                        dismiss()
                    }
                }
            }
        }
        .navigationTitle(config == nil ? "Новый DNS" : "Настройки DNS")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button("Сохранить") {
                    save()
                }
                .disabled(name.isEmpty || servers.allSatisfy { $0.isEmpty }
                          || dotHostname.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .onAppear {
            if let config {
                name = config.name
                description = config.description
                servers = config.servers
                dohURL = config.dohURL ?? ""
                dotHostname = config.dotHostname ?? ""
            }
        }
    }

    private func save() {
        let cleanServers = servers.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let cleanDoh = dohURL.trimmingCharacters(in: .whitespaces)
        let cleanDot = dotHostname.trimmingCharacters(in: .whitespaces)
        if let config {
            if let idx = tunnel.customDNS.firstIndex(where: { $0.id == config.id }) {
                tunnel.customDNS[idx].name = name
                tunnel.customDNS[idx].description = description
                tunnel.customDNS[idx].servers = cleanServers
                tunnel.customDNS[idx].dohURL = cleanDoh.isEmpty ? nil : cleanDoh
                tunnel.customDNS[idx].dotHostname = cleanDot.isEmpty ? nil : cleanDot
            }
        } else {
            let newConfig = TunnelManager.DNSConfig(
                id: UUID().uuidString,
                name: name,
                description: description,
                servers: cleanServers,
                dohURL: cleanDoh.isEmpty ? nil : cleanDoh,
                dotHostname: cleanDot.isEmpty ? nil : cleanDot,
                isPreset: false,
                site: nil
            )
            tunnel.customDNS.append(newConfig)
            tunnel.selectedDNSId = newConfig.id
        }
        dismiss()
    }
}

extension View {
    @ViewBuilder
    func glassCapsule(interactive: Bool = false) -> some View {
        if #available(iOS 26.0, *) {
            self.glassEffect(interactive ? .regular.interactive() : .regular, in: .capsule)
        } else {
            self.background(.ultraThinMaterial, in: .capsule)
        }
    }
}

extension Color {
    init(hex: UInt32) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255,
            green: Double((hex >> 8) & 0xFF) / 255,
            blue: Double(hex & 0xFF) / 255,
            opacity: 1
        )
    }
}

/// DNS-кнопка: iOS 26 — нативное стекло (.glass), ниже — .bordered.
struct DNSButtonStyle: ViewModifier {
    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content.buttonStyle(.glass)
        } else {
            content.buttonStyle(.bordered)
        }
    }
}
