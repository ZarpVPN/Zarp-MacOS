import SwiftUI
import ZarpCore

struct ConnectionSettingsView: View {
    @ObservedObject var vm: AppViewModel
    @ObservedObject private var library: ServerLibraryViewModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    @State private var useServer = false
    @State private var serverText = ""
    @State private var endpointText = ""
    @State private var policy = ServerRoutingPolicy()
    @State private var problem: Msg?
    @State private var saving = false
    @State private var loaded = false
    @State private var saveTask: Task<Void, Never>?

    init(vm: AppViewModel) { self.vm = vm; self.library = vm.serverLibrary }

    private var canEdit: Bool { loaded && vm.isReady && !vm.isBusy && !saving && vm.state != .connected }
    private var savedSource: ConnectionSource? { library.snapshot?.sources.sources.first { $0.kind != .warp } }
    private var savedProfiles: ServerProfileLibrary? {
        guard let source = savedSource else { return nil }
        return library.snapshot?.library(sourceId: source.id)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(vm.localization.string("settings.connection")).font(Theme.font(15, weight: .bold))
            ToggleSwitchView(title: vm.localization.string("connection.useServer"),
                             isOn: Binding(get: { useServer }, set: changeMode), isEnabled: canEdit)

            if useServer {
                Text(vm.localization.string("connection.serverHelp"))
                    .font(Theme.font(11.5)).foregroundColor(Theme.textDim)
                    .fixedSize(horizontal: false, vertical: true)
                editor($serverText).accessibilityLabel(vm.localization.string("connection.serverInput"))
                if let snapshot = library.snapshot, snapshot.hasLegacyManual || !snapshot.legacySubscriptions.isEmpty {
                    DarkMenu(title: vm.localization.string("connection.savedSource"), width: 330) {
                        if snapshot.hasLegacyManual, let manual = try? ConnectionSource(kind: .manual) {
                            Button(vm.localization.string("sources.manual")) { restore(manual) }
                        }
                        ForEach(snapshot.legacySubscriptions, id: \.id) { item in
                            Button(item.label.isEmpty ? (URL(string: item.subscriptionURL ?? "")?.host ?? item.id) : item.label) {
                                restore(item)
                            }
                        }
                    }.disabled(!canEdit)
                }
                if let source = savedSource,
                   (source.kind == .subscription && serverText == source.subscriptionURL) ||
                   (source.kind == .manual && serverText.isEmpty && ((savedProfiles?.profiles.count ?? 0) > 1 || savedProfiles?.selectedServerId != nil)) {
                    HStack {
                        if let profiles = savedProfiles, !profiles.profiles.isEmpty {
                            DarkMenu(title: serverSelectionTitle(profiles), width: 330) {
                                Button(vm.localization.string("sources.automatic")) { selectServer(nil, source: source.id) }
                                ForEach(profiles.profiles, id: \.id) { profile in
                                    Button(profileName(profile)) { selectServer(profile.id, source: source.id) }
                                }
                            }.disabled(!canEdit)
                        }
                        if source.kind == .subscription {
                            actionButton(vm.localization.string("sources.refresh"), enabled: canEdit) { save(closeAfter: false) }
                        }
                    }
                } else if serverText.isEmpty, let profile = savedProfiles?.profiles.first {
                    Text(profileName(profile))
                        .font(Theme.font(11)).foregroundColor(Theme.textDim)
                }
                HStack {
                    ToggleSwitchView(title: vm.localization.string("connection.ipv6"), isOn: $policy.ipv6, isEnabled: canEdit)
                    Text(vm.localization.string("connection.dns"))
                    TextField("1.1.1.1", text: $policy.dnsServer)
                        .environment(\.layoutDirection, .leftToRight)
                        .textFieldStyle(.plain).font(Theme.monospaced(11.5))
                        .padding(8).frame(width: 164)
                        .background(RoundedRectangle(cornerRadius: 7).fill(Theme.panel))
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.border, lineWidth: 1))
                        .disabled(!canEdit)
                }
                Text(vm.localization.string("connection.serverSaveHelp"))
                    .font(Theme.font(11)).foregroundColor(Theme.textDim)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                Text(vm.localization.string("settings.endpoints")).font(Theme.font(13, weight: .bold))
                Text(vm.localization.string("settings.endpointHelp"))
                    .font(Theme.font(11.5)).foregroundColor(Theme.textDim)
                    .fixedSize(horizontal: false, vertical: true)
                editor($endpointText).accessibilityLabel(vm.localization.string("settings.endpoints"))
                if vm.settings.warpEndpoints.count == 1 {
                    Text(vm.localization.string("settings.singleEndpoint")).font(Theme.font(11)).foregroundColor(Theme.busy)
                }
                HStack {
                    actionButton(vm.localization.string("btn.resetEndpoints"), enabled: canEdit && !endpointText.isEmpty) { endpointText = ""; problem = nil }
                    Spacer()
                    actionButton(vm.localization.string("warpPlus.title"), enabled: !saving) { openWindow(id: "warp-plus") }
                }
            }
            if let problem = problem ?? library.problem {
                Text(problem.text(using: vm.localization)).foregroundColor(Theme.bad)
                    .font(Theme.font(11.5)).fixedSize(horizontal: false, vertical: true)
            }
            if saving {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(vm.localization.string("connection.saving"))
                    actionButton(vm.localization.string("btn.cancel")) { saveTask?.cancel() }
                }
            }
            Text(vm.localization.string("connection.nextConnection"))
                .font(Theme.font(11)).foregroundColor(Theme.textDim)
                .fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 8) {
                Spacer()
                actionButton(vm.localization.string("btn.save"), primary: true, enabled: canEdit) { save() }
                actionButton(vm.localization.string("settings.close")) { dismissWindow(id: "connection") }
            }.padding(.top, 8)
        }
        .foregroundColor(Theme.text).font(Theme.font(12))
        .padding(20).frame(width: 660).background(Theme.back)
        .onAppear {
            useServer = vm.connectionMode == .server
            endpointText = vm.settings.warpEndpoints.joined(separator: "\n")
            policy = vm.settings.serverRouting
        }
        .task {
            await library.load()
            serverText = savedSource?.subscriptionURL ?? ""
            loaded = true
        }
        .onDisappear { saveTask?.cancel() }
    }

    private func editor(_ text: Binding<String>) -> some View {
        TextEditor(text: text).environment(\.layoutDirection, .leftToRight).font(Theme.monospaced(11.5)).scrollContentBackground(.hidden)
            .padding(6).frame(height: 145).background(Theme.panel)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(Theme.border, lineWidth: 1))
            .disabled(!canEdit)
    }

    private func save(closeAfter: Bool = true) {
        let endpoints: [String]
        do { endpoints = useServer ? vm.settings.warpEndpoints : try WarpEndpoint.parseList(endpointText).map(\.description) }
        catch { problem = Msg("err.endpointList", String((error as? WarpEndpoint.ListError)?.line ?? 0)); return }
        var currentPolicy = vm.settings.serverRouting
        currentPolicy.version = 1
        currentPolicy.ipv6 = policy.ipv6
        currentPolicy.dnsServer = policy.dnsServer.trimmingCharacters(in: .whitespacesAndNewlines)
        problem = nil; saving = true
        let activeServer = useServer, text = serverText, existing = savedSource?.id
        saveTask = Task { @MainActor in
            defer { saving = false; saveTask = nil }
            problem = await vm.configureConnection(useServer: activeServer, input: text, source: existing, endpoints: endpoints, policy: currentPolicy)
            if problem == nil, closeAfter { dismissWindow(id: "connection") }
        }
    }

    private func restore(_ source: ConnectionSource) {
        saving = true
        saveTask = Task { @MainActor in
            defer { saving = false; saveTask = nil }
            problem = await vm.selectSource(source.id)
            serverText = source.subscriptionURL ?? ""
        }
    }

    private func changeMode(_ enabled: Bool) {
        useServer = enabled
        problem = nil
        let source = enabled ? savedSource : library.snapshot?.sources.sources.first { $0.kind == .warp }
        guard let source, !enabled || savedProfiles?.profiles.isEmpty == false else { return }
        saving = true
        saveTask = Task { @MainActor in
            defer { saving = false; saveTask = nil }
            problem = await vm.selectSource(source.id)
            if problem != nil { useServer = vm.connectionMode == .server }
        }
    }

    private func selectServer(_ id: String?, source: String) {
        saving = true
        saveTask = Task { @MainActor in
            defer { saving = false; saveTask = nil }
            problem = await vm.selectConfiguredServer(id, source: source)
        }
    }

    private func profileName(_ profile: ServerProfile) -> String {
        profile.label.isEmpty ? "\(profile.host):\(profile.port)" : "\(profile.label) (\(profile.host):\(profile.port))"
    }

    private func serverSelectionTitle(_ profiles: ServerProfileLibrary) -> String {
        switch profiles.selection {
        case .automatic: return vm.localization.string("sources.automatic")
        case .available(let profile): return profileName(profile)
        case .unavailable: return vm.localization.string("sources.unavailable")
        }
    }
}
