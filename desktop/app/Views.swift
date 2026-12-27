import SwiftUI

@main
struct VCRGuardApp: App {
    @StateObject private var model = Guard()

    var body: some Scene {
        Window("VCR Guard", id: "main") {
            MainView().environmentObject(model).frame(minWidth: 860, minHeight: 520)
        }
        .defaultSize(width: 1160, height: 800)
        .commands {
            CommandGroup(after: .newItem) {
                Button("Scan Now") { Task { await model.scan() } }
                    .keyboardShortcut("r").disabled(model.busy || !model.hasDatabase)
            }
        }
        Settings { SettingsView().environmentObject(model) }
        MenuBarExtra {
            MenuContent().environmentObject(model)
        } label: {
            Image(systemName: (model.report?.totals.compromised ?? 0) > 0
                ? "exclamationmark.shield.fill" : "checkmark.shield")
                .accessibilityLabel("VCR Guard")
        }
    }
}

struct MenuContent: View {
    @EnvironmentObject var model: Guard
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if let activity = model.activity {
            Text(activity)
        } else if let totals = model.report?.totals {
            Text("\(totals.compromised) compromised, \(totals.vulnerable) vulnerable")
        } else {
            Text("Not scanned yet")
        }
        Divider()
        Button("Open VCR Guard") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Scan Now") { Task { await model.scan() } }
            .disabled(model.busy || !model.hasDatabase)
        Divider()
        Button("Quit VCR Guard") { NSApp.terminate(nil) }
    }
}

// MARK: Status wording and colour

/// Red is kept for malicious code alone, so it is never mistaken for an ordinary hole.
enum Palette {
    static let malicious = dynamic(0xC62F2B, 0xFF6259)
    static let critical = dynamic(0xCF5A14, 0xFF8F4A)
    static let high = dynamic(0xC99A1E, 0xE9BE52)
    static let lesser = dynamic(0x9AA3AE, 0x77808C)
    static let clean = dynamic(0x2E8462, 0x4DB08A)
    static let brand = dynamic(0x0B5CAD, 0x5AA9F2)
    static let panel = dynamic(0xFFFFFF, 0x262A30)
    static let canvas = dynamic(0xF3F5F8, 0x1B1E23)
    static let well = dynamic(0xEDF0F4, 0x1B1E23)

    private static func dynamic(_ light: Int, _ dark: Int) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(
                srgbRed: CGFloat(hex >> 16 & 0xFF) / 255, green: CGFloat(hex >> 8 & 0xFF) / 255,
                blue: CGFloat(hex & 0xFF) / 255, alpha: 1)
        })
    }
}

/// What a project needs, most urgent first.
enum Standing: Int, CaseIterable {
    case compromised, critical, vulnerable, unknown, clean

    var label: String {
        switch self {
        case .compromised: "compromised"
        case .critical: "with a critical hole"
        case .vulnerable: "with a lesser hole"
        case .unknown: "cannot tell"
        case .clean: "no known problems"
        }
    }
    var title: String {
        switch self {
        case .compromised: "Compromised"
        case .critical, .vulnerable: "Vulnerable"
        case .unknown: "Cannot tell"
        case .clean: "No known problems"
        }
    }
    var symbol: String {
        switch self {
        case .compromised: "xmark.octagon.fill"
        case .critical, .vulnerable: "exclamationmark.triangle.fill"
        case .unknown: "questionmark.circle"
        case .clean: "checkmark.circle.fill"
        }
    }
    var color: Color {
        switch self {
        case .compromised: Palette.malicious
        case .critical: Palette.critical
        case .vulnerable: Palette.high
        case .unknown: Palette.lesser
        case .clean: Palette.clean
        }
    }
}

extension Project {
    func count(_ severity: String) -> Int { issues.filter { $0.severity == severity }.count }

    var standing: Standing {
        switch status {
        case "compromised": .compromised
        case "vulnerable": count("CRITICAL") > 0 ? .critical : .vulnerable
        case "clean": .clean
        default: .unknown
        }
    }
    /// Libraries used only during development count less than ones that ship.
    var urgency: Int {
        let shipped = issues.filter { !$0.dev }
        return shipped.filter { $0.severity == "CRITICAL" }.count * 1000
            + shipped.filter { $0.severity == "HIGH" }.count
    }
    var detail: String {
        if issues.isEmpty { return standing.title }
        let libraries = issues.count == 1 ? "1 library" : "\(issues.count) libraries"
        let critical = count("CRITICAL")
        return critical > 0 ? "\(libraries) to fix, \(critical) critical" : "\(libraries) to fix"
    }
    static func moreUrgent(_ a: Project, _ b: Project) -> Bool {
        (a.standing.rawValue, -a.urgency, a.name.lowercased())
            < (b.standing.rawValue, -b.urgency, b.name.lowercased())
    }
}

enum Scope: String, CaseIterable, Identifiable {
    case action = "To fix", all = "All", tools = "Tools"
    var id: String { rawValue }
}

struct Panel<Content: View>: View {
    var padding: CGFloat = 18
    @ViewBuilder var content: Content

    var body: some View {
        content.padding(padding).frame(maxWidth: .infinity, alignment: .leading)
            .background(Palette.panel, in: .rect(cornerRadius: 12))
            .overlay { RoundedRectangle(cornerRadius: 12).strokeBorder(.primary.opacity(0.07)) }
    }
}

struct MainView: View {
    @EnvironmentObject var model: Guard
    @State private var scope = Scope.action
    @State private var search = ""
    @State private var selection: Project.ID?
    @State private var now = Date()
    private let clock = Timer.publish(every: 30, on: .main, in: .common).autoconnect()

    private var projects: [Project] {
        (model.report?.projects ?? []).filter { project in
            let inScope = switch scope {
            // Malware matters wherever it is, so tools are not hidden here.
            case .action: project.status == "compromised"
                || (project.status == "vulnerable" && !project.tool)
            case .all: !project.tool
            case .tools: project.tool && !project.issues.isEmpty
            }
            return inScope && (search.isEmpty
                || project.path.localizedCaseInsensitiveContains(search)
                || project.issues.contains { $0.name.localizedCaseInsensitiveContains(search) })
        }
        .sorted(by: Project.moreUrgent)
    }

    private var age: String {
        guard let date = Guard.date(model.report?.scannedAt) else { return "" }
        if now.timeIntervalSince(date) < 60 { return "Scanned just now" }
        return "Scanned " + date.formatted(.relative(presentation: .named))
    }

    var body: some View {
        if model.report == nil {
            WelcomeView()
        } else {
            NavigationSplitView {
                List(projects, selection: $selection) { ProjectRow(project: $0) }
                    .overlay {
                        if projects.isEmpty {
                            ContentUnavailableView(
                                search.isEmpty ? "Nothing here" : "No match for “\(search)”",
                                systemImage: "checkmark.shield")
                        }
                    }
                    .safeAreaInset(edge: .top) {
                        Picker("Show", selection: $scope) {
                            ForEach(Scope.allCases) { Text($0.rawValue).tag($0) }
                        }
                        .pickerStyle(.segmented).labelsHidden()
                        .padding(.horizontal, 12).padding(.vertical, 6)
                        .help("Tools are programs installed on this Mac that bring their own libraries")
                    }
                    .searchable(text: $search, placement: .sidebar, prompt: "Project or library")
                    .navigationSplitViewColumnWidth(min: 250, ideal: 290)
            } detail: {
                VStack(spacing: 0) {
                    ActivityBar()
                    if let project = model.report?.projects.first(where: { $0.id == selection }) {
                        ProjectView(project: project).id(project.id)
                    } else {
                        SummaryView(selection: $selection)
                    }
                }
                .background(Palette.canvas)
                .navigationTitle("VCR Guard").navigationSubtitle(model.busy ? "Scanning" : age)
            }
            .tint(Palette.brand)
            .onReceive(clock) { now = $0 }
            .onChange(of: model.report?.scannedAt) { now = Date() }
            .toolbar {
                ToolbarItem {
                    Button { selection = nil } label: { Label("Summary", systemImage: "house") }
                        .disabled(selection == nil).help("Back to the summary")
                }
                ToolbarItem {
                    Button { Task { await model.scan() } } label: {
                        Label("Scan Now", systemImage: "arrow.clockwise")
                    }
                    .disabled(model.busy).help("Scan every project again")
                }
            }
        }
    }
}

struct WelcomeView: View {
    @EnvironmentObject var model: Guard

    var body: some View {
        VStack(spacing: 16) {
            Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 112, height: 112)
                .accessibilityHidden(true)
            Text("Find compromised libraries on this Mac").font(.system(size: 28, weight: .bold))
            Text("""
            VCR Guard reads the dependency files of every project here and compares them with a \
            security database stored on this Mac. Your project names and files are not sent \
            anywhere.
            """)
            .multilineTextAlignment(.center).foregroundStyle(.secondary).frame(maxWidth: 460)
            if let activity = model.activity {
                ProgressView(value: model.fraction) { Text(activity) }.frame(width: 320)
            } else {
                Button(model.hasDatabase ? "Scan This Mac" : "Download Database and Scan") {
                    Task { await model.scan() }
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
                if !model.hasDatabase {
                    Text("One download of about 265 MB from osv.dev, then small daily updates.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }
            if let problem = model.problem { Text(problem).foregroundStyle(Palette.malicious) }
        }
        .padding(40).frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Palette.canvas).tint(Palette.brand)
    }
}

/// Shown only while something is happening or has gone wrong.
struct ActivityBar: View {
    @EnvironmentObject var model: Guard

    var body: some View {
        if model.activity != nil || model.problem != nil {
            HStack(spacing: 12) {
                if let activity = model.activity {
                    ProgressView(value: model.fraction).frame(width: 160)
                    Text(activity).foregroundStyle(.secondary)
                } else if let problem = model.problem {
                    Label(problem, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(Palette.malicious)
                }
                Spacer()
            }
            .font(.callout).padding(.horizontal, 28).frame(height: 36).background(Palette.panel)
        }
    }
}

struct SummaryView: View {
    @EnvironmentObject var model: Guard
    @Binding var selection: Project.ID?

    var body: some View {
        if let report = model.report {
            let bad = report.projects.filter { $0.status == "compromised" }.sorted(by: Project.moreUrgent)
            // A compromised tool belongs on the map even though other tools do not.
            let shown = report.projects.filter { !$0.tool || $0.status == "compromised" }
                .sorted(by: Project.moreUrgent)
            let weak = shown.filter { $0.status == "vulnerable" }
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(bad.isEmpty ? "No compromised libraries"
                            : "\(bad.count) \(bad.count == 1 ? "place has" : "places have") a compromised library")
                            .font(.system(size: 32, weight: .bold))
                            .foregroundStyle(bad.isEmpty ? Color.primary : Palette.malicious)
                        Text(weak.isEmpty ? "No project here uses a library with a known security hole."
                            : "\(weak.count) of your \(shown.count) projects still use a library with a known security hole.")
                            .font(.title3).foregroundStyle(.secondary)
                    }
                    Panel { ProjectMap(projects: shown, selection: $selection) }
                    if !bad.isEmpty { Ranking(title: "Fix these now", projects: bad, selection: $selection) }
                    if !weak.isEmpty {
                        Ranking(title: "Fix these first", projects: Array(weak.prefix(8)), selection: $selection)
                    }
                    if !report.unreadable.isEmpty {
                        DisclosureGroup("\(report.unreadable.count) folder(s) could not be read") {
                            ForEach(report.unreadable, id: \.self) { Text($0).font(.callout) }
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    Text("""
                    \(report.totals.packages.formatted()) libraries compared with \
                    \(report.advisories.count.formatted()) advisories, \
                    \(report.advisories.malicious.formatted()) of them about malicious packages.
                    """)
                    .font(.callout).foregroundStyle(.secondary)
                }
                .padding(28).frame(maxWidth: 860, alignment: .leading)
                .frame(maxWidth: .infinity)
            }
        }
    }
}

/// One tile per project, so the whole Mac is visible at once.
struct ProjectMap: View {
    let projects: [Project]
    @Binding var selection: Project.ID?
    @State private var hovered: Project?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline) {
                Text(hovered?.name ?? "Every project on this Mac").font(.headline)
                Spacer()
                Text(hovered?.detail ?? "Click a tile to open it").foregroundStyle(.secondary)
            }
            .lineLimit(1)
            LazyVGrid(columns: [GridItem(.adaptive(minimum: 22, maximum: 22), spacing: 5)],
                      alignment: .leading, spacing: 5) {
                ForEach(projects) { project in
                    Button { selection = project.id } label: {
                        Tile(standing: project.standing, lit: hovered?.id == project.id)
                    }
                    .buttonStyle(.plain)
                    .onHover { inside in
                        if inside { hovered = project } else if hovered?.id == project.id { hovered = nil }
                    }
                    .accessibilityLabel("\(project.name), \(project.detail)")
                }
            }
            HStack(spacing: 18) {
                ForEach(Standing.allCases, id: \.self) { standing in
                    let count = projects.filter { $0.standing == standing }.count
                    if count > 0 || standing == .compromised {
                        HStack(spacing: 6) {
                            Tile(standing: standing, size: 11)
                            Text("\(count)").fontWeight(.semibold).monospacedDigit()
                            Text(standing.label).foregroundStyle(.secondary)
                        }
                        .fixedSize()
                    }
                }
            }
            .font(.callout)
        }
    }
}

/// Colour is backed by shape: a cross for malware, an outline where nothing could be checked.
struct Tile: View {
    let standing: Standing
    var size: CGFloat = 22
    var lit = false

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: size * 0.22)
        ZStack {
            if standing == .unknown {
                shape.strokeBorder(standing.color, lineWidth: 1.5)
            } else {
                shape.fill(standing.color)
            }
            if standing == .compromised {
                Image(systemName: "xmark").font(.system(size: size * 0.55, weight: .heavy))
                    .foregroundStyle(.white)
            }
        }
        .frame(width: size, height: size)
        .overlay { if lit { shape.strokeBorder(.primary, lineWidth: 2) } }
        .contentShape(.rect)
    }
}

struct Ranking: View {
    let title: String
    let projects: [Project]
    @Binding var selection: Project.ID?

    var body: some View {
        let longest = projects.map(\.issues.count).max() ?? 1
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text(title).font(.title3.bold())
                Spacer()
                SeverityKey()
            }
            Panel(padding: 6) {
                VStack(spacing: 0) {
                    ForEach(projects) { project in
                        RankingRow(project: project, longest: longest) { selection = project.id }
                    }
                }
            }
        }
    }
}

struct RankingRow: View {
    let project: Project
    let longest: Int
    let open: () -> Void
    @State private var hovering = false

    var body: some View {
        Button(action: open) {
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(project.name).fontWeight(.semibold)
                    Text(project.displayPath).font(.callout).foregroundStyle(.secondary)
                        .truncationMode(.middle)
                }
                .lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
                SeverityBar(project: project, longest: longest).frame(width: 220)
                Text("\(project.issues.count)").monospacedDigit().fontWeight(.semibold)
                    .frame(width: 32, alignment: .trailing)
                Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 12).padding(.vertical, 9)
            .background(hovering ? Color.primary.opacity(0.06) : .clear, in: .rect(cornerRadius: 8))
            .contentShape(.rect)
        }
        .buttonStyle(.plain).onHover { hovering = $0 }
        .help(project.detail).accessibilityLabel("\(project.name), \(project.detail)")
    }
}

struct SeverityKey: View {
    var body: some View {
        HStack(spacing: 14) {
            ForEach([("Critical", Palette.critical), ("High", Palette.high), ("Lower", Palette.lesser)],
                    id: \.0) { name, color in
                HStack(spacing: 5) {
                    RoundedRectangle(cornerRadius: 2).fill(color).frame(width: 9, height: 9)
                    Text(name)
                }
            }
        }
        .font(.callout).foregroundStyle(.secondary)
    }
}

/// Libraries to fix, split by severity. The length is comparable between rows.
struct SeverityBar: View {
    let project: Project
    let longest: Int

    var body: some View {
        let critical = project.count("CRITICAL"), high = project.count("HIGH")
        let parts = [(critical, Palette.critical), (high, Palette.high),
                     (project.issues.count - critical - high, Palette.lesser)].filter { $0.0 > 0 }
        GeometryReader { box in
            let room = box.size.width - CGFloat(parts.count - 1) * 2
            HStack(spacing: 2) {
                ForEach(Array(parts.enumerated()), id: \.offset) { _, part in
                    RoundedRectangle(cornerRadius: 3).fill(part.1)
                        .frame(width: max(3, room * CGFloat(part.0) / CGFloat(max(longest, 1))))
                }
            }
        }
        .frame(height: 10)
        .accessibilityHidden(true)
    }
}

struct ProjectRow: View {
    let project: Project

    var body: some View {
        HStack(spacing: 10) {
            Tile(standing: project.standing, size: 12)
                .accessibilityLabel(project.standing.title)
            VStack(alignment: .leading, spacing: 1) {
                Text(project.name).fontWeight(.medium)
                Text(project.displayPath).font(.caption).foregroundStyle(.secondary)
                    .truncationMode(.middle)
            }
            .lineLimit(1)
            Spacer(minLength: 4)
            if !project.issues.isEmpty {
                Text("\(project.issues.count)").font(.callout.weight(.semibold)).monospacedDigit()
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 3).help("\(project.path)\n\(project.detail)")
    }
}

struct ProjectView: View {
    let project: Project

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(project.name).font(.system(size: 32, weight: .bold)).lineLimit(2)
                        Spacer()
                        Button("Show in Finder") {
                            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: project.path)])
                        }
                    }
                    HStack(spacing: 8) {
                        Label(project.standing.title, systemImage: project.standing.symbol)
                            .foregroundStyle(project.standing.color).fontWeight(.semibold)
                        Text(project.displayPath).foregroundStyle(.secondary).textSelection(.enabled)
                            .lineLimit(1).truncationMode(.middle)
                    }
                    .font(.title3)
                }
                Panel {
                    VStack(alignment: .leading, spacing: 12) {
                        if !project.issues.isEmpty {
                            HStack {
                                Text(project.detail).font(.headline)
                                Spacer()
                                SeverityKey()
                            }
                            SeverityBar(project: project, longest: project.issues.count)
                        }
                        notes
                    }
                }
                .padding(.bottom, 8)
                ForEach(project.issues) { issue in Panel { IssueView(issue: issue) } }
            }
            .padding(28).frame(maxWidth: 860, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
    }

    private var notes: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("\(project.packageCount) libraries, read from "
                + project.sources.map(\.format).joined(separator: ", "))
            ForEach(project.sources.filter { $0.error != nil }, id: \.self) {
                Text("\($0.format) could not be read: \($0.error ?? "")")
            }
            if !project.unpinned.isEmpty {
                Text("\(project.unpinned.count) libraries have no exact version, so only known "
                    + "malicious names could be checked. Install them or add a lockfile.")
            }
            if !project.unsupported.isEmpty {
                Text("Not checked: \(project.unsupported.joined(separator: ", ")). "
                    + "Only npm and Python libraries are supported.")
            }
        }
        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }
}

struct IssueView: View {
    let issue: Issue

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(issue.name).font(.title3.bold())
                    Text(issue.version ?? "").font(.title3).foregroundStyle(.secondary)
                    Spacer()
                    if issue.dev { Text("Development only").font(.callout).foregroundStyle(.secondary) }
                    severity
                }
                .textSelection(.enabled)
                if let summary = issue.advisories.first?.summary { Text(summary) }
            }
            if issue.compromised {
                Label("""
                If this library was ever installed or run here, treat passwords, API keys and tokens \
                on this Mac as stolen: change them after removing it.
                """, systemImage: "key.fill")
                .foregroundStyle(Palette.malicious)
            }
            ForEach(issue.fixes, id: \.self) { fix in
                VStack(alignment: .leading, spacing: 4) {
                    Text(fix.title).fontWeight(.semibold)
                    Text(fix.detail).font(.callout).foregroundStyle(.secondary)
                    if let command = fix.command { CommandRow(command: command).padding(.top, 3) }
                }
            }
            if let other = issue.replacement {
                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Image(systemName: "arrow.triangle.swap").foregroundStyle(Palette.clean)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Use \(other.name) instead").fontWeight(.semibold)
                        Text(other.why.prefix(1).uppercased() + other.why.dropFirst() + ".")
                            .font(.callout).foregroundStyle(.secondary)
                    }
                }
            }
            DisclosureGroup("Where it comes from and sources") {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(issue.paths, id: \.self) {
                        Text((["Your project"] + $0).joined(separator: "  ›  "))
                    }
                    if issue.pathCount > issue.paths.count {
                        Text("and \(issue.pathCount - issue.paths.count) more")
                    }
                    Text("Found in \(issue.foundIn.joined(separator: ", "))")
                    ForEach(issue.advisories) { advisory in
                        if let url = URL(string: advisory.url) {
                            HStack(alignment: .firstTextBaseline) {
                                Link(advisory.label, destination: url)
                                Text(advisory.summary ?? "").lineLimit(1)
                            }
                        }
                    }
                }
                .font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                .padding(.top, 6).frame(maxWidth: .infinity, alignment: .leading)
            }
            .foregroundStyle(.secondary)
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var severity: some View {
        let (text, color): (String, Color) = if issue.compromised {
            ("Malicious code", Palette.malicious)
        } else {
            switch issue.severity {
            case "CRITICAL": ("Critical", Palette.critical)
            case "HIGH": ("High", Palette.high)
            case let other?: (other.capitalized, Palette.lesser)
            case nil: ("Not rated", Palette.lesser)
            }
        }
        return HStack(spacing: 6) {
            RoundedRectangle(cornerRadius: 2.5).fill(color).frame(width: 11, height: 11)
            Text(text).fontWeight(.semibold)
        }
        .fixedSize()
    }
}

struct CommandRow: View {
    let command: String
    @State private var copied = false

    var body: some View {
        HStack {
            Text(command).font(.system(.body, design: .monospaced)).textSelection(.enabled)
            Spacer()
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(command, forType: .string)
                copied = true
                Task {
                    try? await Task.sleep(for: .seconds(2))
                    copied = false
                }
            } label: {
                Label(copied ? "Copied" : "Copy", systemImage: copied ? "checkmark" : "doc.on.doc")
            }
        }
        .padding(.leading, 12).padding([.vertical, .trailing], 7)
        .background(Palette.well, in: .rect(cornerRadius: 8))
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: Guard
    @AppStorage(Guard.intervalKey) private var hours = 6
    @AppStorage(Guard.onlineKey) private var online = false
    @State private var folders = UserDefaults.standard.stringArray(forKey: Guard.foldersKey) ?? []

    var body: some View {
        Form {
            Toggle("Open at login and keep watching", isOn: Binding(
                get: { model.openAtLogin }, set: { model.setOpenAtLogin($0) }))
            Picker("Scan again", selection: $hours) {
                Text("Every hour").tag(1)
                Text("Every 6 hours").tag(6)
                Text("Every day").tag(24)
                Text("Only when I ask").tag(0)
            }
            Section {
                Toggle("Look up newer releases on npm and PyPI", isOn: $online)
                Text("Finds more fixes, but sends the names of affected libraries to those sites. "
                    + "Off: scans stay on this Mac.")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("Extra folders") {
                Text("Your home folder is always scanned.").foregroundStyle(.secondary)
                ForEach(folders, id: \.self) { folder in
                    HStack {
                        Text(folder).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button("Remove") { save(folders.filter { $0 != folder }) }
                    }
                }
                Button("Add Folder…") {
                    let panel = NSOpenPanel()
                    panel.canChooseDirectories = true
                    panel.canChooseFiles = false
                    if panel.runModal() == .OK, let url = panel.url, !folders.contains(url.path) {
                        save(folders + [url.path])
                    }
                }
            }
            Section {
                Button("Update Security Database Now") {
                    Task { await model.scan(forceUpdate: true) }
                }
                .disabled(model.busy)
            }
        }
        .formStyle(.grouped).frame(width: 480, height: 480).tint(Palette.brand)
    }

    private func save(_ new: [String]) {
        folders = new
        UserDefaults.standard.set(new, forKey: Guard.foldersKey)
    }
}
