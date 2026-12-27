import AppKit
import Foundation
import ServiceManagement
import UserNotifications

// MARK: Report written by the scanning engine

struct Report: Decodable {
    struct Totals: Decodable {
        let compromised, vulnerable, unknown, clean, projects, packages: Int
    }
    struct Advisories: Decodable {
        let count, malicious: Int
        let updatedAt: String?
    }
    let scannedAt: String
    let seconds: Double
    let advisories: Advisories
    let totals: Totals
    let unreadable: [String]
    let projects: [Project]
}

struct Project: Decodable, Identifiable, Hashable {
    struct Source: Decodable, Hashable {
        let path, format: String
        let packages: Int
        let error: String?
    }
    let path, name, status: String
    let tool: Bool
    let packageCount: Int
    let unpinned, unsupported: [String]
    let sources: [Source]
    let issues: [Issue]
    var id: String { path }

    var displayPath: String {
        path.replacingOccurrences(of: NSHomeDirectory(), with: "~")
    }
}

struct Issue: Decodable, Identifiable, Hashable {
    struct Fix: Decodable, Hashable {
        let title, detail: String
        let command: String?
    }
    struct Replacement: Decodable, Hashable {
        let name, why: String
    }
    struct Advisory: Decodable, Hashable, Identifiable {
        let id, label, url: String
        let summary, severity: String?
        let malicious: Bool
    }
    let name, ecosystem, level: String
    let version, severity: String?
    let dev: Bool
    let foundIn: [String]
    let paths: [[String]]
    let pathCount: Int
    let fixes: [Fix]
    let replacement: Replacement?
    let advisories: [Advisory]
    var id: String { "\(ecosystem)/\(name)@\(version ?? "?")" }
    var compromised: Bool { level == "compromised" }
}

private struct Event: Decodable {
    let event: String
    let message: String
    let done, total: Int?
}

// MARK: App state

@MainActor
final class Guard: ObservableObject {
    @Published var report: Report?
    @Published var activity: String?
    @Published var fraction: Double?
    @Published var problem: String?
    @Published var hasDatabase = false
    @Published var openAtLogin = SMAppService.mainApp.status == .enabled

    static let intervalKey = "scanHours", onlineKey = "onlineLookup", foldersKey = "extraFolders"
    private let folder: URL
    private var database: URL { folder.appendingPathComponent("advisories.sqlite") }
    private var reportFile: URL { folder.appendingPathComponent("last-scan.json") }
    private var timer: Timer?

    var busy: Bool { activity != nil }

    init() {
        folder = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("VCR Guard")
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        UserDefaults.standard.register(defaults: [Self.intervalKey: 6])
        hasDatabase = FileManager.default.fileExists(atPath: database.path)
        report = load()
        // Checked every 10 minutes, so a scan that was due while the Mac slept still runs.
        timer = Timer.scheduledTimer(withTimeInterval: 600, repeats: true) { [weak self] _ in
            Task { @MainActor in await self?.scanIfDue() }
        }
        Task { await scanIfDue() }
    }

    static func date(_ text: String?) -> Date? {
        guard let text else { return nil }
        let format = ISO8601DateFormatter()
        format.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return format.date(from: text)
    }

    private func load() -> Report? {
        guard let data = try? Data(contentsOf: reportFile) else { return nil }
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try? decoder.decode(Report.self, from: data)
    }

    private func scanIfDue() async {
        let hours = UserDefaults.standard.integer(forKey: Self.intervalKey)
        guard hasDatabase, !busy else { return }
        guard let last = Self.date(report?.scannedAt) else { return await scan() }
        if hours > 0, Date().timeIntervalSince(last) >= Double(hours) * 3600 { await scan() }
    }

    /// Update the advisories when they are a day old, then scan.
    func scan(forceUpdate: Bool = false) async {
        guard !busy else { return }
        problem = nil
        activity = "Starting"
        defer {
            activity = nil
            fraction = nil
        }
        let age = Self.date(report?.advisories.updatedAt).map { Date().timeIntervalSince($0) }
        if forceUpdate || !hasDatabase || (age ?? 0) > 86_400 {
            let updated = await run(["update", "--db", database.path])
            hasDatabase = FileManager.default.fileExists(atPath: database.path)
            guard hasDatabase else { return }
            if !updated { problem = (problem ?? "") + " Scanning with the advisories already here." }
        }
        var arguments = ["scan", "--db", database.path, "--out", reportFile.path]
        if UserDefaults.standard.bool(forKey: Self.onlineKey) { arguments.append("--online") }
        let extra = UserDefaults.standard.stringArray(forKey: Self.foldersKey) ?? []
        if !extra.isEmpty {
            arguments += [NSHomeDirectory(), "/opt/homebrew/lib", "/usr/local/lib"]
                .filter { FileManager.default.fileExists(atPath: $0) } + extra
        }
        let before = report
        guard await run(arguments), let fresh = load() else { return }
        report = fresh
        notify(before: before, after: fresh)
    }

    /// Run the bundled engine and follow its progress lines.
    private func run(_ arguments: [String]) async -> Bool {
        guard let engine = Bundle.main.resourceURL?
            .appendingPathComponent("engine/vcr-scan"),
            FileManager.default.isExecutableFile(atPath: engine.path)
        else {
            problem = "The scanning engine is missing from the app. Build the app again."
            return false
        }
        let process = Process()
        let output = Pipe()
        process.executableURL = engine
        process.arguments = arguments
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        process.qualityOfService = .utility
        do { try process.run() } catch {
            problem = "The scanning engine could not start."
            return false
        }
        var succeeded = false
        do {
            for try await line in output.fileHandleForReading.bytes.lines {
                guard let event = try? JSONDecoder().decode(Event.self, from: Data(line.utf8))
                else { continue }
                switch event.event {
                case "progress":
                    activity = event.message
                    if let done = event.done, let total = event.total, total > 0 {
                        fraction = Double(done) / Double(total)
                    } else {
                        fraction = nil
                    }
                case "error": problem = event.message
                default: succeeded = true
                }
            }
        } catch {}
        if !succeeded && problem == nil { problem = "The scan stopped before it finished." }
        return succeeded
    }

    // MARK: Notifications

    private func notify(before: Report?, after: Report) {
        func compromised(_ report: Report?) -> Set<String> {
            Set((report?.projects ?? []).flatMap { p in
                p.issues.filter(\.compromised).map { "\(p.path)|\($0.id)" }
            })
        }
        let fresh = compromised(after).subtracting(compromised(before))
        guard !fresh.isEmpty else { return }
        let first = after.projects.first { p in fresh.contains { $0.hasPrefix(p.path + "|") } }
        let center = UNUserNotificationCenter.current()
        center.requestAuthorization(options: [.alert, .sound]) { allowed, _ in
            guard allowed else { return }
            let content = UNMutableNotificationContent()
            content.title = fresh.count == 1
                ? "Compromised library found" : "\(fresh.count) compromised libraries found"
            content.body = "First seen in \(first?.name ?? "a project"). Open VCR Guard for the fix."
            content.sound = .default
            center.add(UNNotificationRequest(
                identifier: UUID().uuidString, content: content, trigger: nil))
        }
    }

    func setOpenAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            problem = "macOS did not accept the change: \(error.localizedDescription)"
        }
        openAtLogin = SMAppService.mainApp.status == .enabled
    }
}
