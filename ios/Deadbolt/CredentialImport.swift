import AuthenticationServices
import Foundation

/// Credential Exchange (iOS 26): another app's export (Apple Passwords,
/// 1Password) handed to Deadbolt by iOS, with no file in between. The
/// activity carries a one-use token; the credentials come from
/// `ASCredentialImportManager` only once Deadbolt is unlocked.
enum CredentialExchange {
    /// `ASCredentialExchangeActivity`'s value, which the iOS 17 SDK can't name.
    static let activityType = "ASCredentialExchangeActivity"

    static func token(from activity: NSUserActivity) -> UUID? {
        guard #available(iOS 26.0, *), activity.activityType == ASCredentialExchangeActivity else { return nil }
        let value = activity.userInfo?[ASCredentialImportToken]
        return value as? UUID ?? (value as? String).flatMap(UUID.init(uuidString:))
    }

    /// Fetches the export the token stands for. Throws when it was already
    /// used or iOS no longer holds it.
    nonisolated static func receive(_ token: UUID) async throws -> CredentialExport {
        guard #available(iOS 26.0, *) else { throw CredentialImportFailure.unavailable }
        let data = try await ASCredentialImportManager().importCredentials(token: token)
        return CredentialExport(exporter: data.exporterDisplayName, items: items(data))
    }

    @available(iOS 26.0, *)
    static func items(_ data: ASExportedCredentialData) -> [MobileImportItem] {
        data.accounts.flatMap { $0.items.map(item) }
    }

    @available(iOS 26.0, *)
    static func item(_ item: ASImportableItem) -> MobileImportItem {
        MobileImportItem(
            title: item.title,
            urls: item.scope?.urls.map(\.absoluteString) ?? [],
            tags: item.tags,
            favorite: item.favorite,
            createdUnix: item.created.map { UInt64(max(0, $0.timeIntervalSince1970)) } ?? 0,
            credentials: item.credentials.map(credential)
        )
    }

    /// Unsupported credentials are named by their CXF type, which Rust
    /// turns into the reason it reports.
    @available(iOS 26.0, *)
    static func credential(_ credential: ASImportableCredential) -> MobileImportCredential {
        switch credential {
        case let .basicAuthentication(login):
            .login(username: login.userName?.value, password: login.password?.value)
        case let .generatedPassword(generated):
            .login(username: nil, password: generated.password)
        case let .passkey(passkey):
            .passkey(
                rpId: passkey.relyingPartyIdentifier, credentialId: passkey.credentialID,
                userHandle: passkey.userHandle, username: passkey.userName,
                displayName: passkey.userDisplayName, privateKey: passkey.key,
                extensions: usesExtensions(passkey)
            )
        case let .totp(totp):
            .totp(
                secret: totp.secret, algorithm: totp.algorithm.rawValue, digits: UInt32(totp.digits),
                period: UInt32(totp.period), username: totp.userName, issuer: totp.issuer
            )
        case let .note(note):
            .note(text: note.content.value)
        case .address: .unsupported(kind: "address")
        case .apiKey: .unsupported(kind: "api-key")
        case .creditCard: .unsupported(kind: "credit-card")
        case .customFields: .unsupported(kind: "custom-fields")
        case .driversLicense: .unsupported(kind: "drivers-license")
        case .identityDocument: .unsupported(kind: "identity-document")
        case .itemReference: .unsupported(kind: "item-reference")
        case .passport: .unsupported(kind: "passport")
        case .personName: .unsupported(kind: "person-name")
        case .sshKey: .unsupported(kind: "ssh-key")
        case .wifi: .unsupported(kind: "wifi")
        @unknown default: .unsupported(kind: "unknown")
        }
    }

    /// PRF (`hmac-secret`) and large-blob data arrive on iOS 26.4 and later.
    @available(iOS 26.0, *)
    private static func usesExtensions(_ passkey: ASImportableCredential.Passkey) -> Bool {
        guard #available(iOS 26.4, *), let fido2 = passkey.fido2Extensions else { return false }
        return fido2.hmacCredentials != nil || fido2.largeBlob != nil
    }
}

struct CredentialExport: Sendable {
    let exporter: String
    let items: [MobileImportItem]
}

enum CredentialImportFailure: LocalizedError {
    case unavailable

    var errorDescription: String? { "Importing from another app needs iOS 26 or later." }
}

/// One import, in memory only: the token, the received credentials and the
/// review never reach `UserDefaults`, disk or logs. Locking (including an
/// auto-lock), leaving the app, cancelling and finishing all drop them, and
/// a result that lands after that is discarded.
@MainActor
@Observable
final class CredentialImportFlow {
    enum Phase: Equatable {
        /// Nothing to import.
        case idle
        /// A token waits for an unlocked session with a vault.
        case waiting
        case receiving
        case review
        case importing
        case done(MobileImportReport)
        case failed(String)
    }

    private(set) var phase = Phase.idle
    private(set) var exporter = ""
    private(set) var preview: MobileImportPreview?
    /// An import that failed, shown in the review so it can be retried:
    /// items already written are skipped the second time.
    private(set) var error: String?
    var vaultId: String?
    /// The review sheet is on screen (`showsCredentialImport`).
    var sheetShown = false
    private var token: UUID?
    private var items: [MobileImportItem] = []
    /// Bumped by every reset, so a stale fetch or import never lands.
    private(set) var attempt = 0

    var wantsSheet: Bool { phase != .idle && phase != .waiting }
    var isWaiting: Bool { phase == .waiting }

    /// A new token replaces any import not yet being written.
    func receive(_ token: UUID) {
        guard phase != .importing else { return }
        clear()
        self.token = token
        phase = .waiting
    }

    /// Fetches the export and asks Rust what it would import. `fetch` and
    /// `plan` are injectable for tests.
    func start(
        vaultId: String?,
        fetch: @escaping @Sendable (UUID) async throws -> CredentialExport = CredentialExchange.receive,
        plan: @escaping @Sendable ([MobileImportItem]) -> MobileImportPreview = { mobilePreviewImport(items: $0) }
    ) async {
        guard phase == .waiting, let token else { return }
        self.token = nil
        self.vaultId = vaultId
        phase = .receiving
        let current = attempt
        do {
            let export = try await fetch(token)
            let preview = await Task.detached(priority: .userInitiated) { plan(export.items) }.value
            guard current == attempt else { return }
            exporter = export.exporter.isEmpty ? "another app" : export.exporter
            items = export.items
            self.preview = preview
            phase = .review
        } catch {
            guard current == attempt else { return }
            phase = .failed("The transfer couldn't be received. Start it again from the other app, and keep Deadbolt open while you unlock.")
        }
    }

    /// The items to write, handed over once: the flow keeps none while they're written.
    func beginImport() -> [MobileImportItem]? {
        guard phase == .review, vaultId != nil, !items.isEmpty else { return nil }
        error = nil
        phase = .importing
        return items
    }

    func finish(_ report: MobileImportReport, attempt current: Int) {
        guard current == attempt, phase == .importing else { return }
        items = []
        preview = nil
        phase = .done(report)
    }

    func fail(_ message: String, attempt current: Int) {
        guard current == attempt, phase == .importing else { return }
        error = message
        phase = .review
    }

    /// Cancelled, finished, locked or left: forget everything.
    func clear() {
        attempt += 1
        token = nil
        items = []
        preview = nil
        error = nil
        exporter = ""
        vaultId = nil
        phase = .idle
    }
}

extension AppModel {
    /// An `ASCredentialExchangeActivity` from another app's export. The
    /// token waits in memory until Deadbolt is unlocked and holds a vault.
    func handleUserActivity(_ activity: NSUserActivity) {
        willEnterForeground()
        guard let token = CredentialExchange.token(from: activity) else { return }
        credentialImport.receive(token)
        resumeCredentialImport()
    }

    /// Unlocked with a vault to import into: start fetching a waiting export.
    var credentialImportReady: Bool {
        phase == .unlocked && vaultsLoaded && !vaults.isEmpty && credentialImport.isWaiting
    }

    func resumeCredentialImport() {
        guard credentialImportReady else { return }
        let vault = selectedVault?.id
        Task { await credentialImport.start(vaultId: vault) }
    }

    /// Whether the review sheet shows: unlocked, and like the pairing sheet
    /// only once nothing else is on screen.
    var showsCredentialImport: Bool {
        guard phase == .unlocked, credentialImport.wantsSheet else { return false }
        return credentialImport.sheetShown || (presentedPairing == nil && openSheets == 0 && alert == nil)
    }

    /// Writes the reviewed items in one transaction, repacks the vault for
    /// AutoFill like any edit, and pushes it to the vault's remote.
    func importCredentials() async {
        let flow = credentialImport
        guard let vault = flow.vaultId, let items = flow.beginImport() else { return }
        let attempt = flow.attempt
        do {
            let report = try await mutate(vault: vault) { try $0.importCredentials(vault: vault, items: items) }
            flow.finish(report, attempt: attempt)
            scheduleAutofillRefresh(syncRemote: true, vault: vault)
        } catch {
            flow.fail(ErrorText.describe(error), attempt: attempt)
        }
    }
}
