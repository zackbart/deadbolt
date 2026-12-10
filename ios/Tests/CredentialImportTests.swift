import AuthenticationServices
import CryptoKit
import XCTest
@testable import Deadbolt

/// Credential Exchange: the activity's token, `ASImportableItem` to
/// `MobileImportItem`, Rust's preview and import of the mapped items, and
/// the flow that holds them in memory until imported, cancelled or locked.
final class CredentialImportTests: XCTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory.appending(path: "deadbolt-cxf-" + UUID().uuidString, directoryHint: .isDirectory)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    // MARK: Activity

    func testTheActivityCarriesTheToken() throws {
        guard #available(iOS 26.0, *) else { throw XCTSkip("Credential Exchange needs iOS 26") }
        XCTAssertEqual(ASCredentialExchangeActivity, CredentialExchange.activityType, "Info.plist's NSUserActivityTypes names it")
        let token = UUID()
        let activity = NSUserActivity(activityType: ASCredentialExchangeActivity)
        activity.userInfo = [ASCredentialImportToken: token]
        XCTAssertEqual(CredentialExchange.token(from: activity), token)
        activity.userInfo = [ASCredentialImportToken: token.uuidString]
        XCTAssertEqual(CredentialExchange.token(from: activity), token)
        activity.userInfo = [:]
        XCTAssertNil(CredentialExchange.token(from: activity))
        let other = NSUserActivity(activityType: "anomaly.deadbolt.other")
        other.userInfo = [ASCredentialImportToken: token]
        XCTAssertNil(CredentialExchange.token(from: other))
    }

    // MARK: Mapping

    func testMapsEachCredentialKind() throws {
        guard #available(iOS 26.4, *) else { throw XCTSkip("FIDO2 extensions need iOS 26.4") }
        let key = P256.Signing.PrivateKey()
        let item = ASImportableItem(
            id: Data([1]), created: Date(timeIntervalSince1970: 1_700_000_000), title: "Example", favorite: true,
            scope: ASImportableCredentialScope(urls: [URL(string: "https://example.com/login")!]),
            credentials: [
                .basicAuthentication(.init(userName: Self.text("sam"), password: Self.secret("hunter22"))),
                .generatedPassword(.init(password: "generated-1")),
                .totp(.init(
                    secret: Data("12345678901234567890".utf8), period: 60, digits: 8, userName: "sam",
                    algorithm: .sha256, issuer: "Example"
                )),
                .passkey(Self.passkey(key)),
                .passkey(Self.passkey(key, extensions: .init(largeBlob: .init(uncompressedSize: 1, data: Data([1]))))),
                .note(.init(content: Self.text("recovery desk"))),
                .creditCard(.init(
                    number: Self.secret("4111111111111111"), fullName: nil, cardType: nil,
                    verificationNumber: nil, pin: nil, expiryDate: nil, validFrom: nil
                )),
            ],
            tags: ["work"]
        )

        let mapped = CredentialExchange.item(item)
        XCTAssertEqual(mapped.title, "Example")
        XCTAssertEqual(mapped.urls, ["https://example.com/login"])
        XCTAssertEqual(mapped.tags, ["work"])
        XCTAssertTrue(mapped.favorite)
        XCTAssertEqual(mapped.createdUnix, 1_700_000_000)
        XCTAssertEqual(mapped.credentials, [
            .login(username: "sam", password: "hunter22"),
            .login(username: nil, password: "generated-1"),
            .totp(
                secret: Data("12345678901234567890".utf8), algorithm: "sha256", digits: 8, period: 60,
                username: "sam", issuer: "Example"
            ),
            .passkey(
                rpId: "example.com", credentialId: Data([7, 7, 7]), userHandle: Data("user-1".utf8),
                username: "sam@example.com", displayName: "Sam", privateKey: key.derRepresentation, extensions: false
            ),
            .passkey(
                rpId: "example.com", credentialId: Data([7, 7, 7]), userHandle: Data("user-1".utf8),
                username: "sam@example.com", displayName: "Sam", privateKey: key.derRepresentation, extensions: true
            ),
            .note(text: "recovery desk"),
            .unsupported(kind: "credit-card"),
        ])
    }

    func testFlattensEveryAccount() throws {
        guard #available(iOS 26.1, *) else { throw XCTSkip("ASImportableItem's initializer needs iOS 26.1") }
        let one = ASImportableItem(id: Data([1]), title: "One", credentials: [.note(.init(content: Self.text("a")))])
        let two = ASImportableItem(id: Data([2]), title: "Two", credentials: [.note(.init(content: Self.text("b")))])
        let data = ASExportedCredentialData(
            accounts: [Self.account([one]), Self.account([two])], formatVersion: .v1,
            exporterRelyingPartyIdentifier: "apple.com", exporterDisplayName: "Passwords", timestamp: Date()
        )
        XCTAssertEqual(CredentialExchange.items(data).map(\.title), ["One", "Two"])
    }

    // MARK: Rust

    /// The mapped items through both FFI calls: the preview counts what an
    /// import writes, and a second import skips every item.
    func testPreviewAndImportOfMappedItems() throws {
        guard #available(iOS 26.1, *) else { throw XCTSkip("ASImportableItem's initializer needs iOS 26.1") }
        let key = P256.Signing.PrivateKey()
        let items = [
            CredentialExchange.item(ASImportableItem(
                id: Data([1]), title: "Example",
                scope: ASImportableCredentialScope(urls: [URL(string: "https://example.com")!]),
                credentials: [
                    .basicAuthentication(.init(userName: Self.text("sam"), password: Self.secret("hunter22"))),
                    .totp(.init(secret: Data("12345678901234567890".utf8), period: 30, digits: 6, userName: "sam", algorithm: .sha1)),
                    .passkey(Self.passkey(key)),
                ]
            )),
            CredentialExchange.item(ASImportableItem(
                id: Data([2]), title: "Wi-Fi", credentials: [.wifi(.init(ssid: nil, networkSecurityType: nil, passphrase: nil, hidden: nil))]
            )),
        ]

        let preview = mobilePreviewImport(items: items)
        XCTAssertEqual(preview.ready, MobileImportCounts(logins: 1, passkeys: 1, notes: 0, codes: 1))
        XCTAssertEqual(preview.dropped, [MobileImportDrop(reason: "Wi-Fi network", count: 1)])

        let session = try MobileSession.setup(
            dataDir: dir.path(percentEncoded: false), passphrase: "correct horse battery staple vault", deviceName: "Test iPhone"
        )
        let vault = try session.createVault(name: "personal").vault.id
        let report = try session.importCredentials(vault: vault, items: items)
        XCTAssertEqual(report.imported, preview.ready)
        XCTAssertEqual(report.duplicates, 0)
        let identities = try session.listAutofillIdentities()
        XCTAssertTrue(identities.contains { $0.kind == "passkey" && $0.rpId == "example.com" && $0.credentialId == Data([7, 7, 7]) })
        XCTAssertTrue(identities.contains { $0.kind == "login" && $0.hasPassword && $0.hasTotp })

        let again = try session.importCredentials(vault: vault, items: items)
        XCTAssertEqual(again.imported, MobileImportCounts(logins: 0, passkeys: 0, notes: 0, codes: 0))
        XCTAssertEqual(again.duplicates, 2)
        session.lock()
    }

    // MARK: Flow

    @MainActor
    func testTheFlowHoldsATokenUntilStartedAndForgetsOnClear() async {
        let flow = CredentialImportFlow()
        let token = UUID()
        flow.receive(token)
        XCTAssertEqual(flow.phase, .waiting)
        XCTAssertFalse(flow.wantsSheet, "nothing shows until unlocked")

        let export = CredentialExport(exporter: "Passwords", items: [Self.noteItem])
        await flow.start(vaultId: "v1", fetch: { received in
            XCTAssertEqual(received, token)
            return export
        }, plan: { mobilePreviewImport(items: $0) })
        XCTAssertEqual(flow.phase, .review)
        XCTAssertEqual(flow.exporter, "Passwords")
        XCTAssertEqual(flow.preview?.ready.notes, 1)
        XCTAssertTrue(flow.wantsSheet)

        flow.clear()
        XCTAssertEqual(flow.phase, .idle)
        XCTAssertNil(flow.preview)
        XCTAssertNil(flow.vaultId)
        XCTAssertNil(flow.beginImport(), "cleared items can't be imported")
    }

    @MainActor
    func testAResultAfterAClearIsDiscarded() async {
        let flow = CredentialImportFlow()
        flow.receive(UUID())
        await flow.start(vaultId: "v1", fetch: { _ in
            await MainActor.run { flow.clear() }
            return CredentialExport(exporter: "Passwords", items: [Self.noteItem])
        }, plan: { mobilePreviewImport(items: $0) })
        XCTAssertEqual(flow.phase, .idle, "locked or left while receiving: nothing lands")
        XCTAssertNil(flow.preview)

        flow.receive(UUID())
        await flow.start(vaultId: "v1", fetch: { _ in CredentialExport(exporter: "", items: [Self.noteItem]) }, plan: { mobilePreviewImport(items: $0) })
        XCTAssertEqual(flow.exporter, "another app")
        let attempt = flow.attempt
        XCTAssertEqual(flow.beginImport()?.count, 1)
        XCTAssertEqual(flow.phase, .importing)
        flow.receive(UUID())
        XCTAssertEqual(flow.phase, .importing, "a new export waits until the import is written")
        flow.clear()
        flow.finish(Self.emptyReport, attempt: attempt)
        XCTAssertEqual(flow.phase, .idle, "a lock mid-import discards the result")
    }

    @MainActor
    func testAFailedFetchOrImportSaysSo() async {
        let flow = CredentialImportFlow()
        flow.receive(UUID())
        await flow.start(vaultId: "v1", fetch: { _ in throw CredentialImportFailure.unavailable }, plan: { mobilePreviewImport(items: $0) })
        guard case .failed = flow.phase else { return XCTFail("expected failed, got \(flow.phase)") }

        flow.receive(UUID())
        await flow.start(vaultId: "v1", fetch: { _ in CredentialExport(exporter: "1Password", items: [Self.noteItem]) }, plan: { mobilePreviewImport(items: $0) })
        let attempt = flow.attempt
        _ = flow.beginImport()
        flow.fail("Disk full", attempt: attempt)
        XCTAssertEqual(flow.phase, .review, "back to the review, so Import can be retried")
        XCTAssertEqual(flow.error, "Disk full")
        XCTAssertEqual(flow.beginImport()?.count, 1)
        XCTAssertNil(flow.error)
        flow.finish(Self.emptyReport, attempt: attempt)
        XCTAssertEqual(flow.phase, .done(Self.emptyReport))
        XCTAssertNil(flow.beginImport(), "the items are gone once written")
    }

    // MARK: Helpers

    private static let noteItem = MobileImportItem(
        title: "Desk", urls: [], tags: [], favorite: false, createdUnix: 0, credentials: [.note(text: "front 1234")]
    )

    private static let emptyReport = MobileImportReport(
        vaultId: "v1", imported: MobileImportCounts(logins: 0, passkeys: 0, notes: 1, codes: 0), duplicates: 0, dropped: []
    )

    @available(iOS 26.0, *)
    private static func text(_ value: String) -> ASImportableEditableField {
        ASImportableEditableField(id: nil, fieldType: .string, value: value)
    }

    @available(iOS 26.0, *)
    private static func secret(_ value: String) -> ASImportableEditableField {
        ASImportableEditableField(id: nil, fieldType: .concealedString, value: value)
    }

    @available(iOS 26.0, *)
    private static func account(_ items: [ASImportableItem]) -> ASImportableAccount {
        ASImportableAccount(id: Data([0]), userName: "", email: "", collections: [], items: items)
    }

    @available(iOS 26.0, *)
    private static func passkey(_ key: P256.Signing.PrivateKey) -> ASImportableCredential.Passkey {
        ASImportableCredential.Passkey(
            credentialID: Data([7, 7, 7]), relyingPartyIdentifier: "example.com", userName: "sam@example.com",
            userDisplayName: "Sam", userHandle: Data("user-1".utf8), key: key.derRepresentation
        )
    }

    @available(iOS 26.4, *)
    private static func passkey(_ key: P256.Signing.PrivateKey, extensions: ASImportableFIDO2Extensions) -> ASImportableCredential.Passkey {
        ASImportableCredential.Passkey(
            credentialID: Data([7, 7, 7]), relyingPartyIdentifier: "example.com", userName: "sam@example.com",
            userDisplayName: "Sam", userHandle: Data("user-1".utf8), key: key.derRepresentation, fido2Extensions: extensions
        )
    }
}
