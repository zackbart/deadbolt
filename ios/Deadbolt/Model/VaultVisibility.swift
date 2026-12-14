import CryptoKit
import Foundation

struct VaultVisibility {
    let replacement: String
    let retired: Set<String>

    init?(_ configuration: String) {
        let keys = configuration.split(separator: "_").map(String.init)
        guard let first = keys.first, keys.count > 1, keys.allSatisfy({ $0.count == 64 }) else { return nil }
        replacement = first
        retired = Set(keys.dropFirst()).subtracting([first])
    }

    static func fingerprint(_ vault: MobileVaultInfo) -> String {
        let key = String(vault.id.prefix(8)) + ":" + vault.name
        return SHA256.hash(data: Data(key.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    func archivedIDs(in vaults: [MobileVaultInfo]) -> Set<String> {
        guard vaults.contains(where: {
            $0.isMember && $0.error == nil && $0.parkedReasons.isEmpty && Self.fingerprint($0) == replacement
        }) else { return [] }
        return Set(vaults.filter { retired.contains(Self.fingerprint($0)) }.map(\.id))
    }
}

extension SecurityPreferences {
    var showArchivedVaults: Bool {
        get { defaults.bool(forKey: "deadbolt.showArchivedVaults") }
        nonmutating set { defaults.set(newValue, forKey: "deadbolt.showArchivedVaults") }
    }

    func archivedIDs(in vaults: [MobileVaultInfo]) -> Set<String> {
        let key = "deadbolt.vaultConsolidation"
        if let config = Bundle.main.object(forInfoDictionaryKey: "VaultConsolidation") as? String,
           let rule = VaultVisibility(config) {
            let ids = rule.archivedIDs(in: vaults)
            if !ids.isEmpty { defaults.set(config, forKey: key) }
            return ids
        }
        return VaultVisibility(defaults.string(forKey: key) ?? "")?.archivedIDs(in: vaults) ?? []
    }
}
