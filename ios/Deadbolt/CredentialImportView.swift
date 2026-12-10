import SwiftUI

/// Reviews a Credential Exchange import before anything is written: what
/// will be imported (counts only, never a value), what can't be, and the
/// vault it goes to. Import writes it all at once.
struct CredentialImportView: View {
    @Environment(AppModel.self) private var model

    private var flow: CredentialImportFlow { model.credentialImport }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                switch flow.phase {
                case .idle, .waiting, .receiving:
                    receiving
                case .review, .importing:
                    if let preview = flow.preview { review(preview) }
                case let .done(report):
                    done(report)
                case let .failed(message):
                    failed(message)
                }
            }
            .padding(24)
        }
        .background(Theme.background)
        .navigationTitle("Import")
        .navigationBarTitleDisplayMode(.inline)
        .interactiveDismissDisabled(flow.phase == .importing)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) {
                if !isFinished {
                    Button("Cancel") { flow.clear() }.disabled(flow.phase == .importing)
                }
            }
        }
        .onAppear { flow.sheetShown = true }
        .onDisappear {
            flow.sheetShown = false
            if flow.phase != .importing { flow.clear() }
        }
    }

    private var isFinished: Bool {
        switch flow.phase {
        case .done, .failed: true
        default: false
        }
    }

    private var receiving: some View {
        VStack(spacing: 16) {
            ProgressView()
            Text("Receiving your items…")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 240)
    }

    // MARK: - Review

    private func review(_ preview: MobileImportPreview) -> some View {
        let importing = flow.phase == .importing
        return VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: "Import from \(flow.exporter)",
                subtitle: "Nothing is saved until you tap Import. Items already in the vault are skipped, and everything stays in \(flow.exporter) too."
            )
            CountsCard(counts: preview.ready)
            if !preview.dropped.isEmpty { DroppedList(title: "Can't be imported", dropped: preview.dropped) }
            vaultPicker.disabled(importing)
            if let error = flow.error { InlineError(message: error) }
            Button {
                Task { await model.importCredentials() }
            } label: {
                BusyLabel(importTitle(preview.ready), busy: importing, busyAccessibilityLabel: "Importing")
            }
            .buttonStyle(PrimaryButtonStyle())
            .disabled(importing || total(preview.ready) == 0 || flow.vaultId == nil)
        }
    }

    private var vaultPicker: some View {
        @Bindable var flow = flow
        return VStack(alignment: .leading, spacing: 8) {
            SectionLabel("Vault")
            HStack {
                Text("Save to").foregroundStyle(.secondary)
                Spacer()
                if model.vaults.count > 1 {
                    Picker("Save to", selection: $flow.vaultId) {
                        ForEach(model.vaults, id: \.id) { vault in
                            Text(vault.name).tag(Optional(vault.id))
                        }
                    }
                    .labelsHidden()
                } else {
                    Text(model.vaults.first?.name ?? "").fontWeight(.medium)
                }
            }
            .padding(14)
            .cardSurface()
        }
    }

    private func importTitle(_ counts: MobileImportCounts) -> String {
        let n = total(counts)
        return n == 0 ? "Nothing to import" : "Import \(n) \(n == 1 ? "item" : "items")"
    }

    private func total(_ counts: MobileImportCounts) -> UInt32 {
        counts.logins + counts.passkeys + counts.notes
    }

    // MARK: - Result

    private func done(_ report: MobileImportReport) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(
                title: total(report.imported) == 0 ? "Already in Deadbolt" : "Imported",
                subtitle: "Check that everything works in Deadbolt before you delete anything in \(flow.exporter)."
            )
            CountsCard(counts: report.imported)
            if report.duplicates > 0 {
                Text("Skipped \(report.duplicates) \(report.duplicates == 1 ? "item" : "items") already in this vault.")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            if !report.dropped.isEmpty { DroppedList(title: "Not imported", dropped: report.dropped) }
            Button("Done") { flow.clear() }
                .buttonStyle(PrimaryButtonStyle())
        }
    }

    private func failed(_ message: String) -> some View {
        VStack(alignment: .leading, spacing: 20) {
            ScreenHeader(title: "Nothing was imported", subtitle: message)
            Button("Done") { flow.clear() }
                .buttonStyle(PrimaryButtonStyle())
        }
    }
}

private struct CountsCard: View {
    let counts: MobileImportCounts

    var body: some View {
        VStack(spacing: 0) {
            row("Logins", counts.logins, symbol: "key.horizontal")
            Hairline()
            row("Passkeys", counts.passkeys, symbol: "person.badge.key")
            Hairline()
            row("One-time codes", counts.codes, symbol: "clock.badge.checkmark")
            Hairline()
            row("Secure notes", counts.notes, symbol: "note.text")
        }
        .font(.subheadline)
        .cardSurface()
    }

    private func row(_ title: String, _ count: UInt32, symbol: String) -> some View {
        HStack {
            Label(title, systemImage: symbol).foregroundStyle(.secondary)
            Spacer()
            Text("\(count)").fontWeight(.medium).monospacedDigit()
        }
        .padding(14)
        .accessibilityElement(children: .combine)
    }
}

private struct DroppedList: View {
    let title: String
    let dropped: [MobileImportDrop]

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            SectionLabel(title)
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(dropped.enumerated()), id: \.offset) { index, drop in
                    if index > 0 { Hairline() }
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Image(systemName: "exclamationmark.triangle")
                            .foregroundStyle(Theme.warning)
                        Text("\(drop.count) \(drop.reason)")
                            .fixedSize(horizontal: false, vertical: true)
                        Spacer(minLength: 0)
                    }
                    .padding(14)
                    .accessibilityElement(children: .combine)
                }
            }
            .font(.subheadline)
            .cardSurface()
            Text("These stay where they are. Deadbolt doesn't import them.")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }
}
