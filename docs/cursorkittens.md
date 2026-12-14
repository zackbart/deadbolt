# Cursor Kittens builds

## iPhone

Use the `cursorkittens-next` branch for this fork. Merge the matching upstream
`dev` revision, keep the signing team and App Group in `ios/project.yml`, and
increase `CURRENT_PROJECT_VERSION`. Build both slices with
`bash ios/scripts/build.sh --all`. Run the Deadbolt scheme's tests on an
iPhone simulator before archiving for TestFlight.

### Consolidated vaults

Each device keeps its own copy of a vault. When the last other member has
deleted its copy, a phone that missed the removal can still list the old
vault. The fork can hide these copies in the vault picker, Safari and
AutoFill. Settings → Show archived vaults makes them visible again. They
remain in local storage and can still contribute to password health reports.

The optional Xcode build setting `DEADBOLT_VAULT_CONSOLIDATION` contains
underscore-separated fingerprints. Put the replacement first, followed by
the retired vaults. Each fingerprint is the lowercase SHA-256 hex digest of
the first eight characters of the vault ID, a colon, and the exact vault
name in UTF-8 with no newline. Keep the installation-specific value out of
source control. For the next archive, the previous signed app's Info.plist
contains the setting under `VaultConsolidation`.

The rule takes effect only when the phone is a member of the matching
replacement and it is available and unparked. After a match the app
remembers the rule across upgrades. Include it again for phones that
skipped the migration build. These fingerprints control presentation only.

## Helium on macOS

The native extension uses the Mac daemon's unlock and matches logins across
its vaults. New items go to the Mac's default vault. Each browser profile
requires its own approval. An open Deadbolt app can display that approval
when quick unlock is set to use the Mac session.

From `extension/` at the same upstream revision as the Mac app, run
`bun install --frozen-lockfile` and
`DEADBOLT_VERSION="$(deadbolt --version | cut -d' ' -f2)" bun run build:native`.
Copy `dist-native/` into the unpacked extension directory, preserving the
manifest key. Register the host with `deadbolt browser install --browser helium`.
Reload Deadbolt in Helium's extension manager and verify the version.

Keep this directory outside the updater's registered extension directories.
The standard updater distributes the standalone build, which unlocks
independently in each profile. Rebuild the native extension when upgrading
the Mac app.
