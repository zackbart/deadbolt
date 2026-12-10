//! Cleaning tag and folder names from external password-manager exports.

use std::collections::HashMap;

use deadbolt_core::tag::import_tag;
use serde_json::Value;

use super::text;

/// Maps `[{ "id": "...", "name": "Work/AWS" }]` (Bitwarden folders or
/// collections) from `id` to normalized tag path.
pub fn id_map(entries: &[Value]) -> HashMap<String, String> {
    entries
        .iter()
        .filter_map(|entry| {
            let id = text(entry, "id")?;
            let name = text(entry, "name")?;
            if name.eq_ignore_ascii_case("No Folder") {
                return None;
            }
            Some((id, import_tag(&name)?))
        })
        .collect()
}
