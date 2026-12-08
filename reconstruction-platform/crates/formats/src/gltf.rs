//! Evidence-based extraction of external resource references from glTF JSON.
//! This is a bounded metadata reader: it never fetches URIs or opens referenced files.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const MAX_GLTF_JSON_BYTES: usize = 64 * 1024 * 1024;
const MAX_REFERENCES: usize = 1_000_000;
const MAX_URI_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GltfDependencyKind {
    DependsOn,
    Uses,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GltfExternalReference {
    pub source_path: String,
    pub target_path: String,
    pub kind: GltfDependencyKind,
    pub evidence: String,
}

#[derive(Debug, Error)]
pub enum GltfInspectionError {
    #[error("glTF JSON exceeds the {MAX_GLTF_JSON_BYTES} byte inspection limit")]
    TooLarge,
    #[error("invalid glTF JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("glTF root must be a JSON object")]
    InvalidRoot,
    #[error("glTF source path is not a safe relative path")]
    InvalidSourcePath,
    #[error("glTF contains too many external references")]
    TooManyReferences,
}

#[derive(Debug, Deserialize)]
struct GltfDocument {
    buffers: Option<Vec<GltfUri>>,
    images: Option<Vec<GltfUri>>,
}

#[derive(Debug, Deserialize)]
struct GltfUri {
    uri: Option<String>,
}

/// Extract exact relative external references declared by a glTF JSON document.
/// Data URIs and remote/absolute URIs are intentionally excluded: this function
/// does not decode embedded payloads, access the network, or infer file locations.
pub fn inspect_gltf_external_references(
    source_path: &str,
    json: &[u8],
) -> Result<Vec<GltfExternalReference>, GltfInspectionError> {
    if json.len() > MAX_GLTF_JSON_BYTES {
        return Err(GltfInspectionError::TooLarge);
    }
    let source = normalize_relative_path(source_path)
        .ok_or(GltfInspectionError::InvalidSourcePath)?;
    let document: GltfDocument = serde_json::from_slice(json)?;
    let parent = source.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("");
    let mut references = Vec::new();
    let mut unique = BTreeSet::new();

    for (items, kind, evidence) in [
        (document.buffers.as_deref().unwrap_or(&[]), GltfDependencyKind::DependsOn, "gltf_buffer_uri"),
        (document.images.as_deref().unwrap_or(&[]), GltfDependencyKind::Uses, "gltf_image_uri"),
    ] {
        for item in items {
            let Some(uri) = item.uri.as_deref() else { continue };
            if uri.len() > MAX_URI_BYTES {
                continue;
            }
            if is_non_local_uri(uri) {
                continue;
            }
            let uri_path = uri.split(['?', '#']).next().unwrap_or("");
            let Some(decoded) = percent_decode(uri_path) else { continue };
            let Some(target_path) = resolve_relative_uri(parent, &decoded) else { continue };
            if unique.insert((target_path.clone(), kind)) {
                references.push(GltfExternalReference {
                    source_path: source.clone(),
                    target_path,
                    kind,
                    evidence: evidence.to_string(),
                });
            }
            if references.len() > MAX_REFERENCES {
                return Err(GltfInspectionError::TooManyReferences);
            }
        }
    }

    references.sort_by(|a, b| {
        a.source_path.cmp(&b.source_path)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.target_path.cmp(&b.target_path))
    });
    Ok(references)
}

fn is_non_local_uri(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    lower.starts_with("data:")
        || uri.starts_with('/')
        || uri.starts_with("//")
        || uri.contains('\\')
        || uri.split_once(':').is_some_and(|(prefix, _)| {
            !prefix.is_empty()
                && prefix.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        })
}

fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            decoded.push((hex(hi)? << 4) | hex(lo)?);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn normalize_relative_path(value: &str) -> Option<String> {
    if value.is_empty() || value.starts_with('/') || value.starts_with('\\')
        || value.contains('\0') || value.contains(':')
    {
        return None;
    }
    let mut parts = Vec::new();
    let normalized = value.replace('\\', "/");
    for part in normalized.split('/') {
        match part {
            "" | "." => return None,
            ".." => return None,
            value => parts.push(value),
        }
    }
    Some(parts.join("/"))
}

fn resolve_relative_uri(parent: &str, uri: &str) -> Option<String> {
    let path = uri.split(['?', '#']).next().unwrap_or("");
    if path.is_empty() || path.starts_with('/') || path.starts_with('\\') || path.contains('\0') {
        return None;
    }
    let mut parts = if parent.is_empty() {
        Vec::new()
    } else {
        parent.split('/').collect::<Vec<_>>()
    };
    for part in path.split('/') {
        match part {
            "" | "." => continue,
            ".." => { parts.pop()?; }
            value if value.contains(':') || value.contains('\\') => return None,
            value => parts.push(value),
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_gltf_buffer_and_image_dependencies_relative_to_document() {
        let json = br#"{
            "asset":{"version":"2.0"},
            "buffers":[{"uri":"../geometry/mesh%20data.bin","byteLength":12}],
            "images":[{"uri":"../textures/albedo.png"},{"uri":"data:image/png;base64,AAAA"}]
        }"#;
        let refs = inspect_gltf_external_references("Scenes/main.gltf", json).unwrap();
        assert_eq!(refs.len(), 2);
        assert!(refs.iter().any(|r| r.target_path == "geometry/mesh data.bin"
            && r.kind == GltfDependencyKind::DependsOn && r.evidence == "gltf_buffer_uri"));
        assert!(refs.iter().any(|r| r.target_path == "textures/albedo.png"
            && r.kind == GltfDependencyKind::Uses && r.evidence == "gltf_image_uri"));
    }

    #[test]
    fn ignores_embedded_remote_absolute_and_fragment_only_uris() {
        let json = br##"{
            "buffers":[{"uri":"data:application/octet-stream;base64,AAAA"}],
            "images":[{"uri":"https://example.invalid/a.png"},{"uri":"/root.png"},{"uri":"#embedded"}]
        }"##;
        assert!(inspect_gltf_external_references("main.gltf", json).unwrap().is_empty());
    }

    #[test]
    fn rejects_path_escape_and_malformed_percent_encoding() {
        let json = br#"{"buffers":[{"uri":"../../../outside.bin"},{"uri":"bad%Q0.bin"}]}"#;
        assert!(inspect_gltf_external_references("Scenes/main.gltf", json).unwrap().is_empty());
        assert!(matches!(
            inspect_gltf_external_references("../main.gltf", br#"{}"#),
            Err(GltfInspectionError::InvalidSourcePath)
        ));
    }

    #[test]
    fn deduplicates_repeated_references_and_rejects_invalid_json() {
        let json = br#"{"buffers":[{"uri":"mesh.bin"},{"uri":"mesh.bin"}]}"#;
        assert_eq!(inspect_gltf_external_references("main.gltf", json).unwrap().len(), 1);
        assert!(matches!(
            inspect_gltf_external_references("main.gltf", b"{"),
            Err(GltfInspectionError::InvalidJson(_))
        ));
    }
}
