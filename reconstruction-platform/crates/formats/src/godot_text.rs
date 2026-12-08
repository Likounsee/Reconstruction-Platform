//! Read-only extraction of external resource declarations from Godot text scenes/resources.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

const MAX_DOCUMENT_BYTES: usize = 64 * 1024 * 1024;
const MAX_REFERENCES: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GodotTextDependency {
    pub source_path: String,
    pub target_path: String,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub evidence: String,
}

#[derive(Debug, Error)]
pub enum GodotTextInspectionError {
    #[error("Godot text resource exceeds the {MAX_DOCUMENT_BYTES} byte inspection limit")]
    TooLarge,
    #[error("Godot text resource is not valid UTF-8")]
    InvalidUtf8,
    #[error("source path is not a safe relative project path")]
    InvalidSourcePath,
    #[error("too many external resource declarations")]
    TooManyReferences,
}

/// Extracts explicit external resource declarations from .tscn and .tres files.
/// Only project-relative res:// declarations are emitted; no scripts are evaluated.
pub fn inspect_godot_text_resource_references(
    source_path: &str,
    text: &[u8],
) -> Result<Vec<GodotTextDependency>, GodotTextInspectionError> {
    if text.len() > MAX_DOCUMENT_BYTES {
        return Err(GodotTextInspectionError::TooLarge);
    }
    let source_path = normalize_project_path(source_path)
        .ok_or(GodotTextInspectionError::InvalidSourcePath)?;
    let text = std::str::from_utf8(text).map_err(|_| GodotTextInspectionError::InvalidUtf8)?;
    let parent = source_path.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();

    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("[ext_resource") {
            continue;
        }
        let Some(end) = line.rfind(']') else { continue };
        let attributes = parse_attributes(&line["[ext_resource".len()..end]);
        let Some(path) = attributes.get("path") else { continue };
        let Some(uri_path) = path.strip_prefix("res://") else { continue };
        if uri_path.len() > MAX_PATH_BYTES {
            continue;
        }
        let Some(target_path) = resolve_project_uri(parent, uri_path) else { continue };
        if seen.insert(target_path.clone()) {
            result.push(GodotTextDependency {
                source_path: source_path.clone(),
                target_path,
                resource_type: attributes.get("type").cloned(),
                resource_id: attributes.get("id").cloned(),
                evidence: "godot_ext_resource_path".into(),
            });
        }
        if result.len() > MAX_REFERENCES {
            return Err(GodotTextInspectionError::TooManyReferences);
        }
    }

    result.sort_by(|a, b| a.target_path.cmp(&b.target_path));
    Ok(result)
}

fn parse_attributes(input: &str) -> std::collections::BTreeMap<String, String> {
    let bytes = input.as_bytes();
    let mut result = std::collections::BTreeMap::new();
    let mut cursor = 0;
    while cursor < bytes.len() {
        while cursor < bytes.len() && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] == b',') {
            cursor += 1;
        }
        let key_start = cursor;
        while cursor < bytes.len() && (bytes[cursor].is_ascii_alphanumeric() || bytes[cursor] == b'_') {
            cursor += 1;
        }
        if key_start == cursor {
            cursor += 1;
            continue;
        }
        let key = &input[key_start..cursor];
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() { cursor += 1; }
        if bytes.get(cursor) != Some(&b'=') {
            continue;
        }
        cursor += 1;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() { cursor += 1; }
        let Some(&quote) = bytes.get(cursor) else { break };
        if quote != b'"' && quote != b'\'' { continue; }
        cursor += 1;
        let mut value = String::new();
        let mut closed = false;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\\' if cursor + 1 < bytes.len() => {
                    cursor += 1;
                    value.push(bytes[cursor] as char);
                    cursor += 1;
                }
                byte if byte == quote => {
                    cursor += 1;
                    closed = true;
                    break;
                }
                byte if byte.is_ascii() => {
                    value.push(byte as char);
                    cursor += 1;
                }
                _ => {
                    let rest = &input[cursor..];
                    let Some(character) = rest.chars().next() else { break };
                    value.push(character);
                    cursor += character.len_utf8();
                }
            }
        }
        if closed {
            result.insert(key.to_string(), value);
        } else {
            break;
        }
    }
    result
}

fn normalize_project_path(value: &str) -> Option<String> {
    if value.is_empty() || value.starts_with('/') || value.starts_with('\\')
        || value.contains('\0') || value.contains(':')
    {
        return None;
    }
    let mut parts = Vec::new();
    for part in value.replace('\\', "/").split('/') {
        match part {
            "" | "." | ".." => return None,
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn resolve_project_uri(parent: &str, uri_path: &str) -> Option<String> {
    if uri_path.is_empty() || uri_path.starts_with('/') || uri_path.contains('\\')
        || uri_path.contains('\0') || uri_path.contains(':')
    {
        return None;
    }
    let mut parts = if parent.is_empty() { Vec::new() } else { parent.split('/').collect::<Vec<_>>() };
    for part in uri_path.split('/') {
        match part {
            "" | "." => continue,
            ".." => { parts.pop()?; }
            value => parts.push(value),
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_external_resources_from_scene_and_resource_files() {
        let scene = br#"[gd_scene load_steps=3 format=3]
[ext_resource type="Texture2D" path="res://Textures/albedo.png" id="1_tex"]
[ext_resource type="PackedScene" path="res://Actors/player.tscn" id="2_player"]
[ext_resource type="Script" path="res://scripts/player.gd" id="3_script"]
[node name="Root" type="Node2D"]
"#;
        let refs = inspect_godot_text_resource_references("Scenes/level.tscn", scene).unwrap();
        assert_eq!(refs.len(), 3);
        assert!(refs.iter().any(|r| r.target_path == "Textures/albedo.png"
            && r.resource_type.as_deref() == Some("Texture2D")
            && r.resource_id.as_deref() == Some("1_tex")));
        assert!(refs.iter().any(|r| r.target_path == "Actors/player.tscn"));
    }

    #[test]
    fn resolves_parent_relative_res_uris_without_leaving_project_root() {
        let text = br#"[ext_resource type="Script" path="res://../outside.gd" id="bad"]
[ext_resource type="Script" path="res://Scripts/player.gd" id="good"]
[ext_resource type="Script" path="user://runtime.gd" id="user"]
"#;
        let refs = inspect_godot_text_resource_references("Scenes/level.tscn", text).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].target_path, "Scripts/player.gd");
    }

    #[test]
    fn ignores_non_declaration_sections_and_deduplicates_paths() {
        let text = br#"[ext_resource type="Texture2D" path="res://a.png" id="1"]
[ext_resource type="Texture2D" path="res://a.png" id="2"]
[resource]
script = ExtResource("1")
"#;
        let refs = inspect_godot_text_resource_references("main.tres", text).unwrap();
        assert_eq!(refs.len(), 1);
    }

    #[test]
    fn rejects_invalid_source_and_utf8() {
        assert!(matches!(
            inspect_godot_text_resource_references("../main.tscn", b""),
            Err(GodotTextInspectionError::InvalidSourcePath)
        ));
        assert!(matches!(
            inspect_godot_text_resource_references("main.tscn", &[0xff]),
            Err(GodotTextInspectionError::InvalidUtf8)
        ));
    }
}
