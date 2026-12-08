//! Conservative normalization and reconciliation for Unreal usmap and JMAP schemas.
use crate::{
    UnrealJmapProperty, UnrealJmapPropertyType, UnrealJmapReport, UnrealJmapSchema,
    UnrealUsmapProperty, UnrealUsmapPropertyType, UnrealUsmapReport, UnrealUsmapSchema,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealNormalizedPropertyType {
    pub type_name: String,
    pub inner: Option<Box<UnrealNormalizedPropertyType>>,
    pub value: Option<Box<UnrealNormalizedPropertyType>>,
    pub referenced_name: Option<String>,
    pub meta_class: Option<String>,
}
impl From<&UnrealUsmapPropertyType> for UnrealNormalizedPropertyType {
    fn from(v: &UnrealUsmapPropertyType) -> Self {
        Self { type_name: v.type_name.clone(), inner: v.inner.as_deref().map(Into::into).map(Box::new),
            value: v.value.as_deref().map(Into::into).map(Box::new), referenced_name: v.referenced_name.clone(), meta_class: None }
    }
}
impl From<&UnrealJmapPropertyType> for UnrealNormalizedPropertyType {
    fn from(v: &UnrealJmapPropertyType) -> Self {
        Self { type_name: v.type_name.clone(), inner: v.inner.as_deref().map(Into::into).map(Box::new),
            value: v.value.as_deref().map(Into::into).map(Box::new), referenced_name: v.referenced_name.clone(), meta_class: v.meta_class.clone() }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealNormalizedProperty {
    pub name: String,
    pub schema_index: u32,
    pub array_index: u8,
    pub array_size: u8,
    pub offset: Option<i64>,
    pub property_type: UnrealNormalizedPropertyType,
    pub usmap_type_id: Option<u8>,
}
impl From<&UnrealUsmapProperty> for UnrealNormalizedProperty {
    fn from(v: &UnrealUsmapProperty) -> Self {
        Self { name: v.name.clone(), schema_index: u32::from(v.schema_index), array_index: v.array_index,
            array_size: v.array_size, offset: None, property_type: (&v.property_type).into(),
            usmap_type_id: Some(v.property_type.type_id) }
    }
}
impl From<&UnrealJmapProperty> for UnrealNormalizedProperty {
    fn from(v: &UnrealJmapProperty) -> Self {
        Self { name: v.name.clone(), schema_index: v.schema_index, array_index: v.array_index,
            array_size: v.array_size, offset: v.offset, property_type: (&v.property_type).into(),
            usmap_type_id: None }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealReconciledProperty {
    pub name: String,
    pub array_index: u8,
    pub usmap: Option<UnrealNormalizedProperty>,
    pub jmap: Option<UnrealNormalizedProperty>,
    pub type_agrees: Option<bool>,
    pub schema_index_agrees: Option<bool>,
    pub array_size_agrees: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealSchemaConflict {
    pub schema_name: String,
    pub property_name: Option<String>,
    pub array_index: Option<u8>,
    pub field: String,
    pub usmap_value: Option<String>,
    pub jmap_value: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealUnifiedSchema {
    pub name: String,
    pub object_type: Option<String>,
    pub super_type: Option<String>,
    pub usmap: Option<UnrealUsmapSchema>,
    pub jmap: Option<UnrealJmapSchema>,
    pub properties: Vec<UnrealReconciledProperty>,
    pub conflicts: Vec<UnrealSchemaConflict>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct UnrealSchemaReconciliation {
    pub schemas: Vec<UnrealUnifiedSchema>,
    pub ambiguous_schema_names: Vec<String>,
    pub unmatched_usmap: Vec<String>,
    pub unmatched_jmap: Vec<String>,
    pub conflicts: Vec<UnrealSchemaConflict>,
}

fn type_signature(v: &UnrealNormalizedPropertyType) -> String {
    fn append(v: &UnrealNormalizedPropertyType, out: &mut String) {
        out.push_str(&v.type_name);
        if let Some(name) = &v.referenced_name { out.push('<'); out.push_str(name); out.push('>'); }
        if let Some(name) = &v.meta_class { out.push('['); out.push_str(name); out.push(']'); }
        if let Some(inner) = &v.inner {
            out.push('('); append(inner, out);
            if let Some(value) = &v.value { out.push(','); append(value, out); }
            out.push(')');
        }
    }
    let mut out = String::new(); append(v, &mut out); out
}
fn reconcile_schema(us: Option<&UnrealUsmapSchema>, jm: Option<&UnrealJmapSchema>) -> UnrealUnifiedSchema {
    let name = us.map(|s| s.name.clone()).or_else(|| jm.map(|s| s.name.clone())).unwrap_or_default();
    let mut up = BTreeMap::new();
    let mut jp = BTreeMap::new();
    if let Some(s) = us { for p in &s.properties {
        let n = UnrealNormalizedProperty::from(p); up.insert((n.name.clone(), n.array_index), n);
    }}
    if let Some(s) = jm { for p in &s.properties {
        let n = UnrealNormalizedProperty::from(p); jp.insert((n.name.clone(), n.array_index), n);
    }}
    let keys: BTreeSet<_> = up.keys().chain(jp.keys()).cloned().collect();
    let mut properties = Vec::with_capacity(keys.len());
    let mut conflicts = Vec::new();
    for (property_name, array_index) in keys {
        let a = up.remove(&(property_name.clone(), array_index));
        let b = jp.remove(&(property_name.clone(), array_index));
        let type_agrees = a.as_ref().zip(b.as_ref()).map(|(x,y)| x.property_type == y.property_type);
        let schema_index_agrees = a.as_ref().zip(b.as_ref()).map(|(x,y)| x.schema_index == y.schema_index);
        let array_size_agrees = a.as_ref().zip(b.as_ref()).map(|(x,y)| x.array_size == y.array_size);
        for (field, agrees, av, bv) in [
            ("property_type", type_agrees, a.as_ref().map(|p| type_signature(&p.property_type)), b.as_ref().map(|p| type_signature(&p.property_type))),
            ("schema_index", schema_index_agrees, a.as_ref().map(|p| p.schema_index.to_string()), b.as_ref().map(|p| p.schema_index.to_string())),
            ("array_size", array_size_agrees, a.as_ref().map(|p| p.array_size.to_string()), b.as_ref().map(|p| p.array_size.to_string())),
        ] {
            if agrees == Some(false) {
                conflicts.push(UnrealSchemaConflict { schema_name: name.clone(), property_name: Some(property_name.clone()),
                    array_index: Some(array_index), field: field.into(), usmap_value: av, jmap_value: bv });
            }
        }
        properties.push(UnrealReconciledProperty { name: property_name, array_index, usmap: a, jmap: b,
            type_agrees, schema_index_agrees, array_size_agrees });
    }
    let up = us.and_then(|s| s.super_type.clone());
    let jp = jm.and_then(|s| s.super_type.clone());
    if us.is_some() && jm.is_some() && up != jp {
        conflicts.push(UnrealSchemaConflict { schema_name: name.clone(), property_name: None, array_index: None,
            field: "super_type".into(), usmap_value: up.clone(), jmap_value: jp.clone() });
    }
    UnrealUnifiedSchema { name, object_type: jm.map(|s| s.object_type.clone()), super_type: jp.or(up),
        usmap: us.cloned(), jmap: jm.cloned(), properties, conflicts }
}

/// Reconcile inspected binary usmap and per-object JMAP reports.
/// Exact identities only: module-qualified names are never reduced to short names.
/// Duplicate identities remain separate and are reported rather than merged arbitrarily.
pub fn reconcile_unreal_schemas(usmap: Option<&UnrealUsmapReport>, jmap_reports: &[UnrealJmapReport]) -> UnrealSchemaReconciliation {
    let mut um: BTreeMap<String, Vec<&UnrealUsmapSchema>> = BTreeMap::new();
    let mut jm: BTreeMap<String, Vec<&UnrealJmapSchema>> = BTreeMap::new();
    if let Some(report) = usmap { for s in &report.schemas { um.entry(s.name.clone()).or_default().push(s); } }
    for report in jmap_reports { for s in &report.schemas { jm.entry(s.name.clone()).or_default().push(s); } }
    let names: BTreeSet<_> = um.keys().chain(jm.keys()).cloned().collect();
    let mut out = UnrealSchemaReconciliation::default();
    for name in names {
        let a = um.get(&name).map(Vec::as_slice).unwrap_or_default();
        let b = jm.get(&name).map(Vec::as_slice).unwrap_or_default();
        if a.len() > 1 || b.len() > 1 {
            out.ambiguous_schema_names.push(name.clone());
            out.unmatched_usmap.extend(std::iter::repeat_n(name.clone(), a.len()));
            out.unmatched_jmap.extend(std::iter::repeat_n(name.clone(), b.len()));
            for s in a { out.schemas.push(reconcile_schema(Some(s), None)); }
            for s in b { out.schemas.push(reconcile_schema(None, Some(s))); }
            continue;
        }
        let us = a.first().copied(); let jm = b.first().copied();
        if us.is_some() && jm.is_none() { out.unmatched_usmap.push(name.clone()); }
        if jm.is_some() && us.is_none() { out.unmatched_jmap.push(name.clone()); }
        let schema = reconcile_schema(us, jm);
        out.conflicts.extend(schema.conflicts.iter().cloned());
        out.schemas.push(schema);
    }
    out.ambiguous_schema_names.sort(); out.unmatched_usmap.sort(); out.unmatched_jmap.sort();
    out.conflicts.sort_by(|a,b| (&a.schema_name,&a.property_name,&a.array_index,&a.field).cmp(&(&b.schema_name,&b.property_name,&b.array_index,&b.field)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{inspect_unreal_jmap_object, inspect_unreal_usmap};
    fn usmap_fixture() -> UnrealUsmapReport {
        let mut p = Vec::new(); p.extend_from_slice(&3_u32.to_le_bytes());
        for n in ["Actor","Health","IntProperty"] { p.push(n.len() as u8); p.extend_from_slice(n.as_bytes()); }
        p.extend_from_slice(&0_u32.to_le_bytes()); p.extend_from_slice(&1_u32.to_le_bytes());
        p.extend_from_slice(&0_i32.to_le_bytes()); p.extend_from_slice(&(-1_i32).to_le_bytes());
        p.extend_from_slice(&1_u16.to_le_bytes()); p.extend_from_slice(&1_u16.to_le_bytes());
        p.extend_from_slice(&0_u16.to_le_bytes()); p.push(1); p.extend_from_slice(&1_i32.to_le_bytes()); p.push(2);
        let mut b=Vec::new(); b.extend_from_slice(&0x30c4_u16.to_le_bytes()); b.push(0); b.push(0);
        b.extend_from_slice(&(p.len() as u32).to_le_bytes()); b.extend_from_slice(&(p.len() as u32).to_le_bytes()); b.extend(p);
        inspect_unreal_usmap(&b).unwrap()
    }
    #[test] fn exact_identity_reconciles_matching_schemas_and_properties() {
        let u=usmap_fixture();
        let j=inspect_unreal_jmap_object("Actor",br#"{"type":"Class","super_struct":null,"properties":[{"type":"IntProperty","name":"Health","array_dim":1,"offset":16}]}"#).unwrap();
        let r=reconcile_unreal_schemas(Some(&u),&[j]);
        assert_eq!(r.schemas.len(),1); assert_eq!(r.schemas[0].properties.len(),1);
        assert_eq!(r.schemas[0].properties[0].type_agrees,Some(true));
        assert_eq!(r.schemas[0].properties[0].schema_index_agrees,Some(true)); assert!(r.conflicts.is_empty());
    }
    #[test] fn module_qualified_names_are_not_guessed() {
        let u=usmap_fixture();
        let j=inspect_unreal_jmap_object("/Script/Game.Actor",br#"{"type":"Class","properties":[{"type":"IntProperty","name":"Health"}]}"#).unwrap();
        let r=reconcile_unreal_schemas(Some(&u),&[j]);
        assert_eq!(r.schemas.len(),2); assert_eq!(r.unmatched_usmap,vec!["Actor"]); assert_eq!(r.unmatched_jmap,vec!["/Script/Game.Actor"]);
    }
    #[test] fn duplicate_schema_identity_is_never_merged_arbitrarily() {
        let a=inspect_unreal_jmap_object("Actor",br#"{"type":"Class","properties":[]}"#).unwrap();
        let b=inspect_unreal_jmap_object("Actor",br#"{"type":"Class","properties":[]}"#).unwrap();
        let r=reconcile_unreal_schemas(None,&[a,b]); assert_eq!(r.ambiguous_schema_names,vec!["Actor"]);
        assert_eq!(r.schemas.len(),2); assert_eq!(r.unmatched_jmap.len(),2);
    }
    #[test] fn type_and_inheritance_disagreements_are_explicit() {
        let u=usmap_fixture();
        let j=inspect_unreal_jmap_object("Actor",br#"{"type":"Class","super_struct":"CoreUObject.Object","properties":[{"type":"FloatProperty","name":"Health"}]}"#).unwrap();
        let r=reconcile_unreal_schemas(Some(&u),&[j]);
        let fields:BTreeSet<_>=r.conflicts.iter().map(|c|c.field.as_str()).collect();
        assert!(fields.contains("property_type")); assert!(fields.contains("super_type"));
    }
}
