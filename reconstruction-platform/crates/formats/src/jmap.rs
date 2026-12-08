//! Bounded structural reader for Unreal JSON JMAP schema objects.
use crate::FormatError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_SCHEMAS: usize = 1_000_000;
const MAX_PROPERTIES: usize = 4_000_000;
const MAX_DEPTH: usize = 32;
const MAX_STRING: usize = 65_535;

fn invalid(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal jmap", reason: reason.into() }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealJmapPropertyType {
    pub type_name: String,
    pub inner: Option<Box<UnrealJmapPropertyType>>,
    pub value: Option<Box<UnrealJmapPropertyType>>,
    pub referenced_name: Option<String>,
    pub meta_class: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealJmapProperty {
    pub name: String,
    pub schema_index: u32,
    pub array_index: u8,
    pub array_size: u8,
    pub offset: Option<i64>,
    pub property_type: UnrealJmapPropertyType,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealJmapSchema {
    pub name: String,
    pub object_type: String,
    pub super_type: Option<String>,
    pub properties: Vec<UnrealJmapProperty>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealJmapEnum {
    pub name: String,
    pub values: Vec<(i64, String)>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealJmapReport {
    pub schemas: Vec<UnrealJmapSchema>,
    pub enums: Vec<UnrealJmapEnum>,
    pub ignored_object_types: Vec<String>,
    pub unsupported_property_types: Vec<String>,
    pub bytes_consumed: u32,
}
fn string_field<'a>(v: &'a Value, key: &str) -> Result<&'a str, FormatError> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| invalid(format!("missing or invalid string field '{key}'")))
}
fn optional_string(v: &Value, key: &str) -> Result<Option<String>, FormatError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= MAX_STRING => Ok(Some(s.clone())),
        Some(_) => Err(invalid(format!("invalid string field '{key}'"))),
    }
}
fn parse_property_type(v: &Value, depth: usize, unsupported: &mut Vec<String>) -> Result<UnrealJmapPropertyType, FormatError> {
    if depth >= MAX_DEPTH { return Err(invalid("nested property type depth exceeds safety limit")); }
    let ty=string_field(v,"type")?;
    if ty.len()>64 { return Err(invalid("property type name exceeds safety limit")); }
    let mut inner=None; let mut value=None; let mut referenced_name=None; let mut meta_class=None;
    match ty {
        "ArrayProperty" | "SetProperty" | "OptionalProperty" => {
            let field=if ty=="SetProperty"{"key_prop"}else{"inner"};
            inner=Some(Box::new(parse_property_type(v.get(field).ok_or_else(||invalid(format!("missing '{field}' property type")))?,depth+1,unsupported)?));
        }
        "MapProperty" => {
            inner=Some(Box::new(parse_property_type(v.get("key_prop").ok_or_else(||invalid("missing map key_prop"))?,depth+1,unsupported)?));
            value=Some(Box::new(parse_property_type(v.get("value_prop").ok_or_else(||invalid("missing map value_prop"))?,depth+1,unsupported)?));
        }
        "StructProperty" => referenced_name=optional_string(v,"struct")?,
        "EnumProperty" => {
            inner=Some(Box::new(parse_property_type(v.get("container").ok_or_else(||invalid("missing enum container type"))?,depth+1,unsupported)?));
            referenced_name=optional_string(v,"enum")?;
        }
        "ByteProperty" => referenced_name=optional_string(v,"enum")?,
        "ObjectProperty"|"ClassProperty"|"AssetObjectProperty"|"WeakObjectProperty"|"SoftObjectProperty"|
        "SoftClassProperty"|"LazyObjectProperty"|"InterfaceProperty" => {
            let key=if ty=="InterfaceProperty"{"interface_class"}else{"property_class"};
            referenced_name=optional_string(v,key)?;
            if ty=="ClassProperty" || ty=="SoftClassProperty" { meta_class=optional_string(v,"meta_class")?; }
        }
        "BoolProperty"|"IntProperty"|"FloatProperty"|"NameProperty"|"DelegateProperty"|"MulticastDelegateProperty"|"MulticastInlineDelegateProperty"|"MulticastSparseDelegateProperty"|
        "DoubleProperty"|"StrProperty"|"TextProperty"|
        "UInt64Property"|"UInt32Property"|"UInt16Property"|"Int64Property"|
        "Int16Property"|"Int8Property"|"FieldPathProperty"|"Utf8StrProperty"|"FUtf8StrProperty"|"AnsiStrProperty" => {}
        _=>unsupported.push(ty.to_owned()),
    }
    Ok(UnrealJmapPropertyType{type_name:ty.to_owned(),inner,value,referenced_name,meta_class})
}

/// Inspect one JMAP JSON object (Class, ScriptStruct, Function or Enum).
/// This does not resolve cross-object inheritance or decode serialized values.
pub fn inspect_unreal_jmap_object(object_name: &str, bytes: &[u8]) -> Result<UnrealJmapReport, FormatError> {
    if bytes.len()>MAX_BYTES { return Err(invalid("JSON object exceeds input-size limit")); }
    let root:Value=serde_json::from_slice(bytes).map_err(|_|invalid("invalid JMAP JSON"))?;
    let object_type=string_field(&root,"type")?;
    if object_name.is_empty() || object_name.len()>MAX_STRING { return Err(invalid("invalid external JMAP object name")); }
    let name=object_name;
    let mut report=UnrealJmapReport{schemas:Vec::new(),enums:Vec::new(),ignored_object_types:Vec::new(),unsupported_property_types:Vec::new(),bytes_consumed:u32::try_from(bytes.len()).map_err(|_|invalid("input size exceeds u32"))?};
    match object_type {
        "Class"|"ScriptStruct"|"Function" => {
            let raw=root.get("properties").and_then(Value::as_array).ok_or_else(||invalid("schema object has no properties array"))?;
            if raw.len()>MAX_PROPERTIES { return Err(invalid("property count exceeds safety limit")); }
            let mut props=Vec::new(); let mut next_index=0_u32;
            for p in raw {
                let prop_name=string_field(p,"name")?;
                if prop_name.is_empty() || prop_name.len()>MAX_STRING { return Err(invalid("invalid property name")); }
                let array_dim=match p.get("array_dim") {
                    None => 1,
                    Some(v) => v.as_u64().ok_or_else(||invalid("array_dim is not an unsigned integer"))?,
                };
                if array_dim==0 || array_dim>u8::MAX as u64 { return Err(invalid("array_dim is outside the supported range 1..=255")); }
                let offset=match p.get("offset") {
                    None|Some(Value::Null)=>None,
                    Some(v)=>Some(v.as_i64().ok_or_else(||invalid("property offset is not a signed integer"))?),
                };
                let property_type=parse_property_type(p,0,&mut report.unsupported_property_types)?;
                for array_index in 0..array_dim as u8 {
                    props.push(UnrealJmapProperty{
                        name:prop_name.to_owned(),schema_index:next_index+u32::from(array_index),
                        array_index,array_size:array_dim as u8,offset,property_type:property_type.clone()
                    });
                }
                next_index=next_index.checked_add(array_dim as u32).ok_or_else(||invalid("schema index overflow"))?;
                if props.len()>MAX_PROPERTIES { return Err(invalid("expanded schema property count exceeds safety limit")); }
            }
            report.schemas.push(UnrealJmapSchema{name:name.to_owned(),object_type:object_type.to_owned(),super_type:optional_string(&root,"super_struct")?,properties:props});
        }
        "Enum" => {
            let names=root.get("names").and_then(Value::as_array).ok_or_else(||invalid("enum object has no names array"))?;
            if names.len()>MAX_PROPERTIES { return Err(invalid("enum entry count exceeds safety limit")); }
            let mut values=Vec::with_capacity(names.len());
            for entry in names {
                let pair=entry.as_array().filter(|pair|pair.len()==2).ok_or_else(||invalid("enum name entry is not a two-item pair"))?;
                let label=pair[0].as_str().ok_or_else(||invalid("enum label is not a string"))?;
                let ordinal=pair[1].as_i64().ok_or_else(||invalid("enum ordinal is not a signed integer"))?;
                values.push((ordinal,label.to_owned()));
            }
            values.sort_by_key(|(ordinal,_)|*ordinal);
            report.enums.push(UnrealJmapEnum{name:name.to_owned(),values});
        }
        other=>report.ignored_object_types.push(other.to_owned()),
    }
    report.unsupported_property_types.sort();
    report.unsupported_property_types.dedup();
    Ok(report)
}

/// Inspect a complete JMAP document and parse every object in its objects dictionary.
/// Object names come from dictionary keys; no root-level object name is assumed.
pub fn inspect_unreal_jmap(bytes: &[u8]) -> Result<UnrealJmapReport, FormatError> {
    if bytes.len()>MAX_BYTES { return Err(invalid("JMAP document exceeds input-size limit")); }
    let root:Value=serde_json::from_slice(bytes).map_err(|_|invalid("invalid JMAP document JSON"))?;
    let objects=root.get("objects").and_then(Value::as_object).ok_or_else(||invalid("JMAP document has no objects dictionary"))?;
    if objects.len()>MAX_PROPERTIES { return Err(invalid("JMAP object count exceeds safety limit")); }
    let mut combined=UnrealJmapReport { schemas:Vec::new(), enums:Vec::new(), ignored_object_types:Vec::new(), unsupported_property_types:Vec::new(), bytes_consumed:u32::try_from(bytes.len()).map_err(|_|invalid("input size exceeds u32"))? };
    for (name, object) in objects {
        let encoded=serde_json::to_vec(object).map_err(|_|invalid("failed to encode JMAP object view"))?;
        let report=inspect_unreal_jmap_object(name,&encoded)?;
        if combined.schemas.len().saturating_add(report.schemas.len()) > MAX_SCHEMAS { return Err(invalid("total schema count exceeds safety limit")); }
        combined.schemas.extend(report.schemas);
        combined.enums.extend(report.enums);
        combined.ignored_object_types.extend(report.ignored_object_types);
        combined.unsupported_property_types.extend(report.unsupported_property_types);
    }
    combined.ignored_object_types.sort(); combined.ignored_object_types.dedup();
    combined.unsupported_property_types.sort(); combined.unsupported_property_types.dedup();
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn parses_jmap_schema_and_expands_array_dimensions(){
        let json=br#"{"type":"Class","name":"Actor","super_struct":"CoreUObject.Object","properties":[{"type":"IntProperty","name":"Health","offset":16,"array_dim":1},{"type":"ArrayProperty","name":"Inventory","offset":24,"array_dim":2,"inner":{"type":"StructProperty","struct":"Game.Item"}}]}"#;
        let r=inspect_unreal_jmap_object("Actor",json).unwrap();
        assert_eq!(r.schemas[0].super_type.as_deref(),Some("CoreUObject.Object"));
        assert_eq!(r.schemas[0].properties.len(),3);
        assert_eq!(r.schemas[0].properties[1].schema_index,1);
        assert_eq!(r.schemas[0].properties[2].array_index,1);
        assert_eq!(r.schemas[0].properties[1].property_type.inner.as_ref().unwrap().referenced_name.as_deref(),Some("Game.Item"));
    }
    #[test] fn inspects_full_jmap_document_using_object_dictionary_keys(){
        let bytes=br#"{"metadata":{},"image_base_address":"0x1000","objects":{"/Script/Game.Actor":{"type":"Class","super_struct":"/Script/CoreUObject.Object","properties":[{"type":"ClassProperty","name":"WidgetClass","property_class":"/Script/CoreUObject.Class","meta_class":"/Script/UMG.Widget"}]},"/Script/Game.SomePackage":{"type":"Package"}}}"#;
        let report=inspect_unreal_jmap(bytes).unwrap();
        assert_eq!(report.schemas[0].name,"/Script/Game.Actor");
        assert_eq!(report.schemas[0].properties[0].property_type.meta_class.as_deref(),Some("/Script/UMG.Widget"));
        assert_eq!(report.ignored_object_types,vec!["Package"]);
    }
    #[test] fn preserves_unknown_leaf_types_as_explicit_unsupported_types(){
        let report=inspect_unreal_jmap_object("X",br#"{"type":"Class","properties":[{"type":"FutureProperty","name":"P"}]}"#).unwrap();
        assert_eq!(report.unsupported_property_types,vec!["FutureProperty"]);
        assert_eq!(report.schemas[0].properties[0].property_type.type_name,"FutureProperty");
    }
    #[test] fn parses_enum_values_in_numeric_order(){
        let r=inspect_unreal_jmap_object("X",br#"{"type":"Enum","names":[["Ready",2],["None",-1],["Start",0]]}"#).unwrap();
        assert_eq!(r.enums[0].values,vec![(-1,"None".into()),(0,"Start".into()),(2,"Ready".into())]);
    }
    #[test] fn rejects_missing_types_bad_dimensions_and_deep_nesting(){
        assert!(inspect_unreal_jmap_object("X",br#"{"type":"Class","name":"X","properties":[{"name":"P"}]}"#).is_err());
        assert!(inspect_unreal_jmap_object("X",br#"{"type":"Class","name":"X","properties":[{"type":"IntProperty","name":"P","array_dim":0}]}"#).is_err());
        let mut nested=String::from(r#"{"type":"Class","name":"X","properties":[{"type":"ArrayProperty","name":"P","inner":"#);
        for _ in 0..40 { nested.push_str(r#"{"type":"ArrayProperty","inner":"#); }
        nested.push_str(r#"{"type":"IntProperty"}"#);
        for _ in 0..41 { nested.push('}'); }
        nested.push_str("]}");
        assert!(inspect_unreal_jmap_object("X",nested.as_bytes()).is_err());
    }
}
