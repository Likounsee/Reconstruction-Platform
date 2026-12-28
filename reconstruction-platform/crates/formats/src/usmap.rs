//! Bounded structural reader for Unreal binary usmap mapping files.
use crate::FormatError;
use serde::{Deserialize, Serialize};

const MAGIC: u16 = 0x30c4;
const MAX_INPUT: usize = 256 * 1024 * 1024;
const MAX_COUNT: usize = 4_000_000;
const MAX_STRING: usize = 65_535;
const MAX_DEPTH: usize = 32;

fn invalid(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal usmap", reason: reason.into() }
}
struct Reader<'a> { b: &'a [u8], p: usize }
impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self { Self { b, p: 0 } }
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let e = self.p.checked_add(n).ok_or_else(|| invalid("offset overflow"))?;
        let v = self.b.get(self.p..e).ok_or_else(|| invalid("truncated mapping payload"))?;
        self.p = e; Ok(v)
    }
    fn u8(&mut self) -> Result<u8, FormatError> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> Result<u16, FormatError> { Ok(u16::from_le_bytes(self.take(2)?.try_into().map_err(|_| invalid("bad u16"))?)) }
    fn i16(&mut self) -> Result<i16, FormatError> { Ok(i16::from_le_bytes(self.take(2)?.try_into().map_err(|_| invalid("bad i16"))?)) }
    fn u32(&mut self) -> Result<u32, FormatError> { Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("bad u32"))?)) }
    fn i32(&mut self) -> Result<i32, FormatError> { Ok(i32::from_le_bytes(self.take(4)?.try_into().map_err(|_| invalid("bad i32"))?)) }
    fn i64(&mut self) -> Result<i64, FormatError> { Ok(i64::from_le_bytes(self.take(8)?.try_into().map_err(|_| invalid("bad i64"))?)) }
    fn string(&mut self, n: usize) -> Result<String, FormatError> {
        if n > MAX_STRING { return Err(invalid("string exceeds safety limit")); }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| invalid("invalid UTF-8 string"))
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealUsmapPropertyType {
    pub type_id: u8,
    pub type_name: String,
    pub inner: Option<Box<UnrealUsmapPropertyType>>,
    pub value: Option<Box<UnrealUsmapPropertyType>>,
    pub referenced_name: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealUsmapProperty {
    pub name: String,
    pub schema_index: u16,
    pub array_index: u8,
    pub array_size: u8,
    pub property_type: UnrealUsmapPropertyType,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealUsmapSchema {
    pub name: String,
    pub super_type: Option<String>,
    pub property_count: u16,
    pub serializable_property_count: u16,
    pub properties: Vec<UnrealUsmapProperty>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealUsmapEnum { pub name: String, pub values: Vec<(i64, String)> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnrealUsmapReport {
    pub version: u8,
    pub has_versioning: bool,
    pub file_version_ue4: Option<u32>,
    pub file_version_ue5: Option<u32>,
    pub custom_version_count: u32,
    pub net_cl: Option<u32>,
    pub compression_method: u8,
    pub names: Vec<String>,
    pub enums: Vec<UnrealUsmapEnum>,
    pub schemas: Vec<UnrealUsmapSchema>,
    pub extensions_skipped: Vec<String>,
    pub bytes_consumed: u32,
}
fn read_name(r: &mut Reader<'_>, names: &[String]) -> Result<String, FormatError> {
    let i = r.i32()?;
    if i < 0 { return Ok(String::new()); }
    names.get(i as usize).cloned().ok_or_else(|| invalid("name-map index out of range"))
}
fn read_type(r: &mut Reader<'_>, names: &[String], depth: usize) -> Result<UnrealUsmapPropertyType, FormatError> {
    if depth >= MAX_DEPTH { return Err(invalid("nested property type depth exceeds safety limit")); }
    let id = r.u8()?;
    let name = match id {
        0=>"ByteProperty",1=>"BoolProperty",2=>"IntProperty",3=>"FloatProperty",4=>"ObjectProperty",
        5=>"NameProperty",6=>"DelegateProperty",7=>"DoubleProperty",8=>"ArrayProperty",9=>"StructProperty",
        10=>"StrProperty",11=>"TextProperty",12=>"InterfaceProperty",13=>"MulticastDelegateProperty",
        14=>"WeakObjectProperty",15=>"LazyObjectProperty",16=>"AssetObjectProperty",17=>"SoftObjectProperty",
        18=>"UInt64Property",19=>"UInt32Property",20=>"UInt16Property",21=>"Int64Property",22=>"Int16Property",
        23=>"Int8Property",24=>"MapProperty",25=>"SetProperty",26=>"EnumProperty",27=>"FieldPathProperty",
        28=>"OptionalProperty",29=>"Utf8StrProperty",30=>"AnsiStrProperty",
        _=>return Err(invalid(format!("unknown property type id {id}"))),
    }.to_owned();
    let mut inner=None; let mut value=None; let mut referenced_name=None;
    match id {
        8|25|28 => inner=Some(Box::new(read_type(r,names,depth+1)?)),
        9 => referenced_name=Some(read_name(r,names)?),
        24 => { inner=Some(Box::new(read_type(r,names,depth+1)?)); value=Some(Box::new(read_type(r,names,depth+1)?)); },
        26 => { inner=Some(Box::new(read_type(r,names,depth+1)?)); referenced_name=Some(read_name(r,names)?); },
        _=>{}
    }
    Ok(UnrealUsmapPropertyType { type_id:id,type_name:name,inner,value,referenced_name })
}

/// Parse usmap versions 0–4. Supports no compression and Zstandard.
/// Unknown extension chunks are length-skipped and explicitly reported.
pub fn inspect_unreal_usmap(bytes: &[u8]) -> Result<UnrealUsmapReport, FormatError> {
    if bytes.len()>MAX_INPUT { return Err(invalid("input exceeds safety limit")); }
    let mut h=Reader::new(bytes);
    if h.u16()? != MAGIC { return Err(invalid("bad usmap magic")); }
    let version=h.u8()?;
    if version>4 { return Err(FormatError::UnsupportedVersion{format:"Unreal usmap",version:u32::from(version)}); }
    let mut has_versioning=false; let mut ue4=None; let mut ue5=None; let mut custom_count=0_u32; let mut net_cl=None;
    if version>=1 {
        has_versioning=h.i32()?>0;
        if has_versioning {
            ue4=Some(h.u32()?); ue5=Some(h.u32()?); custom_count=h.u32()?;
            if custom_count>65_536 { return Err(invalid("custom version count exceeds safety limit")); }
            h.take((custom_count as usize).checked_mul(20).ok_or_else(||invalid("custom version size overflow"))?)?;
            net_cl=Some(h.u32()?);
        }
    }
    let compression=h.u8()?; let compressed_size=h.u32()? as usize; let unpacked_size=h.u32()? as usize;
    if compressed_size>MAX_INPUT || unpacked_size>MAX_INPUT { return Err(invalid("payload exceeds safety limit")); }
    let compressed=h.take(compressed_size)?;
    let payload=match compression {
        0=>{ if compressed_size!=unpacked_size { return Err(invalid("uncompressed payload sizes differ")); } compressed.to_vec() },
        3=>zstd::bulk::decompress(compressed,unpacked_size).map_err(|_|invalid("Zstandard decompression failed"))?,
        other=>return Err(FormatError::UnsupportedVersion{format:"Unreal usmap compression",version:u32::from(other)}),
    };
    if payload.len()!=unpacked_size { return Err(invalid("decompressed payload size mismatch")); }
    let mut r=Reader::new(&payload);
    let name_count=r.u32()? as usize;
    if name_count>MAX_COUNT { return Err(invalid("name count exceeds safety limit")); }
    let mut names=Vec::with_capacity(name_count);
    for _ in 0..name_count {
        let len=if version>=2 { usize::try_from(r.i16()?).map_err(|_|invalid("negative name length"))? } else { usize::from(r.u8()?) };
        names.push(r.string(len)?);
    }
    let enum_count=r.u32()? as usize;
    if enum_count>1_000_000 { return Err(invalid("enum count exceeds safety limit")); }
    let mut enums=Vec::with_capacity(enum_count);
    for _ in 0..enum_count {
        let name=read_name(&mut r,&names)?;
        let n=if version>=3 { usize::try_from(r.i16()?).map_err(|_|invalid("negative enum count"))? } else { usize::from(r.u8()?) };
        if n>65_535 { return Err(invalid("enum entries exceed safety limit")); }
        let mut values=Vec::with_capacity(n);
        for ordinal in 0..n {
            let (v,label)=if version>=4 {(r.i64()?,read_name(&mut r,&names)?)} else {(ordinal as i64,read_name(&mut r,&names)?)};
            values.push((v,label));
        }
        enums.push(UnrealUsmapEnum{name,values});
    }
    let schema_count=r.u32()? as usize;
    if schema_count>1_000_000 { return Err(invalid("schema count exceeds safety limit")); }
    let mut schemas=Vec::with_capacity(schema_count); let mut total=0_usize;
    for _ in 0..schema_count {
        let name=read_name(&mut r,&names)?; let parent=read_name(&mut r,&names)?;
        let property_count=r.u16()?; let serializable=r.u16()?; let n=usize::from(serializable);
        total=total.checked_add(n).ok_or_else(||invalid("property count overflow"))?;
        if total>MAX_COUNT { return Err(invalid("total properties exceed safety limit")); }
        let mut properties=Vec::with_capacity(n);
        for _ in 0..n {
            let index=r.u16()?; let array_size=r.u8()?;
            if array_size==0 { return Err(invalid("zero-sized schema property array")); }
            let prop_name=read_name(&mut r,&names)?; let ty=read_type(&mut r,&names,0)?;
            for array_index in 0..array_size {
                properties.push(UnrealUsmapProperty {
                    name:prop_name.clone(),
                    schema_index:index.checked_add(u16::from(array_index)).ok_or_else(||invalid("expanded schema index overflow"))?,
                    array_index,array_size,property_type:ty.clone()
                });
            }
        }
        schemas.push(UnrealUsmapSchema{name,super_type:if parent.is_empty(){None}else{Some(parent)},property_count,serializable_property_count:serializable,properties});
    }
    let mut extensions_skipped=Vec::new();
    if r.p<payload.len() {
        let marker=r.u32()?;
        if marker==0x54584543 {
            let layout=r.u8()?;
            if layout!=0 { return Err(FormatError::UnsupportedVersion{format:"usmap extension layout",version:u32::from(layout)}); }
            let count=r.u32()? as usize;
            if count>65_536 { return Err(invalid("extension count exceeds safety limit")); }
            for _ in 0..count { let id=r.string(4)?; let len=r.u32()? as usize; r.take(len)?; extensions_skipped.push(id); }
        } else if marker==1 { extensions_skipped.push("MODL".into()); r.p=payload.len(); }
        else { return Err(invalid("unrecognized trailing bytes after schema tables")); }
    }
    if r.p!=payload.len() { return Err(invalid("unconsumed mapping payload bytes")); }
    Ok(UnrealUsmapReport{version,has_versioning,file_version_ue4:ue4,file_version_ue5:ue5,custom_version_count:custom_count,net_cl,compression_method:compression,names,enums,schemas,extensions_skipped,bytes_consumed:u32::try_from(h.p).map_err(|_|invalid("file size exceeds u32"))?})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn i32v(b:&mut Vec<u8>,v:i32){b.extend_from_slice(&v.to_le_bytes());}
    fn u16v(b:&mut Vec<u8>,v:u16){b.extend_from_slice(&v.to_le_bytes());}
    fn u32v(b:&mut Vec<u8>,v:u32){b.extend_from_slice(&v.to_le_bytes());}
    fn fixture()->Vec<u8>{
        let mut p=Vec::new(); u32v(&mut p,4);
        for s in ["Actor","UObject","Health","Inventory"]{p.push(s.len() as u8);p.extend_from_slice(s.as_bytes());}
        u32v(&mut p,1);i32v(&mut p,0);p.push(2);i32v(&mut p,2);i32v(&mut p,3);
        u32v(&mut p,1);i32v(&mut p,0);i32v(&mut p,1);u16v(&mut p,2);u16v(&mut p,2);
        u16v(&mut p,0);p.push(1);i32v(&mut p,2);p.push(2);
        u16v(&mut p,1);p.push(1);i32v(&mut p,3);p.push(8);p.push(2);
        let mut b=Vec::new();u16v(&mut b,MAGIC);b.push(0);b.push(0);u32v(&mut b,p.len() as u32);u32v(&mut b,p.len() as u32);b.extend(p);b
    }
    #[test] fn parses_names_enums_schemas_and_nested_property_types(){
        let r=inspect_unreal_usmap(&fixture()).unwrap();
        assert_eq!(r.names[0],"Actor");assert_eq!(r.enums[0].values,vec![(0,"Health".into()),(1,"Inventory".into())]);
        assert_eq!(r.schemas[0].super_type.as_deref(),Some("UObject"));
        assert_eq!(r.schemas[0].properties[1].property_type.type_name,"ArrayProperty");
        assert_eq!(r.schemas[0].properties[1].property_type.inner.as_ref().unwrap().type_name,"IntProperty");
    }
    #[test] fn rejects_invalid_magic_truncation_and_unknown_name_indices(){
        let mut b=fixture();b[0]=0;assert!(inspect_unreal_usmap(&b).is_err());
        assert!(inspect_unreal_usmap(&fixture()[..12]).is_err());
        let mut b=fixture();let pos=b.windows(4).position(|w|w==0_i32.to_le_bytes()).unwrap();b[pos..pos+4].copy_from_slice(&i32::MAX.to_le_bytes());
        assert!(inspect_unreal_usmap(&b).is_err());
    }
}
