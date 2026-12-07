//! Bounded structural inspection of Unreal Engine IoStore TOC files.
//! This module never decrypts containers or executes packaged data.
use crate::FormatError;
use serde::{Deserialize, Serialize};
use std::{fs, path::{Path, PathBuf}};

const MAGIC: &[u8; 16] = b"-==--==--==--==-";
const HEADER_SIZE: usize = 144;
const MAX_TOC_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CHUNKS: u32 = 1_000_000;
const MAX_BLOCKS: u32 = 4_000_000;
const MAX_METHODS: u32 = 255;
const MAX_METHOD_NAME_BYTES: u32 = 256;
const MAX_DIRECTORY_INDEX_BYTES: u32 = 64 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u32 = 4096;
const MAX_HASH_SEEDS: u32 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreChunkId { pub id: u64, pub index: u16, pub chunk_type: u8 }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreChunkLocation { pub offset: u64, pub length: u64, pub first_block: Option<u32>, pub block_count: u32 }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreCompressionBlock {
    pub offset: u64, pub compressed_size: u32, pub uncompressed_size: u32,
    pub compression_method_index: u8, pub compression_method: Option<String>,
    pub partition_index: u32, pub partition_offset: u64, pub data_range_valid: Option<bool>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStorePartition { pub index: u32, pub path: PathBuf, pub exists: bool, pub actual_size: Option<u64> }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreTocReport {
    pub version: u8, pub header_size: u32, pub chunk_count: u32, pub compression_block_count: u32,
    pub compression_block_entry_size: u32, pub compression_block_size: u32, pub container_id: u64,
    pub encryption_key_guid: String, pub container_flags: u8, pub encrypted: bool, pub signed: bool,
    pub indexed: bool, pub on_demand: bool, pub partition_count: u32, pub partition_size: u64,
    pub compression_methods: Vec<String>, pub chunks: Vec<IoStoreChunkId>,
    pub chunk_locations: Vec<IoStoreChunkLocation>, pub compression_blocks: Vec<IoStoreCompressionBlock>,
    pub directory_index_size: u32, pub chunk_metadata_present: bool,
    pub chunk_metadata_record_size: Option<u32>, pub on_demand_metadata_present: bool,
    pub ucas_partitions: Vec<IoStorePartition>, pub warnings: Vec<String>, pub trailing_bytes: u64,
}
fn invalid(reason: impl Into<String>) -> FormatError {
    FormatError::InvalidHeader { format: "Unreal IoStore TOC", reason: reason.into() }
}
struct Cursor<'a> { bytes: &'a [u8], pos: usize }
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self { Self { bytes, pos: 0 } }
    fn take(&mut self, n: usize) -> Result<&'a [u8], FormatError> {
        let end = self.pos.checked_add(n).ok_or_else(|| invalid("section offset overflow"))?;
        let out = self.bytes.get(self.pos..end).ok_or_else(|| invalid("truncated TOC section"))?;
        self.pos = end; Ok(out)
    }
    fn u8(&mut self) -> Result<u8, FormatError> { Ok(self.take(1)?[0]) }
    fn u16_le(&mut self) -> Result<u16, FormatError> { Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap())) }
    fn u16_be(&mut self) -> Result<u16, FormatError> { Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap())) }
    fn u32_le(&mut self) -> Result<u32, FormatError> { Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64_le(&mut self) -> Result<u64, FormatError> { Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())) }
    fn u40_be(&mut self) -> Result<u64, FormatError> {
        let b=self.take(5)?; Ok(u64::from_be_bytes([0,0,0,b[0],b[1],b[2],b[3],b[4]]))
    }
    fn u40_le(&mut self) -> Result<u64, FormatError> {
        let b=self.take(5)?; Ok(u64::from_le_bytes([b[0],b[1],b[2],b[3],b[4],0,0,0]))
    }
    fn u24_le(&mut self) -> Result<u32, FormatError> {
        let b=self.take(3)?; Ok(u32::from(b[0]) | (u32::from(b[1])<<8) | (u32::from(b[2])<<16))
    }
    fn remaining(&self) -> usize { self.bytes.len()-self.pos }
}
fn checked_count_bytes(count:u32,width:usize,cap:u32,label:&str)->Result<usize,FormatError>{
    if count>cap{return Err(invalid(format!("{label} count {count} exceeds limit {cap}")));}
    (count as usize).checked_mul(width).ok_or_else(||invalid(format!("{label} byte size overflows")))
}
fn partition_path(toc_path:&Path,index:u32)->PathBuf{
    if index==0{return toc_path.with_extension("ucas");}
    let stem=toc_path.file_stem().unwrap_or_default().to_string_lossy();
    toc_path.with_file_name(format!("{stem}_s{index}.ucas"))
}

/// Inspect a .utoc and validate its chunk/block map against matching .ucas partitions.
/// Supports TOC versions 1–9. Newer encryption-layout variants are rejected explicitly.
pub fn inspect_unreal_iostore_toc(path:impl AsRef<Path>)->Result<IoStoreTocReport,FormatError>{
    let path=path.as_ref();
    let metadata=fs::metadata(path).map_err(|e|crate::io_error(path,e))?;
    if metadata.len()<HEADER_SIZE as u64||metadata.len()>MAX_TOC_BYTES{
        return Err(invalid(format!("TOC size {} is outside the supported range",metadata.len())));
    }
    let bytes=fs::read(path).map_err(|e|crate::io_error(path,e))?;
    let mut c=Cursor::new(&bytes);
    if c.take(16)?!=MAGIC{return Err(FormatError::UnknownFormat);}
    let version=c.u8()?; let _reserved0=c.u8()?; let _reserved1=c.u16_le()?;
    if !(1..=9).contains(&version){return Err(FormatError::UnsupportedVersion{format:"Unreal IoStore TOC",version:u32::from(version)});}
    let header_size=c.u32_le()?; let chunk_count=c.u32_le()?; let block_count=c.u32_le()?;
    let block_entry_size=c.u32_le()?; let method_count=c.u32_le()?; let method_name_len=c.u32_le()?;
    let block_size=c.u32_le()?; let directory_size=c.u32_le()?; let partition_count_raw=c.u32_le()?;
    let container_id=c.u64_le()?; let guid=c.take(16)?.to_vec(); let flags=c.u8()?;
    let _encryption_method=c.u8()?; let _reserved4=c.u16_le()?; let perfect_hash_count=c.u32_le()?;
    let partition_size_raw=c.u64_le()?; let overflow_count=c.u32_le()?; let _reserved7=c.u32_le()?; let _reserved8=c.take(40)?;
    if header_size as usize!=HEADER_SIZE{return Err(invalid(format!("header size is {header_size}, expected 144")));}
    if block_entry_size!=12{return Err(invalid(format!("compressed block entry size is {block_entry_size}, expected 12")));}
    if chunk_count>MAX_CHUNKS{return Err(invalid("chunk count exceeds limit"));}
    if block_count>MAX_BLOCKS{return Err(invalid("compression block count exceeds limit"));}
    if method_count>MAX_METHODS||method_name_len==0||method_name_len>MAX_METHOD_NAME_BYTES{return Err(invalid("compression method table dimensions are invalid"));}
    if block_size==0{return Err(invalid("compression block size is zero"));}
    if directory_size>MAX_DIRECTORY_INDEX_BYTES{return Err(invalid("directory index exceeds 64 MiB limit"));}
    if perfect_hash_count>MAX_HASH_SEEDS||overflow_count>MAX_CHUNKS{return Err(invalid("perfect-hash metadata count exceeds limits"));}
    let indexed=flags&8!=0; let encrypted=flags&2!=0; let signed=flags&4!=0; let on_demand=flags&16!=0;
    if indexed&&(version<2||directory_size==0){return Err(invalid("Indexed flag requires TOC v2+ and a non-empty directory index"));}
    if !indexed&&directory_size!=0{return Err(invalid("directory index size is non-zero without Indexed flag"));}
    let partition_count=if version>=3{partition_count_raw}else{1};
    let partition_size=if version>=3{partition_size_raw}else{u64::MAX};
    if partition_count==0{return Err(invalid("partition count is zero"));}
    if version>=3&&partition_size==0{return Err(invalid("partition size is zero"));}

    let mut chunks=Vec::with_capacity(chunk_count as usize);
    for _ in 0..chunk_count{
        let id=c.u64_le()?; let index=c.u16_be()?; let _padding=c.u8()?; let chunk_type=c.u8()?;
        chunks.push(IoStoreChunkId{id,index,chunk_type});
    }
    let mut locations_raw=Vec::with_capacity(chunk_count as usize);
    for _ in 0..chunk_count{locations_raw.push((c.u40_be()?,c.u40_be()?));}
    if version>=4{c.take(checked_count_bytes(perfect_hash_count,4,MAX_HASH_SEEDS,"perfect-hash seed")?)?;}
    else if perfect_hash_count!=0{return Err(invalid("perfect-hash seeds are present before TOC v4"));}
    if version>=5{c.take(checked_count_bytes(overflow_count,4,MAX_CHUNKS,"perfect-hash overflow")?)?;}
    else if overflow_count!=0{return Err(invalid("perfect-hash overflow entries are present before TOC v5"));}

    let mut blocks_raw=Vec::with_capacity(block_count as usize);
    for _ in 0..block_count{
        let offset=c.u40_le()?; let compressed_size=c.u24_le()?; let uncompressed_size=c.u24_le()?; let method_index=c.u8()?;
        if compressed_size==0||uncompressed_size==0||uncompressed_size>block_size{return Err(invalid("compression block has zero size or exceeds declared block size"));}
        if u32::from(method_index)>method_count{return Err(invalid(format!("compression method index {method_index} exceeds method table")));}
        blocks_raw.push((offset,compressed_size,uncompressed_size,method_index));
    }
    let mut methods=Vec::with_capacity(method_count as usize);
    for _ in 0..method_count{
        let raw=c.take(method_name_len as usize)?; let end=raw.iter().position(|b|*b==0).unwrap_or(raw.len());
        methods.push(std::str::from_utf8(&raw[..end]).map_err(|_|invalid("compression method name is not UTF-8"))?.to_owned());
    }
    if signed{
        let hash_size=c.u32_le()?;
        if hash_size==0||hash_size>MAX_SIGNATURE_BYTES{return Err(invalid("signature hash size is outside supported bounds"));}
        let size=(hash_size as usize).checked_mul(2).and_then(|n|n.checked_add((block_count as usize).checked_mul(20)?))
            .ok_or_else(||invalid("signature section size overflows"))?;
        c.take(size)?;
    }
    if indexed{c.take(directory_size as usize)?;}
    let metadata_record_size=if version>=8{24_usize}else{33_usize};
    let on_demand_bytes=if version==6&&on_demand{
        (chunk_count as usize).checked_add(block_count as usize).and_then(|n|n.checked_mul(20))
            .ok_or_else(||invalid("OnDemand metadata size overflows"))?
    }else{0};
    let metadata_bytes=(chunk_count as usize).checked_mul(metadata_record_size).ok_or_else(||invalid("chunk metadata size overflows"))?;
    let metadata_present=if c.remaining()==metadata_bytes+on_demand_bytes{c.take(metadata_bytes)?;true}
        else if c.remaining()==on_demand_bytes{false}
        else{return Err(invalid(format!("unexpected trailing section size: {} bytes",c.remaining())));};
    if on_demand_bytes>0{c.take(on_demand_bytes)?;}
    let trailing_bytes=c.remaining() as u64;

    let ucas_partitions:Vec<_>=(0..partition_count).map(|index|{
        let p=partition_path(path,index); let size=fs::metadata(&p).ok().map(|m|m.len());
        IoStorePartition{index,path:p,exists:size.is_some(),actual_size:size}
    }).collect();
    let mut warnings=Vec::new();
    if encrypted{warnings.push("Container is encrypted; payload decryption is not attempted".into());}
    if signed{warnings.push("Container signatures are present; signature verification is not implemented".into());}
    if indexed{warnings.push("Directory index is bounded and skipped; filename tree decoding is not implemented".into());}
    if !metadata_present{warnings.push("Per-chunk metadata records are absent".into());}
    if ucas_partitions.iter().any(|p|!p.exists){warnings.push("One or more matching UCAS partitions are missing".into());}

    let mut blocks=Vec::with_capacity(block_count as usize);
    for (offset,compressed_size,uncompressed_size,method_index) in blocks_raw{
        let partition_index=if partition_size==u64::MAX{0}else{u32::try_from(offset/partition_size).map_err(|_|invalid("partition index overflows"))?};
        let partition_offset=if partition_size==u64::MAX{offset}else{offset%partition_size};
        if partition_index>=partition_count{return Err(invalid("compression block references a partition outside PartitionCount"));}
        let data_range_valid=ucas_partitions.get(partition_index as usize).and_then(|p|p.actual_size)
            .map(|size|partition_offset.checked_add(u64::from(compressed_size)).is_some_and(|end|end<=size));
        if data_range_valid==Some(false){return Err(invalid("compression block extends beyond its UCAS partition"));}
        let compression_method=if method_index==0{None}else{Some(methods[(method_index-1) as usize].clone())};
        blocks.push(IoStoreCompressionBlock{offset,compressed_size,uncompressed_size,compression_method_index:method_index,
            compression_method,partition_index,partition_offset,data_range_valid});
    }
    let mut chunk_locations=Vec::with_capacity(chunk_count as usize);
    for (offset,length) in locations_raw{
        let first=offset/u64::from(block_size);
        let end=offset.checked_add(length).ok_or_else(||invalid("chunk offset plus length overflows"))?;
        let count=if length==0{0}else{
            let last=(end-1)/u64::from(block_size);
            u32::try_from(last.checked_sub(first).and_then(|v|v.checked_add(1)).ok_or_else(||invalid("chunk block range underflows"))?)
                .map_err(|_|invalid("chunk block count overflows"))?
        };
        if length>0{
            let last=first.checked_add(u64::from(count-1)).ok_or_else(||invalid("chunk block range overflows"))?;
            if last>=u64::from(block_count){return Err(invalid("chunk references compression blocks outside the block table"));}
            let covered:u64=blocks[first as usize..=last as usize].iter().map(|b|u64::from(b.uncompressed_size)).sum();
            let start_in_first=offset%u64::from(block_size);
            if covered<start_in_first+length{return Err(invalid("chunk range is not covered by its compression blocks"));}
        }
        chunk_locations.push(IoStoreChunkLocation{offset,length,first_block:if length==0{None}else{Some(first as u32)},block_count:count});
    }
    Ok(IoStoreTocReport{version,header_size,chunk_count,compression_block_count:block_count,
        compression_block_entry_size:block_entry_size,compression_block_size:block_size,container_id,
        encryption_key_guid:guid.iter().map(|b|format!("{b:02x}")).collect(),container_flags:flags,
        encrypted,signed,indexed,on_demand,partition_count,partition_size,compression_methods:methods,
        chunks,chunk_locations,compression_blocks:blocks,directory_index_size:directory_size,
        chunk_metadata_present:metadata_present,chunk_metadata_record_size:if metadata_present{Some(metadata_record_size as u32)}else{None},
        on_demand_metadata_present:on_demand_bytes>0,ucas_partitions,warnings,trailing_bytes})
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::{io::Write,time::{SystemTime,UNIX_EPOCH}};
    fn temp_file(bytes:&[u8])->PathBuf{
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path=std::env::temp_dir().join(format!("reconstruction-iostore-{nonce}.utoc"));
        let mut f=fs::File::create(&path).unwrap();f.write_all(bytes).unwrap();path
    }
    fn minimal_v3_toc()->Vec<u8>{
        let mut b=vec![0_u8;144];b[..16].copy_from_slice(MAGIC);b[16]=3;
        b[20..24].copy_from_slice(&144_u32.to_le_bytes());b[24..28].copy_from_slice(&1_u32.to_le_bytes());
        b[28..32].copy_from_slice(&1_u32.to_le_bytes());b[32..36].copy_from_slice(&12_u32.to_le_bytes());
        b[40..44].copy_from_slice(&32_u32.to_le_bytes());b[44..48].copy_from_slice(&65536_u32.to_le_bytes());
        b[52..56].copy_from_slice(&1_u32.to_le_bytes());b[88..96].copy_from_slice(&1024_u64.to_le_bytes());
        b.extend_from_slice(&[0xEF,0xCD,0xAB,0x90,0x78,0x56,0x34,0x12,0,1,0,2]);
        b.extend_from_slice(&[0,0,0,0,0,0,0,0,4,0]);
        b.extend_from_slice(&[0,0,0,0,0,0,4,0,0,16,0,0]);b
    }
    #[test]
    fn parses_bounded_iostore_v3_chunk_and_partition_map(){
        let path=temp_file(&minimal_v3_toc());let r=inspect_unreal_iostore_toc(&path).unwrap();
        assert_eq!(r.version,3);assert_eq!(r.chunks[0].id,0x1234567890ABCDEF);
        assert_eq!(r.chunks[0].index,1);assert_eq!(r.chunks[0].chunk_type,2);
        assert_eq!(r.chunk_locations[0].length,1024);assert_eq!(r.chunk_locations[0].first_block,Some(0));
        assert_eq!(r.compression_blocks[0].compressed_size,1024);assert_eq!(r.compression_blocks[0].uncompressed_size,4096);
        assert_eq!(r.compression_blocks[0].partition_index,0);fs::remove_file(path).unwrap();
    }
    #[test]
    fn rejects_invalid_iostore_magic_and_unsupported_encryption_layout_version(){
        let mut b=minimal_v3_toc();b[0]=0;let p=temp_file(&b);
        assert!(matches!(inspect_unreal_iostore_toc(&p),Err(FormatError::UnknownFormat)));fs::remove_file(p).unwrap();
        let mut b=minimal_v3_toc();b[16]=10;let p=temp_file(&b);
        assert!(matches!(inspect_unreal_iostore_toc(&p),Err(FormatError::UnsupportedVersion{..})));fs::remove_file(p).unwrap();
    }
}
