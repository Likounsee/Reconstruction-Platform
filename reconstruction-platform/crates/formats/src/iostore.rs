//! Bounded structural inspection of Unreal Engine IoStore TOC files.
//! This module never decrypts containers or executes packaged data.
use crate::FormatError;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, fs::{self, File, OpenOptions}, io::{Read, Seek, SeekFrom, Write}, path::{Path, PathBuf}};
use sha1::{Digest, Sha1};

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
    pub directory_index_size: u32, pub directory_index: Option<IoStoreDirectoryIndex>, pub chunk_metadata_present: bool,
    pub chunk_metadata_record_size: Option<u32>, pub on_demand_metadata_present: bool,
    pub ucas_partitions: Vec<IoStorePartition>, pub warnings: Vec<String>, pub trailing_bytes: u64, #[serde(skip)] pub(crate) block_hashes: Vec<[u8; 20]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreDirectoryEntry { pub name: u32, pub first_child_entry: u32, pub next_sibling_entry: u32, pub first_file_entry: u32 }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreFileEntry { pub name: u32, pub next_file_entry: u32, pub user_data: u32 }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreIndexedFile { pub path: String, pub chunk_index: u32, pub chunk_id: IoStoreChunkId }
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreDirectoryIndex {
    pub mount_point: String,
    pub directories: Vec<IoStoreDirectoryEntry>,
    pub files: Vec<IoStoreFileEntry>,
    pub string_table: Vec<String>,
    pub resolved_files: Vec<IoStoreIndexedFile>,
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


const INVALID_INDEX: u32 = u32::MAX;
const MAX_DIRECTORY_ENTRIES: u32 = 1_000_000;
const MAX_FILE_ENTRIES: u32 = 1_000_000;
const MAX_STRING_ENTRIES: u32 = 2_000_000;
const MAX_FSTRING_BYTES: usize = 1024 * 1024;
fn read_iostore_fstring(c: &mut Cursor<'_>) -> Result<String, FormatError> {
    let raw_len = c.u32_le()? as i32;
    if raw_len == 0 { return Ok(String::new()); }
    let byte_len = if raw_len > 0 {
        usize::try_from(raw_len).map_err(|_| invalid("FString length overflows"))?
    } else {
        usize::try_from(raw_len.checked_neg().ok_or_else(|| invalid("FString length overflows"))?)
            .map_err(|_| invalid("FString length overflows"))?
            .checked_mul(2).ok_or_else(|| invalid("FString length overflows"))?
    };
    if byte_len == 0 || byte_len > MAX_FSTRING_BYTES { return Err(invalid("FString exceeds 1 MiB limit")); }
    let bytes = c.take(byte_len)?;
    if raw_len > 0 {
        if bytes.last() != Some(&0) { return Err(invalid("UTF-8 FString is missing its terminator")); }
        let value = std::str::from_utf8(&bytes[..bytes.len()-1]).map_err(|_| invalid("FString is not valid UTF-8"))?;
        if value.contains('\0') { return Err(invalid("FString contains an embedded NUL")); }
        Ok(value.to_owned())
    } else {
        if bytes.len() < 2 || bytes[bytes.len()-2..] != [0,0] { return Err(invalid("UTF-16 FString is missing its terminator")); }
        let units: Vec<u16> = bytes[..bytes.len()-2].chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        let value = String::from_utf16(&units).map_err(|_| invalid("FString contains invalid UTF-16"))?;
        if value.contains('\0') { return Err(invalid("FString contains an embedded NUL")); }
        Ok(value)
    }
}
fn read_index_count(c: &mut Cursor<'_>, cap: u32, label: &str) -> Result<u32, FormatError> {
    let count = c.u32_le()? as i32;
    if count < 0 || count as u32 > cap { return Err(invalid(format!("{label} count is negative or exceeds its limit"))); }
    Ok(count as u32)
}
fn parse_iostore_directory_index(bytes: &[u8], chunks: &[IoStoreChunkId]) -> Result<IoStoreDirectoryIndex, FormatError> {
    let mut c = Cursor::new(bytes);
    let raw_mount = read_iostore_fstring(&mut c)?;
    let mount = raw_mount.strip_prefix("../../..").ok_or_else(|| invalid("mount point does not start with the expected Unreal prefix"))?;
    if !mount.starts_with('/') || raw_mount.contains('\\') {
        return Err(invalid("directory index mount point is invalid"));
    }
    let mount_point = mount.trim_matches('/').to_owned();
    if mount_point.is_empty() || mount_point.len() > 4096
        || mount_point.split('/').any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(invalid("mount point is empty, unsafe, or exceeds 4096 bytes"));
    }

    let dir_count = read_index_count(&mut c, MAX_DIRECTORY_ENTRIES, "directory entry")?;
    let dir_bytes = (dir_count as usize).checked_mul(16).ok_or_else(|| invalid("directory entry size overflows"))?;
    if dir_bytes > c.remaining() { return Err(invalid("directory entry array is truncated")); }
    let mut directories = Vec::with_capacity(dir_count as usize);
    for _ in 0..dir_count {
        directories.push(IoStoreDirectoryEntry { name:c.u32_le()?, first_child_entry:c.u32_le()?, next_sibling_entry:c.u32_le()?, first_file_entry:c.u32_le()? });
    }
    let file_count = read_index_count(&mut c, MAX_FILE_ENTRIES, "file entry")?;
    let file_bytes = (file_count as usize).checked_mul(12).ok_or_else(|| invalid("file entry size overflows"))?;
    if file_bytes > c.remaining() { return Err(invalid("file entry array is truncated")); }
    let mut files = Vec::with_capacity(file_count as usize);
    for _ in 0..file_count {
        files.push(IoStoreFileEntry { name:c.u32_le()?, next_file_entry:c.u32_le()?, user_data:c.u32_le()? });
    }
    let string_count = read_index_count(&mut c, MAX_STRING_ENTRIES, "string table")?;
    if string_count as usize > c.remaining()/4 { return Err(invalid("string table count cannot fit in remaining directory index")); }
    let mut string_table = Vec::with_capacity(string_count as usize);
    for _ in 0..string_count { string_table.push(read_iostore_fstring(&mut c)?); }
    if c.remaining()!=0 { return Err(invalid(format!("directory index has {} trailing bytes",c.remaining()))); }
    if directories.is_empty() { return Err(invalid("directory index has no root entry")); }
    for (i,d) in directories.iter().enumerate() {
        if d.name != INVALID_INDEX && d.name >= string_count { return Err(invalid(format!("directory {i} has an invalid name index"))); }
        for (v,limit,label) in [(d.first_child_entry,dir_count,"child"),(d.next_sibling_entry,dir_count,"sibling"),(d.first_file_entry,file_count,"first file")] {
            if v != INVALID_INDEX && v >= limit { return Err(invalid(format!("directory {i} has an out-of-range {label} link"))); }
        }
    }
    for (i,f) in files.iter().enumerate() {
        if f.name == INVALID_INDEX || f.name >= string_count { return Err(invalid(format!("file {i} has an invalid name index"))); }
        if f.next_file_entry != INVALID_INDEX && f.next_file_entry >= file_count { return Err(invalid(format!("file {i} has an out-of-range next-file link"))); }
        if f.user_data as usize >= chunks.len() { return Err(invalid(format!("file {i} references a missing chunk slot"))); }
    }
    for (i,name) in string_table.iter().enumerate() {
        if name.is_empty() || name=="." || name==".." || name.contains('/') || name.contains('\\') || name.contains('\0') {
            return Err(invalid(format!("string-table entry {i} is not a safe path component")));
        }
    }
    let mut resolved_files = Vec::with_capacity(files.len());
    let mut seen_dirs = vec![false; directories.len()];
    let mut seen_files = vec![false; files.len()];
    let mut stack = vec![(0_u32, mount_point.clone())];
    while let Some((dir_idx, parent_path)) = stack.pop() {
        let d = directories.get(dir_idx as usize).ok_or_else(|| invalid("directory traversal escaped its table"))?;
        if std::mem::replace(&mut seen_dirs[dir_idx as usize], true) { return Err(invalid("directory index contains a cycle or shared directory node")); }
        let current_path = if d.name == INVALID_INDEX { parent_path } else {
            let name=&string_table[d.name as usize];
            if parent_path.is_empty() { name.clone() } else { format!("{parent_path}/{name}") }
        };
        let mut file_idx=d.first_file_entry;
        while file_idx != INVALID_INDEX {
            let f=&files[file_idx as usize];
            if std::mem::replace(&mut seen_files[file_idx as usize],true) { return Err(invalid("directory index contains a file-list cycle or duplicate link")); }
            let name=&string_table[f.name as usize];
            let path=if current_path.is_empty(){name.clone()}else{format!("{current_path}/{name}")};
            resolved_files.push(IoStoreIndexedFile{path,chunk_index:f.user_data,chunk_id:chunks[f.user_data as usize].clone()});
            file_idx=f.next_file_entry;
        }
        let mut children=Vec::new();
        let mut sibling_seen=std::collections::HashSet::new();
        let mut child=d.first_child_entry;
        while child!=INVALID_INDEX {
            if !sibling_seen.insert(child) { return Err(invalid("directory sibling chain contains a cycle")); }
            children.push(child);
            child=directories[child as usize].next_sibling_entry;
        }
        for child in children.into_iter().rev(){stack.push((child,current_path.clone()));}
    }
    if seen_dirs.iter().any(|v| !v) || seen_files.iter().any(|v| !v) {
        return Err(invalid("directory index contains unreachable directory or file entries"));
    }
    resolved_files.sort_by(|a,b|a.path.cmp(&b.path));
    for pair in resolved_files.windows(2) {
        if pair[0].path.eq_ignore_ascii_case(&pair[1].path) { return Err(invalid("directory index contains duplicate or case-colliding paths")); }
    }
    Ok(IoStoreDirectoryIndex{mount_point:mount_point,directories,files,string_table,resolved_files})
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
    if indexed&&version<2{return Err(invalid("Indexed flag requires TOC v2+"));}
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
    let mut block_hashes=Vec::new();
    if signed{
        let hash_size=c.u32_le()?;
        if hash_size==0||hash_size>MAX_SIGNATURE_BYTES{return Err(invalid("signature hash size is outside supported bounds"));}
        let signature_bytes=(hash_size as usize).checked_mul(2).ok_or_else(||invalid("signature section size overflows"))?;
        c.take(signature_bytes)?;
        block_hashes.reserve(block_count as usize);
        for _ in 0..block_count {
            let hash: [u8;20]=c.take(20)?.try_into().map_err(|_|invalid("invalid compressed block SHA-1"))?;
            block_hashes.push(hash);
        }
    }
    let directory_index_bytes = if indexed && directory_size > 0 { Some(c.take(directory_size as usize)?.to_vec()) } else { None };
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
    let directory_index = if let Some(raw) = directory_index_bytes.as_deref() {
        if encrypted { warnings.push("Directory index is encrypted; provide a trusted key to enable filename decoding".into()); None }
        else { Some(parse_iostore_directory_index(raw, &chunks)?) }
    } else { None };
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
        chunks,chunk_locations,compression_blocks:blocks,directory_index_size:directory_size,directory_index,
        chunk_metadata_present:metadata_present,chunk_metadata_record_size:if metadata_present{Some(metadata_record_size as u32)}else{None},
        on_demand_metadata_present:on_demand_bytes>0,ucas_partitions,warnings,trailing_bytes,block_hashes})
}


/// Metadata returned after materializing one chunk from a .utoc/.ucas pair.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreChunkExtractionReport {
    pub chunk_index: u32,
    pub chunk_id: IoStoreChunkId,
    pub bytes_extracted: u64,
    pub blocks_read: u32,
    pub output_path: PathBuf,
    /// Per-block SHA-1 hashes were checked when the TOC carries signed-block metadata.
    pub block_hashes_verified: bool,
    /// The public-key signature over the TOC itself is not verified by this tool.
    pub container_signature_verified: bool,
}

/// Materialize one unencrypted IoStore chunk by its zero-based TOC chunk-table index.
/// Supported codecs are the same bounded codecs as classic PAK extraction; Oodle is unsupported.
pub fn extract_unreal_iostore_chunk(
    toc_path: impl AsRef<Path>,
    chunk_index: usize,
    output_path: impl AsRef<Path>,
    options: &crate::ExtractionOptions,
) -> Result<IoStoreChunkExtractionReport, FormatError> {
    let report = inspect_unreal_iostore_toc(toc_path.as_ref())?;
    extract_unreal_iostore_chunk_from_report(&report, chunk_index, output_path, options)
}

/// Extract a chunk using an already parsed TOC. Reuse this for batch extraction so the
/// potentially large TOC and its metadata are parsed only once.
pub fn extract_unreal_iostore_chunk_from_report(
    report: &IoStoreTocReport,
    chunk_index: usize,
    output_path: impl AsRef<Path>,
    options: &crate::ExtractionOptions,
) -> Result<IoStoreChunkExtractionReport, FormatError> {
    const MAX_BLOCK_BYTES: u64 = 64 * 1024 * 1024;
    let output_path=output_path.as_ref();
    if report.encrypted {
        return Err(invalid("encrypted IoStore containers are not decrypted; extraction is refused"));
    }
    let chunk=report.chunks.get(chunk_index).ok_or_else(||invalid(format!("chunk index {chunk_index} is outside the {}-entry chunk table",report.chunks.len())))?.clone();
    let location=report.chunk_locations.get(chunk_index).ok_or_else(||invalid("chunk location table is inconsistent"))?;
    if location.length>options.max_file_bytes {
        return Err(invalid(format!("chunk length {} exceeds the configured extraction limit {}",location.length,options.max_file_bytes)));
    }
    if location.length>0 && location.block_count==0 {
        return Err(invalid("non-empty chunk has no compression blocks"));
    }
    let first=location.first_block.map(|v|v as usize);
    let mut planned=Vec::with_capacity(location.block_count as usize);
    let mut remaining=location.length;
    let mut source_skip=location.offset % u64::from(report.compression_block_size);
    for relative in 0..location.block_count as usize {
        let block_index=first.ok_or_else(||invalid("chunk block mapping is missing"))?.checked_add(relative)
            .ok_or_else(||invalid("chunk block index overflows"))?;
        let block=report.compression_blocks.get(block_index).ok_or_else(||invalid("chunk references a missing compression block"))?;
        if u64::from(block.compressed_size)>MAX_BLOCK_BYTES || u64::from(block.uncompressed_size)>MAX_BLOCK_BYTES {
            return Err(invalid("IoStore compression block exceeds the 64 MiB safety limit"));
        }
        let end=block.partition_offset.checked_add(u64::from(block.compressed_size))
            .ok_or_else(||invalid("compressed block range overflows"))?;
        let partition=report.ucas_partitions.get(block.partition_index as usize)
            .ok_or_else(||invalid("compression block references a missing UCAS partition"))?;
        let actual_size=partition.actual_size.ok_or_else(||invalid(format!("UCAS partition {} is missing: {}",block.partition_index,partition.path.display())))?;
        if end>actual_size {
            return Err(invalid(format!("compression block {block_index} exceeds UCAS partition {}",block.partition_index)));
        }
        if block.compression_method_index==0 {
            if block.compressed_size!=block.uncompressed_size {
                return Err(invalid(format!("uncompressed block {block_index} has different compressed and uncompressed sizes")));
            }
        } else {
            let method=block.compression_method.as_deref().ok_or_else(||invalid(format!("compression block {block_index} has no resolved codec name")))?;
            if !["zlib","gzip","lz4","lz4hc","zstd","zstandard"].iter().any(|known|method.eq_ignore_ascii_case(known)) {
                return Err(invalid(format!("unsupported IoStore codec {method:?} in block {block_index}; Oodle is not available")));
            }
        }
        let skip=source_skip;
        if skip>=u64::from(block.uncompressed_size) {
            return Err(invalid(format!("chunk starts beyond the first referenced block {block_index}")));
        }
        let available=u64::from(block.uncompressed_size)-skip;
        let copy_len=available.min(remaining);
        if copy_len==0 && remaining>0 {
            return Err(invalid("compression block mapping made no progress"));
        }
        planned.push((block_index,skip,copy_len));
        remaining=remaining.checked_sub(copy_len).ok_or_else(||invalid("chunk output length underflows"))?;
        source_skip=0;
    }
    if remaining!=0 {
        return Err(invalid(format!("compression blocks do not cover the full chunk; {remaining} bytes remain")));
    }
    if report.signed && report.block_hashes.len()!=report.compression_blocks.len() {
        return Err(invalid("signed TOC does not contain one SHA-1 hash per compression block"));
    }
    if let Some(parent)=output_path.parent().filter(|p|!p.as_os_str().is_empty()) {
        if !parent.is_dir() { return Err(invalid(format!("output parent directory does not exist: {}",parent.display()))); }
    }
    let mut output=OpenOptions::new().write(true).create_new(true).open(output_path)
        .map_err(|e|crate::io_error(output_path,e))?;
    let result=(|| -> Result<(),FormatError> {
        let mut partition_files=HashMap::<u32,File>::new();
        for (block_index,skip,copy_len) in &planned {
            let block=&report.compression_blocks[*block_index];
            let partition=&report.ucas_partitions[block.partition_index as usize];
            if !partition_files.contains_key(&block.partition_index) {
                let file=File::open(&partition.path).map_err(|e|crate::io_error(&partition.path,e))?;
                partition_files.insert(block.partition_index,file);
            }
            let source=partition_files.get_mut(&block.partition_index).ok_or_else(||invalid("UCAS partition reader was not initialized"))?;
            source.seek(SeekFrom::Start(block.partition_offset)).map_err(|e|crate::io_error(&partition.path,e))?;
            let mut compressed=vec![0_u8;block.compressed_size as usize];
            source.read_exact(&mut compressed).map_err(|e|crate::io_error(&partition.path,e))?;
            if report.signed {
                let actual=Sha1::digest(&compressed);
                if report.block_hashes[*block_index].as_slice()!=actual.as_slice() {
                    return Err(invalid(format!("compressed block {block_index} SHA-1 does not match the signed TOC metadata")));
                }
            }
            let decoded=if block.compression_method_index==0 {
                compressed
            } else {
                super::decode_unreal_pak_block(
                    block.compression_method.as_deref().ok_or_else(||invalid("compressed block codec name is unavailable"))?,
                    &compressed,u64::from(block.uncompressed_size)
                )?
            };
            let start=usize::try_from(*skip).map_err(|_|invalid("chunk block slice offset does not fit memory"))?;
            let length=usize::try_from(*copy_len).map_err(|_|invalid("chunk block slice length does not fit memory"))?;
            let end=start.checked_add(length).ok_or_else(||invalid("chunk block slice range overflows"))?;
            let slice=decoded.get(start..end).ok_or_else(||invalid("decoded block does not contain the requested chunk slice"))?;
            output.write_all(slice).map_err(|e|crate::io_error(output_path,e))?;
        }
        output.flush().map_err(|e|crate::io_error(output_path,e))?;
        output.sync_all().map_err(|e|crate::io_error(output_path,e))?;
        Ok(())
    })();
    drop(output);
    if let Err(error)=result {
        let _=fs::remove_file(output_path);
        return Err(error);
    }
    Ok(IoStoreChunkExtractionReport{
        chunk_index:chunk_index as u32,chunk_id:chunk,bytes_extracted:location.length,
        blocks_read:location.block_count,output_path:output_path.to_path_buf(),
        block_hashes_verified:report.signed,
        container_signature_verified:false,
    })
}


fn normalize_iostore_file_lookup(indexed_path: &str, mount_point: &str) -> Result<String, FormatError> {
    let normalized = indexed_path.replace('\\', "/");
    if normalized.is_empty() || normalized.starts_with('/') || normalized.contains('\0')
        || normalized.split('/').any(|part| part.is_empty() || part == "." || part == ".." || part.contains(':'))
    {
        return Err(invalid("requested indexed file path is empty, absolute, or unsafe"));
    }
    let mount_prefix = format!("{mount_point}/");
    if normalized.get(..mount_prefix.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&mount_prefix))
    {
        Ok(normalized)
    } else {
        Ok(format!("{mount_prefix}{normalized}"))
    }
}

/// Result of extracting one file resolved through the IoStore directory index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoStoreFileExtractionReport {
    pub indexed_path: String,
    pub chunk_index: u32,
    pub chunk_id: IoStoreChunkId,
    pub extraction: IoStoreChunkExtractionReport,
}

/// Extract a named file from an unencrypted IoStore container.
///
/// The lookup accepts either a path relative to the container mount point or the
/// full indexed path. It never uses the indexed name as an output path: callers
/// must provide an explicit destination, which is created exclusively.
pub fn extract_unreal_iostore_file(
    toc_path: impl AsRef<Path>,
    indexed_path: &str,
    output_path: impl AsRef<Path>,
    options: &crate::ExtractionOptions,
) -> Result<IoStoreFileExtractionReport, FormatError> {
    let report = inspect_unreal_iostore_toc(toc_path)?;
    if report.encrypted {
        return Err(invalid("encrypted IoStore containers are not decrypted; extraction is refused"));
    }
    let directory = report.directory_index.as_ref()
        .ok_or_else(|| invalid("IoStore TOC has no readable directory index"))?;
    let lookup = normalize_iostore_file_lookup(indexed_path, &directory.mount_point)?;
    let mut matches = directory.resolved_files.iter()
        .filter(|file| file.path.eq_ignore_ascii_case(&lookup));
    let file = matches.next().ok_or_else(|| invalid(format!("file {indexed_path:?} is not present in the IoStore directory index")))?;
    if matches.next().is_some() {
        return Err(invalid(format!("file path {indexed_path:?} is ambiguous in the IoStore directory index")));
    }
    let extraction = extract_unreal_iostore_chunk_from_report(
        &report, file.chunk_index as usize, output_path, options,
    )?;
    Ok(IoStoreFileExtractionReport {
        indexed_path: file.path.clone(),
        chunk_index: file.chunk_index,
        chunk_id: file.chunk_id.clone(),
        extraction,
    })
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn normalizes_named_iostore_paths_and_rejects_traversal() {
        assert_eq!(
            normalize_iostore_file_lookup("Game/Content/Maps/Test.umap", "Game/Content").unwrap(),
            "Game/Content/Maps/Test.umap"
        );
        assert_eq!(
            normalize_iostore_file_lookup("Maps\\Test.umap", "Game/Content").unwrap(),
            "Game/Content/Maps/Test.umap"
        );
        assert!(normalize_iostore_file_lookup("../outside.uasset", "Game/Content").is_err());
        assert!(normalize_iostore_file_lookup("/absolute.uasset", "Game/Content").is_err());
        assert!(normalize_iostore_file_lookup("Maps/../outside.uasset", "Game/Content").is_err());
    }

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

    fn minimal_directory_index()->Vec<u8>{
        let mut b=Vec::new();
        b.extend_from_slice(&23_i32.to_le_bytes());b.extend_from_slice(b"../../../Demo/Content/\0");
        b.extend_from_slice(&2_i32.to_le_bytes());
        for v in [u32::MAX,1,u32::MAX,u32::MAX, 0,u32::MAX,u32::MAX,0] { b.extend_from_slice(&v.to_le_bytes()); }
        b.extend_from_slice(&1_i32.to_le_bytes());
        for v in [1,u32::MAX,0] { b.extend_from_slice(&v.to_le_bytes()); }
        b.extend_from_slice(&2_i32.to_le_bytes());
        for value in ["Game","Foo.uasset"] { b.extend_from_slice(&((value.len()+1) as i32).to_le_bytes());b.extend_from_slice(value.as_bytes());b.push(0); }
        b
    }
    #[test]
    fn decodes_iostore_directory_index_and_resolves_chunk_path(){
        let mut toc=minimal_v3_toc();
        let dir=minimal_directory_index();
        toc[48..52].copy_from_slice(&(dir.len() as u32).to_le_bytes());
        toc[80]=8;
        toc.extend(dir.iter().copied());
        let path=temp_file(&toc);
        let report=inspect_unreal_iostore_toc(&path).unwrap();
        let index=report.directory_index.unwrap();
        assert_eq!(index.mount_point,"Demo/Content");
        assert_eq!(index.resolved_files.len(),1);
        assert_eq!(index.resolved_files[0].path,"Demo/Content/Game/Foo.uasset");
        assert_eq!(index.resolved_files[0].chunk_index,0);
        fs::remove_file(path).unwrap();
    }

    fn two_block_chunk_toc() -> Vec<u8> {
        let mut b=vec![0_u8;144];b[..16].copy_from_slice(MAGIC);b[16]=3;
        b[20..24].copy_from_slice(&144_u32.to_le_bytes());b[24..28].copy_from_slice(&1_u32.to_le_bytes());
        b[28..32].copy_from_slice(&2_u32.to_le_bytes());b[32..36].copy_from_slice(&12_u32.to_le_bytes());
        b[40..44].copy_from_slice(&32_u32.to_le_bytes());b[44..48].copy_from_slice(&4_u32.to_le_bytes());
        b[52..56].copy_from_slice(&1_u32.to_le_bytes());b[88..96].copy_from_slice(&1024_u64.to_le_bytes());
        b.extend_from_slice(&[0xEF,0xCD,0xAB,0x90,0x78,0x56,0x34,0x12,0,1,0,2]);
        // The chunk starts two bytes into block 0 and spans five bytes across two blocks.
        b.extend_from_slice(&[0,0,0,0,2, 0,0,0,0,5]);
        for offset in [0_u32,4] {
            b.extend_from_slice(&offset.to_le_bytes()[..4]);
            b.push(0);
            b.extend_from_slice(&[4,0,0, 4,0,0, 0]);
        }
        b
    }

    #[test]
    fn extracts_iostore_chunk_across_compressed_block_boundaries() {
        let toc_bytes=two_block_chunk_toc();
        let toc=temp_file(&toc_bytes);
        let ucas=toc.with_extension("ucas");
        fs::write(&ucas,b"abcdWXYZ").unwrap();
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output=toc.with_file_name(format!("reconstruction-iostore-chunk-output-{nonce}.bin"));
        let report=extract_unreal_iostore_chunk(&toc,0,&output,&crate::ExtractionOptions::default()).unwrap();
        assert_eq!(report.bytes_extracted,5);
        assert_eq!(report.blocks_read,2);
        assert_eq!(fs::read(&output).unwrap(),b"cdWXY");
        fs::remove_file(output).unwrap();
        fs::remove_file(ucas).unwrap();
        fs::remove_file(toc).unwrap();
    }

    #[test]
    fn refuses_encrypted_iostore_chunk_without_creating_output() {
        let mut toc_bytes=two_block_chunk_toc();
        toc_bytes[80] |= 2;
        let toc=temp_file(&toc_bytes);
        let ucas=toc.with_extension("ucas");
        fs::write(&ucas,b"abcdWXYZ").unwrap();
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output=toc.with_file_name(format!("reconstruction-iostore-encrypted-output-{nonce}.bin"));
        assert!(extract_unreal_iostore_chunk(&toc,0,&output,&crate::ExtractionOptions::default()).is_err());
        assert!(!output.exists());
        fs::remove_file(ucas).unwrap();
        fs::remove_file(toc).unwrap();
    }

    #[test]
    fn verifies_signed_iostore_compressed_block_hashes_before_writing() {
        use sha1::{Digest, Sha1};
        let mut toc_bytes=two_block_chunk_toc();
        toc_bytes[80] |= 4;
        toc_bytes.extend_from_slice(&20_u32.to_le_bytes());
        toc_bytes.extend_from_slice(&[0_u8;40]);
        toc_bytes.extend_from_slice(&Sha1::digest(b"abcd"));
        toc_bytes.extend_from_slice(&Sha1::digest(b"WXYZ"));
        let toc=temp_file(&toc_bytes);
        let ucas=toc.with_extension("ucas");
        fs::write(&ucas,b"abcdWXYZ").unwrap();
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output=toc.with_file_name(format!("reconstruction-iostore-signed-output-{nonce}.bin"));
        let report=extract_unreal_iostore_chunk(&toc,0,&output,&crate::ExtractionOptions::default()).unwrap();
        assert!(report.block_hashes_verified);
        assert!(!report.container_signature_verified);
        assert_eq!(fs::read(&output).unwrap(),b"cdWXY");
        fs::remove_file(output).unwrap();
        fs::remove_file(ucas).unwrap();
        fs::remove_file(toc).unwrap();
    }

    #[test]
    fn removes_partial_iostore_output_when_a_signed_block_hash_fails() {
        use sha1::{Digest, Sha1};
        let mut toc_bytes=two_block_chunk_toc();
        toc_bytes[80] |= 4;
        toc_bytes.extend_from_slice(&20_u32.to_le_bytes());
        toc_bytes.extend_from_slice(&[0_u8;40]);
        toc_bytes.extend_from_slice(&Sha1::digest(b"abcd"));
        toc_bytes.extend_from_slice(&Sha1::digest(b"WXYZ"));
        let toc=temp_file(&toc_bytes);
        let ucas=toc.with_extension("ucas");
        fs::write(&ucas,b"abceWXYZ").unwrap();
        let nonce=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let output=toc.with_file_name(format!("reconstruction-iostore-bad-hash-{nonce}.bin"));
        assert!(extract_unreal_iostore_chunk(&toc,0,&output,&crate::ExtractionOptions::default()).is_err());
        assert!(!output.exists());
        fs::remove_file(ucas).unwrap();
        fs::remove_file(toc).unwrap();
    }

    #[test]
    fn rejects_invalid_iostore_magic_and_unsupported_encryption_layout_version(){
        let mut b=minimal_v3_toc();b[0]=0;let p=temp_file(&b);
        assert!(matches!(inspect_unreal_iostore_toc(&p),Err(FormatError::UnknownFormat)));fs::remove_file(p).unwrap();
        let mut b=minimal_v3_toc();b[16]=10;let p=temp_file(&b);
        assert!(matches!(inspect_unreal_iostore_toc(&p),Err(FormatError::UnsupportedVersion{..})));fs::remove_file(p).unwrap();
    }
}
