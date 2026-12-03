//! Authenticated GhostSave container. Master key must come from an external key manager.
use chacha20poly1305::{aead::{Aead,Payload},ChaCha20Poly1305,KeyInit,Nonce};
use rand::{rngs::OsRng,RngCore};
use serde::{de::DeserializeOwned,Deserialize,Serialize};
use std::io::Read;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::Zeroize;

pub const HEADER_LEN:usize=68;
pub const MAGIC:&[u8;8]=b"GHSTSV01";
const AAD_LEN:usize=36;
const MAX_COMPRESSED:usize=64*1024*1024;
const MAX_DECOMPRESSED:u64=128*1024*1024;

#[derive(Debug,Error)]
pub enum SaveError {
 #[error("invalid GhostSave header")] InvalidHeader,
 #[error("authentication failed")] Authentication,
 #[error("payload exceeds size limit")] TooLarge,
 #[error("serialization failed: {0}")] Serialization(String),
 #[error("compression failed: {0}")] Compression(String),
 #[error("decompression failed: {0}")] Decompression(String),
 #[error("migration token invalid, expired or consumed")] MigrationToken,
}
#[derive(Debug,Clone,Serialize,Deserialize,PartialEq)]
pub struct SavePayload {
 pub profile_id:String,pub character_id:String,pub progress_marker:String,
 pub world_position_meters:[f64;3],pub quest_flags:Vec<String>,pub inventory:Vec<String>,pub game_state:Vec<u8>,
}
#[derive(Debug,Clone,Copy)]
pub struct SaveContext<'a>{pub profile_id:&'a str,pub character_id:&'a str,pub master_key:&'a [u8;32]}

fn keys(c:SaveContext<'_>,ts:u128)->([u8;32],[u8;32]){
 let mut m=Vec::new();m.extend_from_slice(c.master_key);m.extend_from_slice(&(c.profile_id.len() as u64).to_le_bytes());m.extend_from_slice(c.profile_id.as_bytes());m.extend_from_slice(&(c.character_id.len() as u64).to_le_bytes());m.extend_from_slice(c.character_id.as_bytes());m.extend_from_slice(&ts.to_le_bytes());
 let root=blake3::derive_key("Reconstruction Platform GhostSave v1 root",&m);m.zeroize();
 (blake3::derive_key("Reconstruction Platform GhostSave v1 encryption",&root),blake3::derive_key("Reconstruction Platform GhostSave v1 header MAC",&root))
}
pub fn seal<T:Serialize>(v:&T,c:SaveContext<'_>,ts:u128)->Result<Vec<u8>,SaveError>{
 let raw=bincode::serde::encode_to_vec(v,bincode::config::standard()).map_err(|e|SaveError::Serialization(e.to_string()))?;
 if raw.len() as u64>MAX_DECOMPRESSED{return Err(SaveError::TooLarge)}
 let z=zstd::stream::encode_all(raw.as_slice(),7).map_err(|e|SaveError::Compression(e.to_string()))?;
 if z.len()>MAX_COMPRESSED{return Err(SaveError::TooLarge)}
 let (ek,mk)=keys(c,ts);let cipher=ChaCha20Poly1305::new_from_slice(&ek).map_err(|_|SaveError::Authentication)?;
 let mut nonce=[0u8;12];OsRng.fill_bytes(&mut nonce);let mut h=[0u8;HEADER_LEN];h[..8].copy_from_slice(MAGIC);h[8..24].copy_from_slice(&ts.to_le_bytes());h[24..36].copy_from_slice(&nonce);
 let ct=cipher.encrypt(Nonce::from_slice(&nonce),Payload{msg:&z,aad:&h[..AAD_LEN]}).map_err(|_|SaveError::Authentication)?;
 let mut mac=blake3::Hasher::new_keyed(&mk);mac.update(&h[..AAD_LEN]);mac.update(&ct);h[36..68].copy_from_slice(mac.finalize().as_bytes());
 let mut out=Vec::with_capacity(HEADER_LEN+ct.len());out.extend_from_slice(&h);out.extend_from_slice(&ct);Ok(out)
}
pub fn open<T:DeserializeOwned>(b:&[u8],c:SaveContext<'_>)->Result<(T,u128),SaveError>{
 if b.len()<HEADER_LEN+16||&b[..8]!=MAGIC{return Err(SaveError::InvalidHeader)}
 if b.len()>HEADER_LEN+MAX_COMPRESSED+16{return Err(SaveError::TooLarge)}
 let ts=u128::from_le_bytes(b[8..24].try_into().expect("fixed slice"));let nonce:[u8;12]=b[24..36].try_into().expect("fixed slice");let(ek,mk)=keys(c,ts);let ct=&b[HEADER_LEN..];
 let mut mac=blake3::Hasher::new_keyed(&mk);mac.update(&b[..AAD_LEN]);mac.update(ct);let expected = *mac.finalize().as_bytes(); let actual: [u8;32] = b[36..68].try_into().expect("fixed MAC"); if expected.ct_eq(&actual).unwrap_u8()!=1{return Err(SaveError::Authentication)}
 let cipher=ChaCha20Poly1305::new_from_slice(&ek).map_err(|_|SaveError::Authentication)?;
 let z=cipher.decrypt(Nonce::from_slice(&nonce),Payload{msg:ct,aad:&b[..AAD_LEN]}).map_err(|_|SaveError::Authentication)?;
 if z.len()>MAX_COMPRESSED{return Err(SaveError::TooLarge)}
 let dec=zstd::stream::read::Decoder::new(z.as_slice()).map_err(|e|SaveError::Decompression(e.to_string()))?;let mut raw=Vec::new();dec.take(MAX_DECOMPRESSED+1).read_to_end(&mut raw).map_err(|e|SaveError::Decompression(e.to_string()))?;
 if raw.len() as u64>MAX_DECOMPRESSED{return Err(SaveError::TooLarge)}
 let(v,n):(T,usize)=bincode::serde::decode_from_slice(&raw,bincode::config::standard()).map_err(|e|SaveError::Serialization(e.to_string()))?;
 if n!=raw.len(){return Err(SaveError::Serialization("trailing bytes".into()))}Ok((v,ts))
}
pub struct OneTimeMigrationToken{secret:[u8;32],expires_at_ms:u128,consumed:bool}
impl OneTimeMigrationToken{
 pub fn create(expiry:u128)->Self{let mut s=[0u8;32];OsRng.fill_bytes(&mut s);Self{secret:s,expires_at_ms:expiry,consumed:false}}
 pub fn export_for_migration(&self)->[u8;32]{self.secret}
 pub fn consume(&mut self,p:&[u8;32],now:u128)->Result<(),SaveError>{if self.consumed||now>self.expires_at_ms||self.secret.ct_eq(p).unwrap_u8()!=1{return Err(SaveError::MigrationToken)}self.consumed=true;self.secret.zeroize();Ok(())}
}
impl Drop for OneTimeMigrationToken{fn drop(&mut self){self.secret.zeroize()}}
#[cfg(test)]mod tests{
 use super::*;
 fn ctx<'a>(k:&'a[u8;32])->SaveContext<'a>{SaveContext{profile_id:"profile",character_id:"hero",master_key:k}}
 #[test]fn roundtrip(){let k=[7u8;32];let v=SavePayload{profile_id:"profile".into(),character_id:"hero".into(),progress_marker:"q2".into(),world_position_meters:[1.,2.,3.],quest_flags:vec!["intro".into()],inventory:vec!["sword".into()],game_state:vec![1,2,3]};let b=seal(&v,ctx(&k),1234).unwrap();assert_eq!(&b[..8],MAGIC);let(x,t):(SavePayload,u128)=open(&b,ctx(&k)).unwrap();assert_eq!(x,v);assert_eq!(t,1234)}
 #[test]fn rejects_tamper(){let k=[1u8;32];let mut b=seal(&vec![1u8,2],ctx(&k),5).unwrap();b[9]^=1;assert!(open::<Vec<u8>>(&b,ctx(&k)).is_err())}
 #[test]fn migration_is_one_shot(){let mut t=OneTimeMigrationToken::create(100);let p=t.export_for_migration();t.consume(&p,99).unwrap();assert!(t.consume(&p,99).is_err())}
}
