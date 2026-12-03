use clap::{Parser,Subcommand};
use reconstruction_footprints::{decode_playbook,SourceFootprint,TargetFootprint};
use std::{fs,path::PathBuf,process::ExitCode};
#[derive(Parser)]#[command(name="reconstruction-cli",version)]struct Cli{#[command(subcommand)]cmd:Command}
#[derive(Subcommand)]enum Command{ValidateFootprint{path:PathBuf},ValidatePlaybook{path:PathBuf}}
fn run()->Result<(),Box<dyn std::error::Error>>{match Cli::parse().cmd{
 Command::ValidateFootprint{path}=>{let s=fs::read_to_string(path)?;let v:toml::Value=toml::from_str(&s)?;if v.get("engine").is_some(){let f=SourceFootprint::from_toml(&s)?;println!("valid source footprint: {}",f.id)}else{let f=TargetFootprint::from_toml(&s)?;println!("valid target footprint: {}",f.id)}},
 Command::ValidatePlaybook{path}=>{let b=fs::read(path)?;let p=decode_playbook(&b)?;println!("valid Playbook: {}",p.id)}
}Ok(())}
fn main()->ExitCode{match run(){Ok(())=>ExitCode::SUCCESS,Err(e)=>{eprintln!("validation failed: {e}");ExitCode::FAILURE}}}
