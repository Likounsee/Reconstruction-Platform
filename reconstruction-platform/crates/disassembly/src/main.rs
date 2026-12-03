use reconstruction_disassembly::disassemble_binary;
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    let mut args = env::args_os();
    let program = args.next().unwrap_or_default();
    let Some(path) = args.next() else {
        eprintln!("Usage: {} <executable> [max-instructions]", program.to_string_lossy());
        eprintln!("Disassembles x86/x86-64 code without executing the inspected file.");
        return ExitCode::from(2);
    };
    let max_instructions = match args.next() {
        Some(value) => match value.to_string_lossy().parse::<usize>() {
            Ok(value) => value,
            Err(_) => {
                eprintln!("max-instructions must be a positive integer");
                return ExitCode::from(2);
            }
        },
        None => 100_000,
    };
    if args.next().is_some() {
        eprintln!("Too many arguments.");
        return ExitCode::from(2);
    }

    match disassemble_binary(path, max_instructions) {
        Ok(report) => {
            if let Err(error) = serde_json::to_writer_pretty(std::io::stdout(), &report) {
                eprintln!("cannot serialize disassembly report: {error}");
                return ExitCode::FAILURE;
            }
            println!();
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("disassembly failed: {error}");
            ExitCode::FAILURE
        }
    }
}
