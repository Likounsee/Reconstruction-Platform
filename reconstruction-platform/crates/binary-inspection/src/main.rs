use reconstruction_binary_inspection::inspect_binary;
use std::{env, process::ExitCode};

fn main() -> ExitCode {
    let mut args = env::args_os();
    let program = args.next().unwrap_or_default();
    let Some(path) = args.next() else {
        eprintln!("Usage: {} <executable>", program.to_string_lossy());
        eprintln!("Inspects PE, ELF or Mach-O metadata without executing the file.");
        return ExitCode::from(2);
    };
    if args.next().is_some() {
        eprintln!("Only one executable path may be supplied.");
        return ExitCode::from(2);
    }

    match inspect_binary(path) {
        Ok(report) => {
            if let Err(error) = serde_json::to_writer_pretty(std::io::stdout(), &report) {
                eprintln!("cannot serialize inspection report: {error}");
                return ExitCode::FAILURE;
            }
            println!();
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("binary inspection failed: {error}");
            ExitCode::FAILURE
        }
    }
}
