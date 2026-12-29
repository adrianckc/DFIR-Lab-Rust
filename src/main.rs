use dfir_lab::{journal, reviewer, v3};
use std::env;
use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Usage:
  dfir-lab demo CASE
  dfir-lab ingest CASE EXPORT
  dfir-lab verify CASE
  dfir-lab review OUTPUT

  dfir-lab analyze CASE journal|auth|audit EXPORT [--host NAME] [--boot ID]
      [--year YYYY --offset +HH:MM] [--receipt FILE] [--timings]
  dfir-lab verify-v3 CASE [--receipt FILE]
  dfir-lab review-case CASE OUTPUT --model NAME:TAG [--receipt FILE]

RFC3164 needs year and signed UTC offset. Missing scope stays unknown.
Only review (fixed fixture) and review-case use local Ollama. Synthetic files only.";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(OsStr::to_str);
    let mut paths: Vec<_> = args.collect();
    if command == Some("--version") && paths.is_empty() {
        println!("dfir-lab {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if matches!(command, Some("-h" | "--help"))
        || matches!(paths.as_slice(), [flag] if flag == "--help" || flag == "-h")
    {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if let Some(cmd @ ("analyze" | "verify-v3" | "review-case")) = command {
        return match v3::run(cmd, &paths) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::from(2),
            Err(error) => {
                eprintln!("DFIR error: {error}");
                ExitCode::from(2)
            }
        };
    }
    if paths.first().is_some_and(|arg| arg == "--") {
        paths.remove(0);
    } else if paths
        .iter()
        .any(|arg| arg.to_string_lossy().starts_with('-') && arg != "-")
    {
        eprintln!("{HELP}");
        return ExitCode::from(2);
    }

    let result = match (command, paths.as_slice()) {
        (Some("demo"), [case]) => journal::demo(Path::new(case)),
        (Some("ingest"), [case, export]) => journal::ingest(Path::new(case), Path::new(export)),
        (Some("verify"), [case]) => journal::verify(Path::new(case)),
        (Some("review"), [output]) => return reviewer::run(Path::new(output)),
        _ => {
            eprintln!("{HELP}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => {
            if command == Some("verify") {
                println!("All four artifact hashes match the manifest.");
            } else {
                println!("Created case: {}", Path::new(&paths[0]).display());
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("DFIR error: {error}");
            ExitCode::from(2)
        }
    }
}
