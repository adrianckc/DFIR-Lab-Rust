use dfir_lab::{journal, reviewer};
use std::env;
use std::ffi::OsStr;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Usage:
  dfir-lab demo CASE
  dfir-lab ingest CASE EXPORT
  dfir-lab verify CASE
  dfir-lab review OUTPUT

Only review contacts local Ollama, using a fixed synthetic fixture.";

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let command = args.next();
    let command = command.as_deref().and_then(OsStr::to_str);
    let mut paths: Vec<_> = args.collect();
    if matches!(command, Some("-h" | "--help"))
        || matches!(paths.as_slice(), [flag] if flag == "--help" || flag == "-h")
    {
        println!("{HELP}");
        return ExitCode::SUCCESS;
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
