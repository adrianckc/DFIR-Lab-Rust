use std::env;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Usage: ai_reviewer OUTPUT\nReview four built-in synthetic rows only.";

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        [output] if !output.to_string_lossy().starts_with('-') || output == "-" => {
            dfir_lab::reviewer::run(Path::new(output))
        }
        [flag, output] if flag == "--" => dfir_lab::reviewer::run(Path::new(output)),
        _ => {
            eprintln!("{HELP}");
            ExitCode::from(2)
        }
    }
}
