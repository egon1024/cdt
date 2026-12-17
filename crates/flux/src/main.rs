use std::io::Write;

use flux::args::Cli;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() {
    let code = if let Err(err) = Cli::parse_and_run() {
        eprintln!("flux: {err}");
        1
    } else {
        0
    };
    // `process::exit` skips stdio destructors; stderr is block-buffered when redirected to a file.
    let _ = std::io::stderr().flush();
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}
