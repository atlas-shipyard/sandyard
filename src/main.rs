//! Entry point for the `sandyard` binary.

fn main() {
    let code = sandyard::cli::parse_and_dispatch();
    std::process::exit(code);
}
