//! Binary entrypoint for `postie`.

#![forbid(unsafe_code)]

fn main() {
    let code = postie::run_cli(std::env::args().skip(1));
    std::process::exit(code);
}
