//! The `ekabuild-builtins` binary; see the library docs for the contract.

fn main() {
    let code = ekabuild_builtins::main_with_args(std::env::args().collect());
    std::process::exit(code);
}
