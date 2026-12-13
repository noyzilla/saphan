fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(saphan::cli::run_cli(&args));
}
