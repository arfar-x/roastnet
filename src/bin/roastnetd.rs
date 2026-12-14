use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut config = PathBuf::from("/etc/roastnet/roastnet.yaml");
    let mut check_only = false;
    let mut print_rules = false;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => match args.next() {
                Some(p) => config = PathBuf::from(p),
                None => return usage(),
            },
            "--check-config" => check_only = true,
            "--print-rules" => print_rules = true,
            _ => return usage(),
        }
    }
    if print_rules {
        match roastnet::config::Config::load(&config) {
            Ok(c) => {
                print!("{}", roastnet::firewall::guard_rules(&c));
                print!("{}", roastnet::firewall::kill_rules(&c, unsafe { libc::getuid() }).replace("create table inet roastnet_kill", "create table inet roastnet_kill_preview"));
            }
            Err(e) => {
                eprintln!("invalid configuration: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    if check_only {
        match roastnet::config::Config::load(&config) {
            Ok(_) => println!("configuration is valid: {}", config.display()),
            Err(e) => {
                eprintln!("invalid configuration: {e}");
                std::process::exit(2);
            }
        }
        return;
    }
    if let Err(e) = roastnet::daemon::run(&config) {
        eprintln!("roastnetd: {e}");
        std::process::exit(1);
    }
}

fn usage() {
    eprintln!("usage: roastnetd [--config FILE] [--check-config | --print-rules]");
    std::process::exit(2);
}
