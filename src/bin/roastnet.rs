use roastnet::proto::{format_status, request, Cmd, DEFAULT_SOCKET};
use std::net::IpAddr;
use std::path::PathBuf;

const HELP: &str = "usage: roastnet [--socket PATH] <command>

commands:
  status [--json]                      show the daemon state
  activate                             activate the kill switch
  deactivate                           deactivate (only if the exit IP matches the baseline)
  deactivate --accept-ip IP            deactivate and accept IP as the new baseline
  deactivate --force                   deactivate without any check
  confirm-baseline IP                  confirm the first baseline (IP must be the observed IP)
  recheck                              run an IP check now
  check-config FILE                    validate a configuration file";

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket = PathBuf::from(std::env::var("ROASTNET_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into()));
    if args.first().map(|a| a == "--socket").unwrap_or(false) {
        if args.len() < 2 {
            die(HELP);
        }
        socket = PathBuf::from(&args[1]);
        args.drain(..2);
    }
    let Some(cmd) = args.first().cloned() else { die(HELP) };
    let rest = &args[1..];
    let mut json = false;
    let result = match cmd.as_str() {
        "status" => {
            json = rest.iter().any(|a| a == "--json");
            request(&socket, Cmd::Status)
        }
        "activate" => request(&socket, Cmd::Activate),
        "recheck" => request(&socket, Cmd::Recheck),
        "deactivate" => {
            let mut accept_ip = None;
            let mut force = false;
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--force" => force = true,
                    "--accept-ip" => accept_ip = Some(parse_ip(it.next())),
                    _ => die(HELP),
                }
            }
            request(&socket, Cmd::Deactivate { accept_ip, force })
        }
        "confirm-baseline" => request(&socket, Cmd::ConfirmBaseline { ip: parse_ip(rest.first()) }),
        "check-config" => {
            let Some(f) = rest.first() else { die(HELP) };
            match roastnet::config::Config::load(std::path::Path::new(f)) {
                Ok(_) => println!("configuration is valid: {f}"),
                Err(e) => {
                    eprintln!("invalid configuration: {e}");
                    std::process::exit(2);
                }
            }
            return;
        }
        _ => die(HELP),
    };
    match result {
        Ok(s) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&s).unwrap());
            } else {
                print!("{}", format_status(&s));
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}

fn parse_ip(a: Option<&String>) -> IpAddr {
    match a.and_then(|s| s.parse().ok()) {
        Some(ip) => ip,
        None => die("an IP address is required"),
    }
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(2);
}
