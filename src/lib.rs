//! Roastnet: monitors the VPN exit IP and activates an nftables kill switch.
pub mod checker;
pub mod config;
pub mod daemon;
pub mod firewall;
pub mod monitor;
pub mod netinfo;
pub mod proto;
pub mod state;
