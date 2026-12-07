use super::{pair_profile, run_local, run_server, Access, Devices, ServerMode};
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const USAGE: &str = "Usage: lizard-mail-server [--remote | --local] --profile PATH [--port PORT]\n       lizard-mail-server --profile PATH add-device [--read-only | --admin] [--qr HTTPS_URL]\n       lizard-mail-server --profile PATH list-devices\n       lizard-mail-server --profile PATH revoke-device ID\n       lizard-mail-server --profile PATH pair HTTPS_URL DEVICE_NAME";

pub async fn run_command(arguments: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut args = arguments.into_iter();
    let mut profile = None;
    let mut mode = None;
    let mut port = None;
    let mut command = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            Some("--version" | "-V") => {
                println!("lizard-mail-server {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("--profile") if profile.is_none() => {
                profile = Some(PathBuf::from(args.next().ok_or("Missing profile path")?));
            }
            Some("--port") if port.is_none() => {
                port = Some(
                    args.next()
                        .and_then(|value| value.to_str()?.parse::<u16>().ok())
                        .ok_or("Invalid port")?,
                );
            }
            Some("--local" | "--remote") if mode.is_none() => {
                mode = Some(arg == OsStr::new("--local"));
            }
            Some("add-device" | "list-devices" | "revoke-device" | "pair") => {
                command = Some(arg);
                break;
            }
            _ => return Err(USAGE.into()),
        }
    }
    let profile = profile.ok_or(USAGE)?;
    match command.as_deref().and_then(OsStr::to_str) {
        Some("pair") if mode.is_none() && port.is_none() => {
            let origin = args
                .next()
                .and_then(|arg| arg.into_string().ok())
                .ok_or(USAGE)?;
            let label = args
                .next()
                .and_then(|arg| arg.into_string().ok())
                .ok_or(USAGE)?;
            if args.next().is_some() {
                return Err(USAGE.into());
            }
            let code = if io::stdin().is_terminal() {
                Zeroizing::new(rpassword::prompt_password("Pairing code: ")?)
            } else {
                let mut code = Zeroizing::new(String::new());
                io::stdin().read_line(&mut code)?;
                code
            };
            let code = if let Ok(mut link) = reqwest::Url::parse(code.trim()) {
                let invitation = link
                    .fragment()
                    .and_then(|fragment| fragment.strip_prefix("lizard-pair="))
                    .ok_or("Invalid pairing link")?
                    .to_owned();
                link.set_fragment(None);
                if link != super::client::remote_origin(&origin)? {
                    return Err("The pairing link points to a different backend".into());
                }
                invitation
            } else {
                code.trim().to_owned()
            };
            let device = pair_profile(&profile, &origin, code, label).await?;
            println!("Paired {} ({})", device.label, device.id);
            Ok(())
        }
        Some(command) if mode.is_none() && port.is_none() => {
            let devices = Devices::open(&profile).await?;
            match command {
                "add-device" => {
                    let mut access = None;
                    let mut origin = None;
                    while let Some(arg) = args.next() {
                        match arg.to_str() {
                            Some("--read-only") if access.is_none() => {
                                access = Some(Access::ReadOnly)
                            }
                            Some("--admin") if access.is_none() => access = Some(Access::Admin),
                            Some("--qr") if origin.is_none() => {
                                let url = args
                                    .next()
                                    .and_then(|arg| arg.into_string().ok())
                                    .ok_or(USAGE)?;
                                origin = Some(super::client::remote_origin(&url)?);
                            }
                            _ => return Err(USAGE.into()),
                        }
                    }
                    let code = devices.invite(access.unwrap_or(Access::ReadWrite)).await?;
                    println!("{code}");
                    if let Some(mut origin) = origin {
                        origin.set_fragment(Some(&format!("lizard-pair={code}")));
                        let qr = qrcode::QrCode::new(origin.as_str())?;
                        println!(
                            "{}",
                            qr.render::<qrcode::render::unicode::Dense1x2>().build()
                        );
                        println!("{origin}");
                    }
                }
                "list-devices" if args.next().is_none() => {
                    for device in devices.list().await? {
                        println!("{}\t{:?}\t{}", device.id, device.access, device.label);
                    }
                }
                "revoke-device" => {
                    let id = args.next().ok_or(USAGE)?;
                    if args.next().is_some() {
                        return Err(USAGE.into());
                    }
                    if !devices.revoke(id.to_str().ok_or(USAGE)?).await? {
                        return Err("Device does not exist".into());
                    }
                }
                _ => return Err(USAGE.into()),
            }
            Ok(())
        }
        Some(_) => Err(USAGE.into()),
        None if mode == Some(true) && port.is_none() => run_local(profile).await,
        None if mode == Some(true) => {
            Err("The local frontend always uses a dynamically allocated port".into())
        }
        None => {
            run_server(
                profile,
                SocketAddr::from((Ipv4Addr::LOCALHOST, port.unwrap_or(7391))),
                ServerMode::Remote,
            )
            .await
        }
    }
}
