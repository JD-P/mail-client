fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("worker-stdio") => return lizard::runtime::run_worker_stdio(),
        Some("--version" | "-V") => {
            println!("lizard-mail-gui {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--help" | "-h") => {
            println!(
                "Lizard Mail desktop client\n\nUsage: lizard-mail-gui [--profile PATH]\n       lizard-mail-gui [PATH]"
            );
            return Ok(());
        }
        _ => {}
    }
    lizard_mail_gui::run()?;
    Ok(())
}
