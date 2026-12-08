#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    lizard_mail_backend::http_api::run_command(std::env::args_os().skip(1)).await
}
