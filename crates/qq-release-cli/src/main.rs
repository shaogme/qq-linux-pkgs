mod cli;
mod support;

use std::process::ExitCode;

use cli::Cli;

#[tokio::main]
async fn main() -> ExitCode {
    Cli::entry().await
}
