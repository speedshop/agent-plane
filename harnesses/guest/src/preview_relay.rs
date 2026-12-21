use anyhow::{Context, Result, ensure};
use std::{process::ExitCode, time::Duration};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub fn run(args: &[&str]) -> Result<ExitCode> {
    ensure!(args.len() == 1, "usage: preview-relay <port>");
    let port: u16 = args[0].parse().context("invalid preview port")?;
    ensure!(port != 0, "preview port must be non-zero");

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async move {
            let target = timeout(
                Duration::from_secs(5),
                TcpStream::connect(("127.0.0.1", port)),
            )
            .await
            .context("timed out connecting to preview target")??;

            let (mut target_rx, mut target_tx) = target.into_split();
            let upload = tokio::spawn(async move {
                let mut stdin = io::stdin();
                let mut buf = [0u8; 16_384];
                loop {
                    match stdin.read(&mut buf).await {
                        Ok(0) => {
                            let _ = target_tx.shutdown().await;
                            break;
                        }
                        Ok(n) => {
                            if target_tx.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            let mut stdout = io::stdout();
            let mut buf = [0u8; 16_384];
            loop {
                let n = target_rx.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                stdout.write_all(&buf[..n]).await?;
                stdout.flush().await?;
            }
            upload.abort();
            Ok(ExitCode::SUCCESS)
        })
}
