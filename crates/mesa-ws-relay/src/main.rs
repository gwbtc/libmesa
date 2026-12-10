//! `mesa-ws-relay`: parse arguments and run the relay. See doc/26 §6.

use mesa_ws_relay::{Config, Log, Relay, USAGE};

fn main() {
    let config = match Config::parse(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) if e == "help" => {
            println!("{USAGE}");
            return;
        }
        Err(e) => {
            eprintln!("mesa-ws-relay: {e}\n{USAGE}");
            std::process::exit(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mesa-ws-relay: runtime: {e}");
            std::process::exit(1);
        }
    };
    if let Err(e) = runtime.block_on(serve(config)) {
        eprintln!("mesa-ws-relay: {e}");
        std::process::exit(1);
    }
}

/// Bind and serve. With `--allow-file`, SIGHUP re-reads the file. The signal
/// handler is installed before the `listen` line is printed, so a supervisor
/// that waits for that line can send SIGHUP at once. Without `--allow-file`
/// SIGHUP keeps its default action.
async fn serve(config: Config) -> std::io::Result<()> {
    #[cfg(unix)]
    let hangup = match config.allow_file {
        Some(_) => Some(tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::hangup(),
        )?),
        None => None,
    };
    let relay = Relay::bind(config, Log::stdout()).await?;
    #[cfg(unix)]
    if let Some(mut hangup) = hangup {
        let reload = relay.reload_handle();
        tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                // Logged as an `allow` event either way; a bad file keeps
                // the list in force.
                let _ = reload.reload();
            }
        });
    }
    relay.serve(shutdown_signal()).await
}

/// Resolves on SIGINT or SIGTERM.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
