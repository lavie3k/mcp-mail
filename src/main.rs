mod aliases;
mod config;
mod imapc;
mod mcp;
mod text;
mod tools;
mod usage;

use std::sync::Arc;

#[tokio::main]
async fn main() {
    let cfg = match config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("mcp-mail: config: {}", e);
            std::process::exit(1);
        }
    };
    let store = match aliases::AliasStore::new(&cfg.data_dir) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("mcp-mail: store: {}", e);
            std::process::exit(1);
        }
    };

    let addr = cfg.addr.clone();
    let names: Vec<String> = cfg.accounts.iter().map(|a| a.name.clone()).collect();
    let state = Arc::new(mcp::AppState::new(cfg, store));

    log_line(&format!(
        "listening on {} accounts=[{}]",
        addr,
        names.join(" ")
    ));

    let bind = parse_bind(&addr);
    let listener = match tokio::net::TcpListener::bind(&bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("mcp-mail: listen: {}", e);
            std::process::exit(1);
        }
    };

    tokio::spawn(mcp::janitor(state.clone()));

    let app = mcp::router(state);
    if let Err(e) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        eprintln!("mcp-mail: listen: {}", e);
        std::process::exit(1);
    }
}

fn parse_bind(addr: &str) -> String {
    match addr.strip_prefix(':') {
        Some(port) => format!("0.0.0.0:{}", port),
        None => addr.to_string(),
    }
}

fn log_line(msg: &str) {
    println!(
        "mcp-mail: {} {}",
        chrono::Local::now().format("%Y/%m/%d %H:%M:%S"),
        msg
    );
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {},
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}
