use std::time::Duration;

use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::{conn::auto::Builder, graceful::GracefulShutdown},
    service::TowerToHyperService,
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use warp::{Filter, Reply};

pub(super) fn acceptor(pem: server_conf::ListenTlsPem) -> anyhow::Result<TlsAcceptor> {
    Ok(tls_setup::server_acceptor(
        pem,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    )?)
}

pub(super) async fn serve<F>(
    routes: F,
    listener: TcpListener,
    tls: TlsAcceptor,
    shutdown: impl std::future::Future<Output = ()>,
) where
    F: Filter + Clone + Send + Sync + 'static,
    F::Extract: Reply,
{
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            biased;
            () = &mut shutdown => break,
            result = listener.accept() => result,
        };
        let (socket, peer) = match accepted {
            Ok(connection) => connection,
            Err(error) => {
                log::warn!("Warp accept failed: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let handshake = tls.accept(socket);
        let watcher = graceful.watcher();
        let service = TowerToHyperService::new(warp::service(routes.clone()));
        tokio::spawn(async move {
            let stream = match tokio::time::timeout(Duration::from_secs(10), handshake).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    log::warn!("TLS handshake from {peer} failed: {error}");
                    return;
                }
                Err(_) => {
                    log::warn!("TLS handshake from {peer} timed out");
                    return;
                }
            };
            let builder = Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
            if let Err(error) = watcher.watch(conn).await {
                log::debug!("HTTPS connection from {peer} failed: {error}");
            }
        });
    }
    drop(listener);
    graceful.shutdown().await;
}
