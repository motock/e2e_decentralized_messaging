//! Test-only WS listener built from a caller-supplied [`WsState`] (RELAY-AUTH-3).
//!
//! Lets an integration test set a field such as `enforce_mailbox_auth` and serve the
//! result over the wire. Production listeners are built by `serve_listener_with_stores`.

use std::sync::Arc;

use tokio::net::TcpListener;
use tracing::warn;

use super::{handle_connection, WsListenerHandle, WsState};

/// Start a WS listener on a random localhost port that serves `state`.
/// For testing only.
#[doc(hidden)]
pub async fn start_ws_listener_for_test_with_state(state: WsState) -> WsListenerHandle {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(state);

    let join = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((tcp_stream, peer_addr)) => {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let ws_stream = match tokio_tungstenite::accept_async(tcp_stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                warn!(peer = %peer_addr, "ws: handshake failed: {e}");
                                return;
                            }
                        };
                        handle_connection(ws_stream, state).await;
                    });
                }
                Err(e) => {
                    warn!("ws: accept error: {e}");
                    break;
                }
            }
        }
    });

    WsListenerHandle {
        addr,
        join: Some(join),
    }
}
