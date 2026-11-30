//! Server-Sent Events (`GET /api/events`) for live daemon state updates.
//!
//! Streams lightweight `event: state` JSON frames whenever the daemon publishes
//! a new configuration revision, apply result, public IP, resolved DNS name, or
//! Headscale tailnet view. Uses a bounded channel implementing
//! [`hyper::body::Body`] directly so no extra streaming crate is needed.

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use hyper::body::Frame;
use tokio::sync::mpsc;

use crate::types::StateEventDto;

use super::auth::require_auth;
use super::security::{
    extract_cookie, json_error, now_unix_secs, security_headers, SESSION_COOKIE,
};
use super::{GuiState, StateEvent};

const SSE_KEEPALIVE: Duration = Duration::from_secs(25);
const SSE_SEND_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_CHANNEL_CAPACITY: usize = 16;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl hyper::body::Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn format_state_event(ev: &StateEvent) -> Bytes {
    let dto = StateEventDto {
        seq: ev.seq,
        revision: ev.revision,
        apply_error: ev.apply_error.clone(),
    };
    let json = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".to_string());
    Bytes::from(format!("event: state\ndata: {json}\n\n"))
}

async fn send_frame(tx: &mpsc::Sender<Bytes>, frame: Bytes) -> bool {
    tokio::select! {
        biased;
        _ = tx.closed() => false,
        res = tokio::time::timeout(SSE_SEND_TIMEOUT, tx.send(frame)) => {
            matches!(res, Ok(Ok(())))
        }
    }
}

async fn session_still_valid(state: &GuiState, session_token: Option<&str>) -> bool {
    let Some(tok) = session_token else {
        return true;
    };
    state
        .auth
        .validate_session(tok, now_unix_secs())
        .await
        .ok()
        .flatten()
        .is_some()
}

pub(crate) async fn api_events(State(state): State<GuiState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&state, &headers).await {
        return resp;
    }

    let Ok(permit) = Arc::clone(&state.sse_slots).try_acquire_owned() else {
        let mut resp = json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Too many live event streams open; try again shortly.",
        );
        resp.headers_mut().insert(
            HeaderName::from_static("retry-after"),
            HeaderValue::from_static("5"),
        );
        return resp;
    };

    let session_token = extract_cookie(&headers, SESSION_COOKIE).map(str::to_string);
    let (tx, rx) = mpsc::channel::<Bytes>(SSE_CHANNEL_CAPACITY);

    let state_bg = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        if !send_frame(&tx, Bytes::from_static(b"retry: 3000\n\n")).await {
            return;
        }

        let Some(mut sub) = state_bg.backend.subscribe() else {
            if let Some(view) = state_bg.backend.snapshot() {
                let ev = StateEvent {
                    seq: 1,
                    revision: view.revision,
                    apply_error: view.apply_error,
                };
                let _ = send_frame(&tx, format_state_event(&ev)).await;
            }
            return;
        };

        let initial = sub.borrow_and_update().clone();
        if !send_frame(&tx, format_state_event(&initial)).await {
            return;
        }

        let mut keepalive = tokio::time::interval(SSE_KEEPALIVE);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate first tick.
        keepalive.tick().await;
        let mut last_validated = Instant::now();

        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => return,
                _ = keepalive.tick() => {
                    if !session_still_valid(&state_bg, session_token.as_deref()).await {
                        let _ = send_frame(
                            &tx,
                            Bytes::from_static(b"event: auth_expired\ndata: {}\n\n"),
                        )
                        .await;
                        return;
                    }
                    last_validated = Instant::now();
                    if !send_frame(&tx, Bytes::from_static(b": keepalive\n\n")).await {
                        return;
                    }
                }
                changed = sub.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if last_validated.elapsed() >= SSE_KEEPALIVE {
                        if !session_still_valid(&state_bg, session_token.as_deref()).await {
                            let _ = send_frame(
                                &tx,
                                Bytes::from_static(b"event: auth_expired\ndata: {}\n\n"),
                            )
                            .await;
                            return;
                        }
                        last_validated = Instant::now();
                    }
                    let ev = sub.borrow_and_update().clone();
                    if !send_frame(&tx, format_state_event(&ev)).await {
                        return;
                    }
                }
            }
        }
    });

    let mut resp = (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/event-stream; charset=utf-8")],
        Body::new(ChannelBody { rx }),
    )
        .into_response();
    security_headers(resp.headers_mut(), "no-store");
    resp.headers_mut().insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    resp
}
