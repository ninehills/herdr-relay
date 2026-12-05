use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};

use crate::error::CoreError;
use crate::tls::build_client_tls_config;
use crate::types::{RelayUrl, SpkiFingerprint};

#[derive(Debug)]
pub enum WsTransport {
    Plain(TcpStream),
    ServerTls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    ClientTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for WsTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::ServerTls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
            Self::ClientTls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::ServerTls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
            Self::ClientTls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::ServerTls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
            Self::ClientTls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::ServerTls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
            Self::ClientTls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

pub type WsStream = WebSocketStream<WsTransport>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsLimits {
    pub max_message_size: usize,
    pub max_frame_size: usize,
}

impl WsLimits {
    pub fn new(max_message_size: usize, max_frame_size: usize) -> Self {
        Self {
            max_message_size,
            max_frame_size,
        }
    }

    pub fn to_tungstenite_config(self) -> WebSocketConfig {
        let mut cfg = WebSocketConfig::default();
        cfg.max_message_size = Some(self.max_message_size);
        cfg.max_frame_size = Some(self.max_frame_size);
        cfg
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsHeartbeatConfig {
    pub ping_interval: Duration,
    pub pong_timeout: Duration,
}

impl WsHeartbeatConfig {
    pub fn new(ping_interval: Duration, pong_timeout: Duration) -> Self {
        Self {
            ping_interval,
            pong_timeout,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatAction {
    SendPing,
    TimedOut,
}

#[derive(Debug)]
pub struct HeartbeatState {
    config: WsHeartbeatConfig,
    awaiting_pong: bool,
    deadline: Instant,
}

impl HeartbeatState {
    pub fn new(config: WsHeartbeatConfig) -> Self {
        Self {
            config,
            awaiting_pong: false,
            deadline: Instant::now() + config.ping_interval,
        }
    }

    pub fn next_deadline(&self) -> Instant {
        self.deadline
    }

    pub fn on_pong(&mut self) {
        self.awaiting_pong = false;
        self.deadline = Instant::now() + self.config.ping_interval;
    }

    pub fn on_deadline(&mut self) -> HeartbeatAction {
        if self.awaiting_pong {
            return HeartbeatAction::TimedOut;
        }
        self.awaiting_pong = true;
        self.deadline = Instant::now() + self.config.pong_timeout;
        HeartbeatAction::SendPing
    }

    pub fn trigger_probe(&mut self, probe_timeout: Duration) -> bool {
        let target = Instant::now() + probe_timeout;
        if self.awaiting_pong {
            self.deadline = self.deadline.min(target);
            return false;
        }
        self.awaiting_pong = true;
        self.deadline = target;
        true
    }
}

pub fn close_frame(code: u16, reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Library(code),
        reason: reason.into(),
    }))
}

pub fn close_going_away(reason: &'static str) -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Away,
        reason: reason.into(),
    }))
}

pub async fn connect_wss(
    relay_url: &RelayUrl,
    endpoint_path: &str,
    expected_fp: Option<&SpkiFingerprint>,
    limits: WsLimits,
    connect_timeout: Duration,
) -> Result<WsStream, CoreError> {
    let tls_config = build_client_tls_config(expected_fp)?;
    let (host, port) = relay_url.tcp_target()?;
    let server_name = relay_url.server_name()?;
    let uri = relay_url.endpoint_uri(endpoint_path)?;

    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| CoreError::Timeout("wss tcp connect"))??;
    tcp.set_nodelay(true)?;

    let connector = TlsConnector::from(tls_config);
    let tls_stream = tokio::time::timeout(connect_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| CoreError::Timeout("wss tls handshake"))?
        .map_err(|err| CoreError::Tls(format!("wss tls handshake failed: {err}")))?;

    let transport = WsTransport::ClientTls(Box::new(tls_stream));
    let ws_cfg = limits.to_tungstenite_config();
    let (ws, _) = tokio::time::timeout(
        connect_timeout,
        tokio_tungstenite::client_async_with_config(uri, transport, Some(ws_cfg)),
    )
    .await
    .map_err(|_| CoreError::Timeout("wss upgrade"))?
    .map_err(Box::new)?;
    Ok(ws)
}

pub async fn send_json<S, T>(sink: &mut S, msg: &T) -> Result<(), CoreError>
where
    S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    T: Serialize + Sync,
{
    let text = serde_json::to_string(msg)?;
    sink.send(Message::Text(text.into()))
        .await
        .map_err(Box::new)?;
    Ok(())
}

pub async fn send_json_timeout<S, T>(
    sink: &mut S,
    msg: &T,
    timeout: Duration,
) -> Result<(), CoreError>
where
    S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    T: Serialize + Sync,
{
    tokio::time::timeout(timeout, send_json(sink, msg))
        .await
        .map_err(|_| CoreError::Timeout("sending JSON websocket frame"))?
}

pub async fn send_binary<S>(sink: &mut S, payload: Vec<u8>) -> Result<(), CoreError>
where
    S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    sink.send(Message::Binary(Bytes::from(payload)))
        .await
        .map_err(Box::new)?;
    Ok(())
}

pub async fn send_binary_timeout<S>(
    sink: &mut S,
    payload: Vec<u8>,
    timeout: Duration,
) -> Result<(), CoreError>
where
    S: Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    tokio::time::timeout(timeout, send_binary(sink, payload))
        .await
        .map_err(|_| CoreError::Timeout("sending binary websocket frame"))?
}

fn close_error_from_frame(frame: Option<CloseFrame>) -> CoreError {
    if let Some(cf) = frame
        && let CloseCode::Library(code) = cf.code
    {
        return CoreError::ClosedWithCode {
            code,
            reason: cf.reason.to_string(),
        };
    }
    CoreError::Closed("peer closed websocket")
}

async fn recv_json_inner<S, T>(ws: &mut S) -> Result<T, CoreError>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
    T: DeserializeOwned,
{
    while let Some(frame) = ws.next().await {
        match frame.map_err(Box::new)? {
            Message::Text(text) => return Ok(serde_json::from_str::<T>(text.as_str())?),
            Message::Ping(data) => ws.send(Message::Pong(data)).await.map_err(Box::new)?,
            Message::Pong(_) => {}
            Message::Close(frame) => return Err(close_error_from_frame(frame)),
            Message::Binary(_) | Message::Frame(_) => {
                return Err(CoreError::InvalidFrame(
                    "expected JSON text frame, received binary frame".to_owned(),
                ));
            }
        }
    }
    Err(CoreError::Closed("websocket stream ended"))
}

pub async fn recv_json<S, T>(ws: &mut S, timeout: Duration) -> Result<T, CoreError>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
    T: DeserializeOwned,
{
    tokio::time::timeout(timeout, recv_json_inner(ws))
        .await
        .map_err(|_| CoreError::Timeout("waiting for JSON websocket frame"))?
}

async fn recv_binary_inner<S>(ws: &mut S) -> Result<Bytes, CoreError>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    while let Some(frame) = ws.next().await {
        match frame.map_err(Box::new)? {
            Message::Binary(data) => return Ok(data),
            Message::Ping(data) => ws.send(Message::Pong(data)).await.map_err(Box::new)?,
            Message::Pong(_) => {}
            Message::Close(frame) => return Err(close_error_from_frame(frame)),
            Message::Text(_) | Message::Frame(_) => {
                return Err(CoreError::InvalidFrame(
                    "expected binary frame, received text frame".to_owned(),
                ));
            }
        }
    }
    Err(CoreError::Closed("websocket stream ended"))
}

pub async fn recv_binary<S>(ws: &mut S, timeout: Duration) -> Result<Bytes, CoreError>
where
    S: Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin,
{
    tokio::time::timeout(timeout, recv_binary_inner(ws))
        .await
        .map_err(|_| CoreError::Timeout("waiting for binary websocket frame"))?
}
