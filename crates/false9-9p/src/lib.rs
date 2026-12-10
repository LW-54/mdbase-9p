#![forbid(unsafe_code)]

//! `false9-9p`: pure-Rust, zero-`unsafe` dual `9P2000` + `9P2000.L` server and wire codec
//! backing [`false9::Service`] over Unix sockets, TCP, stdio, and WebSocket binary frames.

pub mod client;
pub mod session;
pub mod transport;
pub mod wire;

pub use client::{Proxy9pDialer, Proxy9pService};

pub use session::{FrameWriter, Session};
#[cfg(unix)]
pub use transport::serve_unix;
pub use transport::{
    serve_stdio, serve_stdio_with_aname, serve_stream, serve_tcp, serve_tcp_with_listener,
    serve_ws, serve_ws_with_listener,
};
