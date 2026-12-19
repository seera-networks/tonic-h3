# seera-axum-h3

> **This is a fork.** `seera-axum-h3` is SEERA Networks' fork of
> [`axum-h3`](https://crates.io/crates/axum-h3), maintained at
> [seera-networks/tonic-h3](https://github.com/seera-networks/tonic-h3). The
> upstream crate lives in [youyuanwu/tonic-h3](https://github.com/youyuanwu/tonic-h3).
>
> It is built on [`seera-h3-util`](../h3-util), the fork of `h3-util`, which:
>
> * adds an **`msquic-async`** backend, built on
>   [h3-msquic-async](https://github.com/masa-koz/msquic-async-rs);
> * builds on **[seera-h3](https://github.com/seera-networks/h3)**, a fork of
>   [hyperium/h3](https://github.com/hyperium/h3) carrying fixes not yet
>   released upstream, in place of `h3`, `h3-quinn` and `h3-datagram`.
>
> Because of the latter, **only the `quinn` and `msquic-async` backends of
> `seera-h3-util` build.** Its `s2n-quic`, `msquic` and `quiche` features
> depend on crates built against hyperium's `h3`, whose QUIC traits
> `seera-h3`'s do not satisfy, so enabling any of them fails to compile. Use
> upstream `axum-h3` and `h3-util` if you need those backends.

HTTP/3 server adapter for [axum](https://github.com/tokio-rs/axum) using the [seera-h3](https://github.com/seera-networks/h3) crate. Developed as part of [tonic-h3](https://github.com/youyuanwu/tonic-h3).

Serves an `axum::Router` over HTTP/3 by accepting QUIC connections from any [`seera-h3-util`](../h3-util) backend (via the `H3Acceptor` trait) and dispatching each request to the router. Each connection is served on its own task, and each request on that connection is spawned separately using a `SharedExec` executor (Tokio by default).

The concrete QUIC backend is chosen through `seera-h3-util`'s cargo features:

| Feature | Backend | Support |
|---------|---------|---------|
| `quinn` | [Quinn](https://github.com/quinn-rs/quinn) ([seera-h3-quinn](https://github.com/seera-networks/h3)) | **production** |
| `msquic-async` | [MsQuic](https://github.com/microsoft/msquic) ([h3-msquic-async](https://github.com/masa-koz/msquic-async-rs)) | experimental |
| `msquic` | [MsQuic](https://github.com/microsoft/msquic) ([msquic-h3](https://github.com/youyuanwu/msquic-h3)) | **does not build in this fork** |
| `s2n-quic` | [s2n-quic](https://github.com/aws/s2n-quic) ([s2n-quic-h3](https://github.com/aws/s2n-quic/tree/main/quic/s2n-quic-h3)) | **does not build in this fork** |
| `quiche` | [quiche](https://github.com/cloudflare/quiche) ([quiche-h3](https://github.com/youyuanwu/quiche-h3)) | **does not build in this fork** |

> **Note:** Only the **quinn** backend is supported for production use. The `msquic-async` backend is **experimental**. The `msquic`, `s2n-quic`, and `quiche` backends do not build in this fork (see above).

## Usage

```toml
[dependencies]
axum-h3 = { package = "seera-axum-h3", version = "0.0.7-p2" }
h3-util = { package = "seera-h3-util", version = "0.0.7-p3", default-features = false, features = ["quinn"] }
```

Renaming the dependencies to `axum-h3` and `h3-util` keeps the `axum_h3::` and `h3_util::` paths of upstream code working, as in the example below.

```rust,ignore
use axum::{routing::get, Router};
use axum_h3::H3Router;
use h3_util::server::H3Acceptor;

// `acceptor` is any `H3Acceptor` from an h3-util backend (e.g. quinn).
async fn serve<A: H3Acceptor>(acceptor: A) -> Result<(), h3_util::Error> {
    let app = Router::new().route("/", get(|| async { "hello over h3" }));
    H3Router::from(app).serve(acceptor).await
}
```

See [tests](../tonic-h3-tests/src/axum.rs) for runnable examples.

### Connection info

`serve_with_connect_info` attaches axum's `ConnectInfo<C>` to every request, as `into_make_service_with_connect_info` does for TCP. `C` is built once per connection from the backend's own handle to it (`quinn::Connection` or `msquic_async::Connection`) through `h3_util::server::H3Connected`. `std::net::SocketAddr` implements it for the peer's address; implement it for your own type to record something else.

```rust,ignore
use std::net::SocketAddr;
use axum::extract::ConnectInfo;

async fn handler(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> String {
    format!("hello, {addr}")
}

let app = Router::new().route("/", get(handler));
H3Router::from(app)
    .serve_with_connect_info::<SocketAddr, _>(acceptor) // e.g. H3QuinnAcceptor
    .await?;
```

QUIC connections can migrate to a new path, so a `SocketAddr` records the address at accept time. To read the current one, implement `H3Connected` for a type that keeps a clone of the connection handle (see [the tests](tests/connect_info.rs)).
