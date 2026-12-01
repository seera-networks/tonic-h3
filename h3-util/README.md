# seera-h3-util

> **This is a fork.** `seera-h3-util` is SEERA Networks' fork of
> [`h3-util`](https://crates.io/crates/h3-util), maintained at
> [seera-networks/tonic-h3](https://github.com/seera-networks/tonic-h3). The
> upstream crate lives in [youyuanwu/tonic-h3](https://github.com/youyuanwu/tonic-h3).
>
> The fork exists for two reasons:
>
> * It adds an **`msquic-async`** backend, built on
>   [h3-msquic-async](https://github.com/masa-koz/msquic-async-rs).
> * It builds on **[seera-h3](https://github.com/seera-networks/h3)**, a fork of
>   [hyperium/h3](https://github.com/hyperium/h3) carrying fixes not yet
>   released upstream, in place of `h3`, `h3-quinn` and `h3-datagram`.
>
> Because of the second point, **only the `quinn` and `msquic-async` features
> build.** The `s2n-quic`, `msquic` and `quiche` features depend on crates
> built against hyperium's `h3`, whose QUIC traits `seera-h3`'s do not
> satisfy; they are kept so the code stays close to upstream, but enabling any
> of them fails to compile. Use upstream `h3-util` if you need those backends.

HTTP/3 server and client utilities used by [`tonic-h3`](https://github.com/youyuanwu/tonic-h3) and `axum-h3`.

This crate abstracts QUIC transports behind two traits so the same HTTP/3 server and client code can run over any supported backend:

* `client::H3Connector` — establishes client-side QUIC connections.
* `server::H3Acceptor` — accepts server-side QUIC connections.

On the client side, `client::H3Channel` wraps an `H3Connector` into a `tower::Service` / `tonic`-compatible channel that transparently (re)connects when the underlying HTTP/3 driver ends.

## Backends

Each backend is gated behind a cargo feature and provides its own `H3Connector` / `H3Acceptor` implementations:

| Feature | Backend | Support |
|---------|---------|---------|
| `quinn` | [Quinn](https://github.com/quinn-rs/quinn) ([seera-h3-quinn](https://github.com/seera-networks/h3)) | **production** |
| `msquic-async` | [MsQuic](https://github.com/microsoft/msquic) ([h3-msquic-async](https://github.com/masa-koz/msquic-async-rs)) | experimental |
| `msquic` | [MsQuic](https://github.com/microsoft/msquic) ([msquic-h3](https://github.com/youyuanwu/msquic-h3)) | **does not build in this fork** |
| `s2n-quic` | [s2n-quic](https://github.com/aws/s2n-quic) ([s2n-quic-h3](https://github.com/aws/s2n-quic/tree/main/quic/s2n-quic-h3)) | **does not build in this fork** |
| `quiche` | [quiche](https://github.com/cloudflare/quiche) ([quiche-h3](https://github.com/youyuanwu/quiche-h3)) | **does not build in this fork** |

No backend is enabled by default; enable the one you need.

> **Note:** Only the **quinn** backend is supported for production use. The `msquic-async` backend is **experimental**. The `msquic`, `s2n-quic`, and `quiche` backends do not build in this fork (see above); upstream they are experimental, with known limitations — for example, they do not release the listening UDP socket promptly on server shutdown, so a server cannot immediately rebind the same port.

## Usage

```toml
[dependencies]
h3-util = { package = "seera-h3-util", version = "0.0.7-p1", default-features = false, features = ["quinn"] }
```

Renaming the dependency to `h3-util` keeps the `h3_util::` paths of upstream code working. Where your own code names `h3` types, depend on `seera-h3` (renamed to `h3` the same way) rather than `h3`, so that they are the same types this crate uses.
