//! Minimal HTTP/1.1 client for the store's OTA endpoints (one request per
//! connection, `Connection: close`), over TCP or TLS with the uplink's CA.

use anyhow::{anyhow, bail, Context};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Largest response body accepted (probe objects are a few hundred KB).
const MAX_BODY: usize = 64 << 20;

pub async fn request(
    method: &str,
    url: &str,
    headers: &[(&str, String)],
    body: &[u8],
    tls: Option<&tokio_rustls::TlsConnector>,
) -> anyhow::Result<Response> {
    let uri: tokio_tungstenite::tungstenite::http::Uri = url.parse().with_context(|| format!("bad url {url}"))?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => bail!("{url}: only http and https are supported"),
    };
    let host = uri.host().context("url has no host")?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: edge-agent/{}\r\nContent-Length: {}\r\nConnection: close\r\n",
        uri.authority().map_or(host.as_str(), |a| a.as_str()),
        env!("CARGO_PKG_VERSION"),
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let fut = async {
        let tcp = TcpStream::connect((host.as_str(), port)).await?;
        if https {
            let tls = tls.ok_or_else(|| anyhow!("https needs a TLS configuration"))?;
            let name = rustls::pki_types::ServerName::try_from(host.clone())?;
            let mut s = tls.connect(name, tcp).await.context("TLS handshake")?;
            exchange(&mut s, head.as_bytes(), body).await
        } else {
            let mut s = tcp;
            exchange(&mut s, head.as_bytes(), body).await
        }
    };
    tokio::time::timeout(Duration::from_secs(60), fut).await.map_err(|_| anyhow!("{method} {url} timed out"))?
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, head: &[u8], body: &[u8]) -> anyhow::Result<Response> {
    s.write_all(head).await?;
    s.write_all(body).await?;
    s.flush().await?;
    let mut buf = Vec::new();
    s.take(MAX_BODY as u64 + 65_536).read_to_end(&mut buf).await?;
    parse_response(&buf)
}

fn parse_response(buf: &[u8]) -> anyhow::Result<Response> {
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("incomplete HTTP response"))?;
    let head = std::str::from_utf8(&buf[..split]).context("non-UTF-8 HTTP header")?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("bad HTTP status line"))?;
    let (mut length, mut chunked) = (None, false);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = v.trim().parse::<usize>().ok(),
                "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
                _ => {}
            }
        }
    }
    let raw = &buf[split + 4..];
    let body = if chunked {
        let mut out = Vec::new();
        let mut rest = raw;
        loop {
            let eol = rest.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("bad chunk"))?;
            let size = usize::from_str_radix(std::str::from_utf8(&rest[..eol])?.split(';').next().unwrap_or("").trim(), 16)?;
            rest = &rest[eol + 2..];
            if size == 0 {
                break;
            }
            if rest.len() < size + 2 {
                bail!("truncated chunk");
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size + 2..];
        }
        out
    } else {
        match length {
            Some(n) if raw.len() < n => bail!("truncated body ({} of {n} bytes)", raw.len()),
            Some(n) => raw[..n].to_vec(),
            None => raw.to_vec(),
        }
    };
    if body.len() > MAX_BODY {
        bail!("response body too large");
    }
    Ok(Response { status, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_length_and_chunked_bodies() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello").unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"hello"[..]));
        let r = parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap();
        assert_eq!(r.body, b"abcde");
        assert_eq!(parse_response(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap().status, 204);
        assert!(parse_response(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nshort").is_err());
    }
}
