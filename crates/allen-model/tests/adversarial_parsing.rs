//! Adversarial HTTP/1.1 framing, smuggling, and split multi-byte UTF-8 SSE parser tests.

#![forbid(unsafe_code)]

use allen_model::provider::{
    CompletionRequest, HttpUrl, Message, ModelProvider, ProviderErrorKind, ProviderPolicy, Role,
    SecretString, StaticKeyProvider, StreamEvent, WireProtocol,
};
use allen_model::transports::MultiProtocolHttpProvider;
use allen_types::session::{ContentBlock, ThinkingLevel};
use futures_util::StreamExt;
use std::num::NonZeroU32;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn req() -> CompletionRequest {
    CompletionRequest {
        request_id: "req-adv".into(),
        session_id: Some("sess-adv".into()),
        model_id: "gpt-4.1".into(),
        protocol: WireProtocol::OpenAiCompletions,
        messages: vec![Message {
            role: Role::User,
            content: vec![ContentBlock::text("test")],
        }],
        tools: vec![],
        max_output_tokens: NonZeroU32::new(64),
        temperature: None,
        thinking_level: ThinkingLevel::Off,
        response_format: None,
        policy: ProviderPolicy::default(),
    }
}

async fn drain_http_request(s: &mut tokio::net::TcpStream) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while let Ok(n) = s.read(&mut tmp).await {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = String::from_utf8_lossy(&buf[..pos]);
            let cl = hdr
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= pos + 4 + cl {
                break;
            }
        }
    }
}

#[tokio::test]
async fn sse_preserves_multibyte_utf8_split_byte_by_byte_across_tcp_chunks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload_text = "Launch 🚀 — 日本語 Café";
    let sse_full = format!(
        "data: {{\"id\":\"u1\",\"choices\":[{{\"delta\":{{\"content\":\"{payload_text}\"}},\"finish_reason\":\"stop\"}}]}}\n\ndata: [DONE]\n\n"
    );

    let srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            drain_http_request(&mut s).await;
            let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(head.as_bytes()).await;
            // Send 1 byte per chunk so every 2-, 3-, and 4-byte UTF-8 sequence is split across chunks!
            for b in sse_full.as_bytes() {
                let _ = s.write_all(b"1\r\n").await;
                let _ = s.write_all(&[*b]).await;
                let _ = s.write_all(b"\r\n").await;
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
            let _ = s.flush().await;
        }
    });

    let prov = MultiProtocolHttpProvider::new(
        "openai",
        HttpUrl::try_new(format!("http://{addr}")).unwrap(),
        Arc::new(StaticKeyProvider::new(
            SecretString::try_new("sk-utf8").unwrap(),
        )),
    );
    let events: Vec<_> = prov.stream(req()).collect().await;
    srv.abort();

    let done = events
        .iter()
        .find_map(|e| match e {
            StreamEvent::Done(r) => Some(r),
            _ => None,
        })
        .expect("must complete without UTF-8 corruption");
    assert_eq!(done.text(), payload_text);
    assert!(!done.text().contains('\u{FFFD}'));
}

#[tokio::test]
async fn http_client_rejects_conflicting_content_length_and_malformed_chunk_framing() {
    // 1. Conflicting duplicate Content-Length headers (response smuggling)
    let cases: &[(&str, &[u8])] = &[
        (
            "conflicting Content-Length",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 50\r\nConnection: close\r\n\r\nhello",
        ),
        (
            "non-numeric Content-Length",
            b"HTTP/1.1 200 OK\r\nContent-Length: bogus\r\nConnection: close\r\n\r\nhello",
        ),
        (
            "chunked hex overflow",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffffffff\r\nabc\r\n",
        ),
        (
            "chunked invalid hex",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ\r\nabc\r\n",
        ),
    ];

    for (label, raw_resp) in cases {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bytes = raw_resp.to_vec();
        let srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                drain_http_request(&mut s).await;
                let _ = s.write_all(&bytes).await;
                let _ = s.flush().await;
            }
        });

        let prov = MultiProtocolHttpProvider::new(
            "openai",
            HttpUrl::try_new(format!("http://{addr}")).unwrap(),
            Arc::new(StaticKeyProvider::new(
                SecretString::try_new("sk-smuggle").unwrap(),
            )),
        );
        let events: Vec<_> = prov.stream(req()).collect().await;
        srv.abort();

        let err = events
            .iter()
            .find_map(|e| match e {
                StreamEvent::Error(err) => Some(err),
                _ => None,
            })
            .unwrap_or_else(|| panic!("case '{label}' must produce StreamEvent::Error"));
        assert_eq!(
            err.kind,
            ProviderErrorKind::TransientUpstream,
            "case '{label}' produced unexpected error kind: {:?}",
            err
        );
    }
}
