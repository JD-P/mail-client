//! Differential HTTP/1 request-head conformance between Hyper and the
//! independently verified strict parser extracted from httpd-rs.

use http_body_util::Full;
use hyper::body::{Body as _, Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, Version};
use hyper_util::rt::{TokioIo, TokioTimer};
use lizard_http1_kernel::{parse_request_head, BodyFraming, HttpVersion, ParsedHead};
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[derive(Debug, Eq, PartialEq)]
struct Observed {
    method: Vec<u8>,
    target: Vec<u8>,
    version: Version,
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    exact_body_length: Option<u64>,
}

impl Observed {
    fn from_hyper(request: &Request<Incoming>) -> Self {
        let mut headers = request
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect::<Vec<_>>();
        headers.sort();
        Self {
            method: request.method().as_str().as_bytes().to_vec(),
            target: request
                .uri()
                .path_and_query()
                .map(|value| value.as_str().as_bytes().to_vec())
                .unwrap_or_default(),
            version: request.version(),
            headers,
            exact_body_length: request.body().size_hint().exact(),
        }
    }

    fn from_kernel(head: &ParsedHead) -> Self {
        let mut headers = head.headers.clone();
        headers.sort();
        let mut target = head.raw_path.clone();
        if !head.query.is_empty() {
            target.push(b'?');
            target.extend_from_slice(&head.query);
        }
        Self {
            method: head.method.clone(),
            // Hyper exposes the selected origin-form path and query even
            // when the wire used absolute form. Compare that routing identity
            // with the kernel's independently split identity, not its retained
            // raw request-target evidence.
            target,
            version: match head.version {
                HttpVersion::Http10 => Version::HTTP_10,
                HttpVersion::Http11 => Version::HTTP_11,
            },
            headers,
            exact_body_length: match head.framing {
                BodyFraming::None => Some(0),
                BodyFraming::Length(length) => Some(length),
                BodyFraming::Chunked => None,
            },
        }
    }
}

async fn hyper_parse(raw: &[u8]) -> Option<Observed> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (send, receive) = oneshot::channel();
    let send = Arc::new(Mutex::new(Some(send)));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let service = service_fn(move |request: Request<Incoming>| {
            let send = send.clone();
            async move {
                if let Some(send) = send.lock().unwrap().take() {
                    let _ = send.send(Observed::from_hyper(&request));
                }
                Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            }
        });
        let _ = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(1))
            .max_buf_size(32 * 1024)
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });

    let mut client = TcpStream::connect(address).await.unwrap();
    client.write_all(raw).await.unwrap();
    client.shutdown().await.unwrap();
    let observed = tokio::time::timeout(Duration::from_secs(2), receive)
        .await
        .ok()
        .and_then(Result::ok);
    if observed.is_some() {
        // Give Hyper a chance to finish its response without making the test
        // depend on response parsing.
        let _ = client.ready(Interest::READABLE).await;
    }
    server.abort();
    observed
}

fn strict_parse(raw: &[u8]) -> Option<ParsedHead> {
    let end = raw.windows(4).position(|value| value == b"\r\n\r\n")? + 4;
    parse_request_head(&raw[..end], 8_190, 100, 8_190).ok()
}

struct Case {
    name: &'static str,
    raw: &'static [u8],
}

// These cases are distilled from httpd-rs's verified-parser regression
// corpus and its HTTP desynchronization review. Original source revision:
// 3a61f6e7907ad0bfd58f0b7624fd8e2785328e78.
const CASES: &[Case] = &[
    Case {
        name: "canonical_get",
        raw: b"GET /v1/rpc/accounts/list?x=1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "canonical_content_length",
        raw: b"POST /v1/pairing/redeem HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    },
    Case {
        name: "canonical_chunked",
        raw: b"POST /v1/pairing/redeem HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
    },
    Case {
        name: "http_10_without_host",
        raw: b"GET / HTTP/1.0\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "options_asterisk",
        raw: b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "leading_empty_line",
        raw: b"\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "equal_duplicate_content_length",
        raw: b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    },
    Case {
        name: "content_length_list",
        raw: b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2, 2\r\nConnection: close\r\n\r\n{}",
    },
    Case {
        name: "content_length_and_transfer_encoding",
        raw: b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    },
    Case {
        name: "duplicate_transfer_encoding",
        raw: b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
    },
    Case {
        name: "trailing_empty_transfer_coding",
        raw: b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked,\r\nConnection: close\r\n\r\n0\r\n\r\n",
    },
    Case {
        name: "obsolete_header_folding",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: one\r\n two\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "whitespace_before_colon",
        raw: b"GET / HTTP/1.1\r\nHost : localhost\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "bare_lf",
        raw: b"GET / HTTP/1.1\nHost: localhost\nConnection: close\n\n",
    },
    Case {
        name: "proxy_connection",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nProxy-Connection: close\r\n\r\n",
    },
    Case {
        name: "duplicate_connection",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "unknown_connection_nomination",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: x-hop, close\r\nX-Hop: value\r\n\r\n",
    },
    Case {
        name: "unnominated_te_trailers",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nTE: trailers\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "unsupported_expectation",
        raw: b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: other\r\nConnection: close\r\n\r\n{}",
    },
    Case {
        name: "duplicate_host",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nHost: example.test\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "missing_http_11_host",
        raw: b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "fragment_in_target",
        raw: b"GET /path#fragment HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "absolute_form_target",
        raw: b"GET http://localhost/path HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    },
    Case {
        name: "nul_in_header",
        raw: b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Test: a\0b\r\nConnection: close\r\n\r\n",
    },
];

#[tokio::test]
async fn strict_acceptance_is_a_semantic_subset_of_hyper() {
    let mut differentials = Vec::new();
    for case in CASES {
        let strict = strict_parse(case.raw);
        let hyper = hyper_parse(case.raw).await;
        if let Some(strict) = strict.as_ref() {
            assert_eq!(
                hyper.as_ref(),
                Some(&Observed::from_kernel(strict)),
                "strict and Hyper semantics diverged for {}",
                case.name,
            );
        } else if hyper.is_some() {
            differentials.push(case.name);
        }
    }
    // This list is security evidence, not an allow-list. It freezes every
    // place in the corpus where Hyper currently accepts a head that the
    // stricter verified oracle rejects, so a dependency update cannot widen
    // or silently normalize the boundary without review.
    assert_eq!(
        differentials,
        [
            "leading_empty_line",
            "equal_duplicate_content_length",
            "content_length_and_transfer_encoding",
            "duplicate_transfer_encoding",
            "bare_lf",
            "proxy_connection",
            "duplicate_connection",
            "unknown_connection_nomination",
            "unnominated_te_trailers",
            "unsupported_expectation",
            "duplicate_host",
            "missing_http_11_host",
            "fragment_in_target",
        ]
    );
}
