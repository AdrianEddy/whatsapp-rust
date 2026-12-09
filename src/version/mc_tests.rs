//! WF18: the two ways the version fetch fails without an error status reach the
//! caller typed, through the connect they are for. A source that never answered
//! carries the HTTP client's own error; one that answered without the version
//! carries [`VersionShapeError`], and neither passes for the other.
//!
//! WF35: the fetch asks for the service worker with the query of the page the
//! client presents as (`ClientBuilder::with_page_query`), as the page registers
//! it, and for the bare `sw.js` without one.

use super::*;
use crate::client::{Client, ConnectError};
use crate::error::ErrorChainExt;
use crate::http::HttpResponse;
use crate::transport::mock::MockTransportFactory;
use std::error::Error;
use wacore::store::in_memory::InMemoryBackend;

/// An HTTP client's own error: the kind it reports a failed exchange as.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("no address for the host")]
struct NoAddress;

/// What the version's source does.
enum Source {
    Unreachable,
    Answers(&'static [u8]),
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl HttpClient for Source {
    async fn execute(&self, _request: HttpRequest) -> Result<HttpResponse> {
        match self {
            Self::Unreachable => Err(anyhow::Error::new(NoAddress).context("dial")),
            Self::Answers(body) => Ok(HttpResponse::new(200, body.to_vec())),
        }
    }
}

/// A source that keeps the URL of every request it is asked.
struct Recording {
    source: Source,
    asked: std::sync::Mutex<Vec<String>>,
}

#[cfg_attr(target_arch = "wasm32", async_trait::async_trait(?Send))]
#[cfg_attr(not(target_arch = "wasm32"), async_trait::async_trait)]
impl HttpClient for Recording {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse> {
        self.asked.lock().unwrap().push(request.url.clone());
        self.source.execute(request).await
    }
}

/// How a client's first connect fails over `source`.
async fn connect(source: Source) -> ConnectError {
    connect_as(source, None).await.0
}

/// How the first connect of a client whose page carries `page_query` fails
/// over `source`, and the URLs it asked the source for.
async fn connect_as(source: Source, page_query: Option<&str>) -> (ConnectError, Vec<String>) {
    let persistence = PersistenceManager::new(Arc::new(InMemoryBackend::new()))
        .await
        .expect("persistence manager should initialize");
    let http = Arc::new(Recording {
        source,
        asked: std::sync::Mutex::new(Vec::new()),
    });
    let mut builder = Client::builder()
        .with_runtime(crate::runtime_impl::TokioRuntime)
        .with_persistence_manager(Arc::new(persistence))
        .with_transport_factory(MockTransportFactory::new())
        .with_http_client_arc(http.clone());
    if let Some(query) = page_query {
        builder = builder.with_page_query(query);
    }
    let client = builder
        .build()
        .await
        .expect("test client should build")
        .into_client();
    let error = match client.connect().await {
        Err(error @ ConnectError::Version(_)) => error,
        Err(other) => panic!("expected a version failure, got {other:?}"),
        Ok(_) => panic!("a connect without a version must fail"),
    };
    let asked = std::mem::take(&mut *http.asked.lock().unwrap());
    (error, asked)
}

fn shape(error: &ConnectError) -> Option<&VersionShapeError> {
    error
        .sources()
        .find_map(|cause| cause.downcast_ref::<VersionShapeError>())
}

#[tokio::test]
async fn an_unreachable_source_keeps_the_http_clients_error() {
    let error = connect(Source::Unreachable).await;
    let cause = error
        .sources()
        .find_map(|cause: &(dyn Error + 'static)| cause.downcast_ref::<NoAddress>());
    assert_eq!(cause, Some(&NoAddress));
    assert!(shape(&error).is_none(), "{error:?}");
    assert_eq!(error.http_status(), None);
    // The chain still says which request failed, and how.
    let ConnectError::Version(fetch) = &error else {
        unreachable!("checked by `connect`")
    };
    assert_eq!(
        format!("{fetch:#}"),
        format!(
            "Failed to fetch latest WhatsApp version: HTTP request to {} failed: dial: {NoAddress}",
            version_source().url
        ),
    );
}

#[tokio::test]
async fn a_source_without_the_version_is_a_shape_failure() {
    let error = connect(Source::Answers(b"self.importScripts('/none');")).await;
    assert!(
        matches!(
            shape(&error),
            Some(VersionShapeError::Field { field, url })
                if *field == version_source().field && *url == version_source().url
        ),
        "{error:?}"
    );
    assert_eq!(error.http_status(), None);

    let error = connect(Source::Answers(&[0xff, 0xfe, 0xfd])).await;
    assert!(
        matches!(
            shape(&error),
            Some(VersionShapeError::Body { url, .. }) if *url == version_source().url
        ),
        "{error:?}"
    );
}

/// What a source answers with decides the connect; a version it does carry is
/// no failure of either kind.
#[tokio::test]
async fn a_source_with_the_version_is_no_failure() {
    let http_client: Arc<dyn HttpClient> = Arc::new(Source::Answers(b"client_revision:12345;"));
    let version = fetch_latest_app_version(&http_client)
        .await
        .expect("the version is there");
    assert_eq!(version.2, 12345);
}

/// WF35: a client whose page carries a query (WhatsApp for Windows' launch URL)
/// asks for the service worker with it, as the page registers it; one without,
/// or with an empty one, asks for the bare `sw.js`. A failure still names the
/// source by its own URL.
#[cfg(not(target_family = "wasm"))]
#[tokio::test]
async fn the_version_fetch_carries_the_page_query() {
    const QUERY: &str = "windows=1&osBuild=26300&windowsBuild=264701";
    for (query, url) in [
        (Some(QUERY), format!("{}?{QUERY}", SW_SOURCE.url)),
        (Some(""), SW_SOURCE.url.to_owned()),
        (None, SW_SOURCE.url.to_owned()),
    ] {
        let (error, asked) = connect_as(Source::Unreachable, query).await;
        assert_eq!(asked, [url], "{query:?}");
        let ConnectError::Version(fetch) = &error else {
            unreachable!("checked by `connect_as`")
        };
        assert_eq!(
            format!("{fetch:#}"),
            format!(
                "Failed to fetch latest WhatsApp version: HTTP request to {} failed: dial: {NoAddress}",
                SW_SOURCE.url
            ),
            "{query:?}"
        );
    }
}

/// Only the service worker takes the page's query: the wasm build's source is
/// another site's script, which no page's query reaches.
#[test]
fn only_the_service_worker_takes_the_page_query() {
    assert_eq!(
        source_url(&SW_SOURCE, Some("windows=1")),
        "https://web.whatsapp.com/sw.js?windows=1"
    );
    assert_eq!(source_url(&SW_SOURCE, Some("")), SW_SOURCE.url);
    assert_eq!(source_url(&SW_SOURCE, None), SW_SOURCE.url);
    assert_eq!(source_url(&SDK_SOURCE, Some("windows=1")), SDK_SOURCE.url);
}
