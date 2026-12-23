//! WF36: a fetch of the A/B props that was applied hands its props on, each
//! fetch its own; one that failed, or whose connection was replaced meanwhile,
//! says nothing and changes nothing; and a connection that outlasts the refresh
//! interval the server stated fetches them again.

use super::*;

use crate::test_utils::{
    TestEventCollector, answer_iq, create_iq_test_client, decode_sent_iq, poll_until,
};
use crate::transport::mock::CapturingMockTransport;
use wacore::iq::abprops::web::{GROUP_HISTORY_MESSAGE_COUNT_LIMIT, TCTOKEN_NUM_BUCKETS};
use wacore::store::ab_props::AbPropsSnapshot;
use wacore_binary::Node;
use wacore_binary::builder::NodeBuilder;

/// The refresh interval the server's answers state, in seconds.
const REFRESH: u64 = 600;

/// The server's answer to the props request `id`: `props`, as a delta or whole.
fn answer(id: &str, delta: bool, props: &[(u32, &str)]) -> Node {
    let props = props.iter().map(|(code, value)| {
        NodeBuilder::new("prop")
            .attr("config_code", *code)
            .attr("config_value", *value)
            .build()
    });
    NodeBuilder::new("iq")
        .attr("from", "s.whatsapp.net")
        .attr("type", "result")
        .attr("id", id)
        .children([NodeBuilder::new("props")
            .attr("protocol", "1")
            .attr("hash", "h1")
            .attr("refresh", REFRESH)
            .attr("delta_update", if delta { "true" } else { "false" })
            .children(props)
            .build()])
        .build()
}

/// The server's refusal of the props request `id`.
fn refusal(id: &str) -> Node {
    NodeBuilder::new("iq")
        .attr("from", "s.whatsapp.net")
        .attr("type", "error")
        .attr("id", id)
        .children([NodeBuilder::new("error")
            .attr("code", "501")
            .attr("text", "feature-not-implemented")
            .build()])
        .build()
}

/// `fetch_props`, whose request is the transport's frame `frame`, answered with
/// what `respond` makes of the request's id.
async fn fetch(
    client: &Arc<Client>,
    transport: &Arc<CapturingMockTransport>,
    frame: usize,
    respond: impl FnOnce(&str) -> Node,
) -> Result<(), crate::request::IqError> {
    let fetching = tokio::spawn({
        let client = Arc::clone(client);
        async move { client.fetch_props().await }
    });
    let sent = decode_sent_iq(transport, frame).await;
    let id = sent
        .get()
        .get_attr("id")
        .expect("a request has an id")
        .as_str()
        .into_owned();
    answer_iq(client, &id, &respond(&id)).await;
    fetching.await.expect("the fetch ends")
}

/// The props of each `AbPropsUpdated` `collector` heard, in order.
fn told(collector: &TestEventCollector) -> Vec<AbPropsSnapshot> {
    collector
        .events()
        .iter()
        .filter_map(|event| match &**event {
            Event::AbPropsUpdated(update) => Some(update.props.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn an_applied_fetch_is_an_event_with_its_own_values() {
    let (client, transport) = create_iq_test_client().await;
    let collector = Arc::new(TestEventCollector::default());
    let _subscription = client.subscribe_handler(collector.clone());

    // The whole set; a delta, which merges; and one that changes nothing, an
    // applied fetch too.
    let limit = [(GROUP_HISTORY_MESSAGE_COUNT_LIMIT.code, "100")];
    let buckets = [(TCTOKEN_NUM_BUCKETS.code, "20")];
    for (frame, (delta, props)) in [(false, &limit[..]), (true, &buckets), (true, &[])]
        .into_iter()
        .enumerate()
    {
        fetch(&client, &transport, frame, |id| answer(id, delta, props))
            .await
            .expect("applied");
    }

    // Read once the last has landed: the first still says what it said, no
    // buckets (watched, and not among what the server sent) included.
    let told = told(&collector);
    let values: Vec<_> = told
        .iter()
        .map(|props| {
            (
                props.get(GROUP_HISTORY_MESSAGE_COUNT_LIMIT),
                props.get(TCTOKEN_NUM_BUCKETS),
            )
        })
        .collect();
    assert_eq!(
        values,
        [
            (Some("100"), None),
            (Some("100"), Some("20")),
            (Some("100"), Some("20")),
        ]
    );
    client.signal_shutdown_sync();
}

/// What a fetch writes to the device once its response is applied can wait; its
/// event doesn't wait with it, so no newer response's event overtakes it there.
#[tokio::test]
async fn an_event_does_not_wait_for_the_writes_after_it() {
    let (client, transport) = create_iq_test_client().await;
    let collector = Arc::new(TestEventCollector::default());
    let _subscription = client.subscribe_handler(collector.clone());

    let (held, holding) = futures::channel::oneshot::channel();
    let (release, released) = futures::channel::oneshot::channel::<()>();
    let device = tokio::spawn({
        let client = Arc::clone(&client);
        async move {
            client
                .persistence_manager
                .modify_device_async(|_| {
                    Box::pin(async move {
                        let _ = held.send(());
                        let _ = released.await;
                    })
                })
                .await
        }
    });
    holding.await.expect("the device is held");

    let mut fetching = Box::pin(fetch(&client, &transport, 0, |id| answer(id, false, &[])));
    let event = poll_until("the event", || !told(&collector).is_empty());
    tokio::select! {
        _ = &mut fetching => panic!("the response's hash waits for the device"),
        () = event => {}
    }
    release.send(()).expect("the device is still held");
    fetching.await.expect("applied");
    device.await.expect("the device was released");
    client.signal_shutdown_sync();
}

#[tokio::test]
async fn a_fetch_that_was_not_applied_is_no_event() {
    let (client, transport) = create_iq_test_client().await;
    let collector = Arc::new(TestEventCollector::default());
    let _subscription = client.subscribe_handler(collector.clone());

    let refused = fetch(&client, &transport, 0, refusal).await;
    assert!(refused.is_err(), "the server refused the request");
    assert_eq!(told(&collector).len(), 0);

    // The connection the fetch began on was replaced before its answer came.
    client.ab_props().begin_generation(u64::MAX).await;
    fetch(&client, &transport, 1, |id| {
        answer(
            id,
            false,
            &[(GROUP_HISTORY_MESSAGE_COUNT_LIMIT.code, "100")],
        )
    })
    .await
    .expect("a late answer is dropped, not an error");
    assert_eq!(told(&collector).len(), 0);
    assert_eq!(
        client
            .ab_props()
            .get(GROUP_HISTORY_MESSAGE_COUNT_LIMIT)
            .await,
        None
    );
    client.signal_shutdown_sync();
}

#[tokio::test]
async fn props_are_due_again_after_the_interval_their_response_stated() {
    let (client, transport) = create_iq_test_client().await;
    let generation = client.connection_generation.load(Ordering::Acquire);
    let refresh = Duration::from_secs(REFRESH);

    let before = client.runtime.monotonic_time();
    fetch(&client, &transport, 0, |id| answer(id, false, &[]))
        .await
        .expect("applied");
    let after = client.runtime.monotonic_time();
    let early = before + (refresh - Duration::from_nanos(1));
    assert!(!client.ab_props().take_due_refresh(generation, early));
    assert!(
        client
            .ab_props()
            .take_due_refresh(generation, after + refresh)
    );
    client.signal_shutdown_sync();
}

/// How many times a keepalive whose props are due asks for them, before its
/// unanswered pings end it.
async fn asked_on_the_keepalive(fetch_enabled: bool) -> usize {
    let (client, transport) = create_iq_test_client().await;
    client.set_ab_props_fetch(fetch_enabled);
    let generation = client.connection_generation.load(Ordering::Acquire);
    // Due already: tokio's clock is paused here, the client's is not.
    client
        .ab_props()
        .refresh_every(
            generation,
            Some(Duration::from_nanos(1)),
            wacore::time::Instant::ZERO,
        )
        .await;
    tokio::time::timeout(
        Duration::from_secs(600),
        client
            .clone()
            .keepalive_loop(client.connection_shutdown_signal(), generation),
    )
    .await
    .expect("unanswered pings end the loop");

    let mut asked = 0;
    for frame in 0..transport.sent_count() {
        let sent = decode_sent_iq(&transport, frame).await;
        asked += usize::from(sent.get().get_attr("xmlns").is_some_and(|ns| ns == "abt"));
    }
    asked
}

#[tokio::test(start_paused = true)]
async fn a_live_connection_fetches_its_due_props_again() {
    assert_ne!(asked_on_the_keepalive(true).await, 0);
    assert_eq!(
        asked_on_the_keepalive(false).await,
        0,
        "a client told not to fetch them doesn't on this path either"
    );
}
