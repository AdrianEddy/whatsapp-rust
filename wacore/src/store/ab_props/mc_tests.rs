//! WF36: a snapshot's value as the server sent it, or nothing; and when a
//! generation's props are due again.

use super::*;
use crate::iq::abprops::AbPropType;

/// An integer prop whose registry default is 16.
fn limit(code: u32) -> AbProp {
    AbProp {
        name: "test_limit",
        code,
        value_type: AbPropType::Int,
        default: AbDefault::Int(16),
    }
}

fn response<'a>(
    props: &'a [(u32, &'a str)],
) -> impl Iterator<Item = (u32, CompactString)> + use<'a> {
    props
        .iter()
        .map(|(code, value)| (*code, CompactString::from(*value)))
}

#[tokio::test]
async fn a_snapshot_holds_what_the_server_sent() {
    let cache = AbPropsCache::new();
    let watched: Vec<AbProp> = (1..=5).map(limit).collect();
    cache.watch_many(&watched).await;
    // Nothing fetched yet, where `get_int` answers the registry default.
    let before = cache.snapshot().await;
    assert_eq!(before.get(limit(1)), None);
    assert_eq!(before.get_int(limit(1)), Some(16));

    let sent = [(1, "100"), (2, "0"), (3, "-1"), (4, "sixteen"), (6, "5")];
    cache.apply_props(false, response(&sent)).await;
    let fetched = cache.snapshot().await;
    // As sent, a zero, a negative and a non-integer included: what they mean
    // is the reader's.
    assert_eq!(fetched.get(limit(1)), Some("100"));
    assert_eq!(fetched.get(limit(2)), Some("0"));
    assert_eq!(fetched.get(limit(3)), Some("-1"));
    assert_eq!(fetched.get(limit(4)), Some("sixteen"));
    // Watched but not sent; sent but not watched.
    assert_eq!(fetched.get(limit(5)), None);
    assert_eq!(fetched.get(limit(6)), None);

    // A later response changes the cache, not a snapshot taken before it.
    cache.apply_props(true, response(&[(1, "200")])).await;
    assert_eq!(cache.snapshot().await.get(limit(1)), Some("200"));
    assert_eq!(fetched.get(limit(1)), Some("100"));
    assert_eq!(before.get(limit(1)), None);
}

fn at(seconds: u64) -> Instant {
    Instant::ZERO + Duration::from_secs(seconds)
}

const HOUR: Option<Duration> = Some(Duration::from_secs(3600));

#[tokio::test]
async fn props_are_due_again_once_per_stated_interval() {
    let cache = AbPropsCache::new();
    cache.begin_generation(1).await;
    assert!(!cache.take_due_refresh(1, at(9999)), "nothing fetched yet");

    cache.refresh_every(1, HOUR, at(100)).await;
    assert!(!cache.take_due_refresh(1, at(3699)));
    assert!(cache.take_due_refresh(1, at(3700)));
    // Taken: a refresh that fails waits for the next interval, counted from
    // when this one was taken.
    assert!(!cache.take_due_refresh(1, at(3700)));
    assert!(!cache.take_due_refresh(1, at(7299)));
    assert!(cache.take_due_refresh(1, at(7300)));
    // The refresh's own response counts the interval from its arrival.
    cache.refresh_every(1, HOUR, at(7310)).await;
    assert!(!cache.take_due_refresh(1, at(10900)));
    assert!(cache.take_due_refresh(1, at(10910)));

    // A response that states no interval, or none to wait, ends it.
    cache.refresh_every(1, None, at(10920)).await;
    assert!(!cache.take_due_refresh(1, at(99999)));
    cache
        .refresh_every(1, Some(Duration::ZERO), at(10930))
        .await;
    assert!(!cache.take_due_refresh(1, at(99999)));
}

#[tokio::test]
async fn a_refresh_belongs_to_the_generation_it_was_stated_in() {
    let cache = AbPropsCache::new();
    cache.begin_generation(1).await;
    cache.refresh_every(1, HOUR, at(0)).await;
    assert!(!cache.take_due_refresh(2, at(3600)), "another's keepalive");

    // The next connection fetches on its own, so what the last one was told
    // no longer stands, and neither does a response that comes late.
    cache.begin_generation(2).await;
    assert!(!cache.take_due_refresh(2, at(3600)));
    cache.refresh_every(1, HOUR, at(0)).await;
    assert!(!cache.take_due_refresh(1, at(3600)));
    assert!(!cache.take_due_refresh(2, at(3600)));
}
