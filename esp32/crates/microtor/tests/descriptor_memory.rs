//! How much heap checking and opening a fetched descriptor takes at its peak, counting the
//! downloaded buffer itself. On the device that much must be free in a few pieces while a
//! download may be running, so it is pinned here.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use microtor::circuit::RelayInfo;
use microtor::crypto::{x25519_keypair, EdExpanded};
use microtor::hsdesc::{build_descriptor, descriptor_buffer, parse_inner, parse_outer, IntroInfo};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let now = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(now, Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn checking_a_descriptor_needs_little_beyond_the_download() {
    let now = 1_795_791_600;
    let identity = EdExpanded::from_seed(&[9u8; 32]);
    let blinded = identity.blind(20_784, 1440).unwrap();
    // Three introduction points, as the node publishes.
    let intros: Vec<IntroInfo> = (1..=3u8)
        .map(|n| IntroInfo {
            relay: RelayInfo {
                rsa_id: [n; 20],
                ed_id: Some([n + 10; 32]),
                ntor_key: [n + 20; 32],
                addr: format!("10.0.0.{n}:9001").parse().unwrap(),
            },
            auth_key: EdExpanded::from_seed(&[n; 32]).public,
            enc_key: x25519_keypair().1,
        })
        .collect();
    let descriptor = build_descriptor(&identity.public, &blinded, &intros, 77, now).unwrap();
    let text = descriptor.as_str().to_string();
    drop(descriptor);

    // What the fetch does: a buffer, filled from the directory, then checked and opened.
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let mut buf = descriptor_buffer().unwrap();
    buf.extend_from_slice(text.as_bytes());
    let downloaded = buf.capacity();
    let outer = parse_outer(buf, &blinded.public, now).unwrap();
    let parsed = parse_inner(outer, &identity.public, &blinded.public, now).unwrap();
    let peak = PEAK.load(Relaxed) - before;
    assert_eq!(parsed, intros);
    eprintln!(
        "descriptor of {} bytes: downloaded buffer {downloaded} bytes, peak {peak} bytes",
        text.len()
    );
    // The buffer, plus the decrypted inner layer and small pieces; never a second copy of
    // the text or its base64 body (37,891 bytes before this was fixed).
    assert!(
        peak < downloaded + 8 * 1024,
        "peak {peak} for a {downloaded}-byte buffer"
    );
}
