//! Dial an onion service through each of its introduction points in turn and report which
//! ones carry an introduction to the service.
//!
//!   cargo run --example intro_probe -- <address>.onion [rounds]
mod common;
use microtor::circuit::turn;
use microtor::crypto::ed_blind_public;
use microtor::hs::{connect_with, fetch_descriptor};
use microtor::hsdesc::parse_onion;
use microtor::netdir::{hs_service_index, MemScratch, RingQuery};
use microtor::rt::{spawn, timeout, Executor};
use microtor::tor::Tor;
use std::time::{Duration, Instant};

fn main() {
    common::init_logging();
    let address = std::env::args().nth(1).expect("onion address");
    let rounds: usize = std::env::args()
        .nth(2)
        .and_then(|r| r.parse().ok())
        .unwrap_or(1);
    let identity = parse_onion(&address).expect("valid v3 onion address");
    let tor = Tor::new(Box::<MemScratch>::default(), microtor::crypto::rand_array());
    let t2 = tor.clone();
    spawn(async move {
        let run = async {
            t2.refresh(&mut |meta| {
                let periods = meta.hs_periods();
                let (period, _) = periods.pairs[periods.fetch];
                let blinded = ed_blind_public(&identity, period, periods.length).unwrap();
                (1..=meta.hsdir_n_replicas)
                    .map(|replica| {
                        let index = hs_service_index(&blinded, replica, period, periods.length);
                        RingQuery::new(periods.fetch, index, usize::from(meta.hsdir_spread_fetch))
                    })
                    .collect()
            })
            .await?;
            for round in 0..rounds {
                let (intros, subcred) = fetch_descriptor(&t2, &identity).await?;
                println!(
                    "round {round}: descriptor lists {} introduction points",
                    intros.len()
                );
                for intro in &intros {
                    let started = Instant::now();
                    let dial = connect_with(&t2, std::slice::from_ref(intro), &subcred, 80);
                    let outcome = match timeout(Duration::from_secs(25), "dial", dial).await {
                        Ok(_) => "ok".to_string(),
                        Err(e) => format!("FAILED: {e}"),
                    };
                    println!(
                        "round {round}: via {} in {:.1?}: {outcome}",
                        intro.relay.addr,
                        started.elapsed()
                    );
                }
            }
            Ok::<(), microtor::Error>(())
        };
        if let Err(e) = run.await {
            log::error!("failed: {e}");
        }
    });
    let mut exec = Executor::new();
    while turn(tor.core(), &mut exec) > 0 {}
}
