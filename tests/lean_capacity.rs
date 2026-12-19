use edi_local::Tenant;
use edi_local::capacity_trace::{CapacityDriverPlan, CapacityRun};
use edi_local::p4_protocol::{
    CapacityBenchmarkObservation, CapacitySample, evaluate_capacity_benchmark,
    summarize_capacity_samples, validate_capacity_benchmark_plan,
};
use std::{collections::BTreeMap, fmt::Display};

mod lean_support;

const MODEL: &str = "spec/lean/LocalCapacity.lean";

fn csv(values: impl IntoIterator<Item = impl Display>) -> String {
    values
        .into_iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn cohorts(cases: &mut Vec<(String, String)>) {
    for seconds in [3599, 3600, 3601] {
        for rate in [1999, 2000, 2001] {
            for overflowing in [false, true] {
                let mut offers = vec![rate; seconds];
                if overflowing {
                    offers[0] = u64::MAX;
                }
                let total: u128 = offers.iter().copied().map(u128::from).sum();
                let completed = u64::try_from(total).unwrap_or(0);
                let mean = completed / 2;
                let upper = completed * 575 / 1000;
                let partitions = [
                    BTreeMap::from([("a".to_owned(), mean), ("b".to_owned(), completed - mean)]),
                    BTreeMap::from([("a".to_owned(), upper), ("b".to_owned(), completed - upper)]),
                    BTreeMap::from([
                        ("a".to_owned(), upper + 1),
                        ("b".to_owned(), completed.saturating_sub(upper + 1)),
                    ]),
                    BTreeMap::from([("a".to_owned(), completed)]),
                    BTreeMap::from([(" ".to_owned(), mean), ("b".to_owned(), completed - mean)]),
                ];
                for cells in partitions {
                    let names_valid = u8::from(!cells.contains_key(" "));
                    let expected = validate_capacity_benchmark_plan(&offers, &cells)
                        .map_or("reject", |()| "ok")
                        .to_owned();
                    cases.push((
                        format!(
                            "cohort:{seconds}:{rate}:{total}:{names_valid}:{}",
                            csv(cells.values())
                        ),
                        expected,
                    ));
                }
            }
        }
    }
}

fn histograms(limit: u64) -> [BTreeMap<u64, u64>; 8] {
    const TOTAL: u64 = 7_200_000;
    const RANK_99: u64 = 7_128_000;
    [
        BTreeMap::from([(limit, TOTAL)]),
        BTreeMap::from([(limit + 1, TOTAL)]),
        BTreeMap::from([(limit, RANK_99), (limit + 1, TOTAL - RANK_99)]),
        BTreeMap::from([(limit, RANK_99 - 1), (limit + 1, TOTAL - RANK_99 + 1)]),
        BTreeMap::from([(limit - 1, TOTAL - 1)]),
        BTreeMap::from([(limit - 1, TOTAL + 1)]),
        BTreeMap::from([(0, RANK_99 - 1), (limit, 1), (limit + 1, TOTAL - RANK_99)]),
        BTreeMap::new(),
    ]
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_qualification_matches_rust() {
    let mut cases = Vec::new();
    cohorts(&mut cases);
    let offers = vec![2000; 3600];
    let cells = BTreeMap::from([("a".to_owned(), 3_600_000), ("b".to_owned(), 3_600_000)]);
    let buckets = |histogram: &BTreeMap<u64, u64>| {
        csv(histogram.iter().map(|(ms, count)| format!("{ms}={count}")))
    };
    for ingress in histograms(500) {
        for processing in histograms(5_000) {
            for bytes in [
                BTreeMap::from([(20 * 1024, 7_200_000)]),
                BTreeMap::from([(20 * 1024 - 1, 7_200_000)]),
                BTreeMap::from([(20 * 1024 - 1, 1), (20 * 1024, 7_199_999)]),
            ] {
                let payload_ok = u8::from(bytes.get(&(20 * 1024)) == Some(&7_200_000));
                let observation = CapacityBenchmarkObservation {
                    offered_per_second: offers.clone(),
                    payload_bytes: bytes,
                    ingress_ms: ingress.clone(),
                    processing_ms: processing.clone(),
                    completed_by_cell: cells.clone(),
                };
                let observed = evaluate_capacity_benchmark(&observation).map_or_else(
                    |_| "reject".into(),
                    |result| {
                        assert_eq!(
                            (result.observed_seconds, result.completed_messages),
                            (3600, 7_200_000)
                        );
                        format!("{},{}", result.ingress_p99_ms, result.processing_p99_ms)
                    },
                );
                cases.push((
                    format!(
                        "qualify:3600:2000:7200000:{payload_ok}:1:3600000,3600000:{}:{}",
                        buckets(&ingress),
                        buckets(&processing)
                    ),
                    observed,
                ));
            }
        }
    }
    lean_support::compare(MODEL, cases, "capacity qualification");
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_sample_stats_match_rust() {
    let mut cases = Vec::new();
    for peak in [0, 1, 299, 300, 20_000] {
        for capacity in [0, 1, 300, usize::MAX] {
            for headroom in [0, 1, 90, 100, 105] {
                let actual = summarize_capacity_samples(peak, capacity, headroom, &[]);
                cases.push((
                    format!("size:{peak}:{capacity}:{headroom}"),
                    format!(
                        "{},{}",
                        actual.effective_cell_capacity_mps, actual.required_cells
                    ),
                ));
            }
        }
    }
    for count in [0, 1, 2, 19, 20, 100] {
        for ingress_tip in [499, 500, 501] {
            for processing_tip in [4999, 5000, 5001] {
                let samples: Vec<_> = (0..count)
                    .rev()
                    .map(|n| CapacitySample {
                        tenant_id: "tenant".into(),
                        cell_id: if n % 3 == 0 { "a" } else { "b" }.into(),
                        raw_bytes: 50 + n,
                        ingress_latency_ms: if n < 2 { ingress_tip } else { 9 },
                        processing_latency_ms: if n % 5 == 0 { processing_tip } else { 30 },
                    })
                    .collect();
                let left = samples.iter().filter(|s| s.cell_id == "a").count();
                let input = format!(
                    "sample:{}:{}:{}:{},{}",
                    csv(samples.iter().map(|sample| sample.raw_bytes)),
                    csv(samples.iter().map(|sample| sample.ingress_latency_ms)),
                    csv(samples.iter().map(|sample| sample.processing_latency_ms)),
                    left,
                    samples.len() - left,
                );
                let observed = summarize_capacity_samples(0, 0, 0, &samples);
                let stats = csv([
                    observed.total_messages as u64,
                    observed.total_raw_bytes as u64,
                    observed.ingress_p50_ms,
                    observed.ingress_p95_ms,
                    observed.ingress_p99_ms,
                    observed.processing_p50_ms,
                    observed.processing_p95_ms,
                    observed.processing_p99_ms,
                    observed.max_cell_share_bps,
                ]);
                cases.push((input, format!("{stats},{}", observed.sample_latency_passed)));
            }
        }
    }
    lean_support::compare(MODEL, cases, "capacity sample statistic");
}

fn driver(id: &str, cell: &str, rate: u64) -> CapacityDriverPlan {
    CapacityDriverPlan {
        driver_id: id.into(),
        tenant: Tenant::A,
        cell: cell.into(),
        rate_per_second: rate,
    }
}

#[test]
#[ignore = "requires the pinned Lean executable"]
fn lean_capacity_run_plan_matches_rust() {
    let mut cases = Vec::new();
    for start in [0, 42, u64::MAX - 3_600_000_000, u64::MAX] {
        for window in [0, 1, 3600, 3601] {
            for variant in 0..=10 {
                let mut run = CapacityRun {
                    run_id: "run".into(),
                    start_unix_us: start,
                    window_seconds: window,
                    active_cells: vec!["east".into(), "west".into()],
                    drivers: vec![driver("driver", "east", 2000)],
                };
                let mut flags = [1; 6];
                match variant {
                    0 => (),
                    1 => {
                        run.run_id.clear();
                        flags[0] = 0;
                    }
                    2 => {
                        run.active_cells[0] = "not a key".into();
                        flags[0] = 0;
                    }
                    3 => {
                        run.drivers[0].driver_id = "not a key".into();
                        flags[0] = 0;
                    }
                    4 => {
                        run.active_cells.push("east".into());
                        flags[1] = 0;
                    }
                    5 => {
                        run.drivers.push(driver("driver", "west", 5));
                        flags[2] = 0;
                    }
                    6 => {
                        run.drivers[0].cell = "unlisted".into();
                        flags[3] = 0;
                    }
                    7 => {
                        run.active_cells.clear();
                        flags[4] = 0;
                    }
                    8 => {
                        run.drivers.clear();
                        flags[4] = 0;
                    }
                    9 => {
                        run.drivers[0].rate_per_second = 0;
                        flags[5] = 0;
                    }
                    10 => {
                        run.drivers[0].rate_per_second = 2001;
                        flags[5] = 0;
                    }
                    _ => unreachable!(),
                }
                let result = run
                    .validate()
                    .map_or_else(|_| "reject".into(), |n| n.to_string());
                cases.push((format!("plan:{start}:{window}:{}", csv(flags)), result));
            }
        }
    }
    lean_support::compare(MODEL, cases, "capacity run plan");
}
