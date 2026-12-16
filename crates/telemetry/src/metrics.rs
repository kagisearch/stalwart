/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use trc::atomics::histogram::AtomicHistogram;

pub const HISTOGRAM_BUCKETS: usize = 12;
pub const HISTOGRAM_BOUNDS: usize = HISTOGRAM_BUCKETS - 1;
const SECONDS_UNIT: &str = "s";
const MILLIS_PER_SECOND: f64 = 1000.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricScale {
    Identity,
    MillisToSeconds,
}

// FORK: both exporters include the managed reply counter, even at zero so
// the first failure is visible as an increase.
pub(crate) struct CounterSnapshot {
    pub otel_name: &'static str,
    pub prom_name: &'static str,
    pub description: &'static str,
    pub value: u64,
}

pub(crate) fn counters(is_enterprise: bool) -> impl Iterator<Item = CounterSnapshot> {
    let failures = &trc::ipc::metrics::AUTOMATIC_REPLY_QUEUE_FAILURES;
    trc::Collector::collect_counters(is_enterprise)
        .map(|counter| CounterSnapshot {
            otel_name: counter.id().otel_metric_name(),
            prom_name: counter.id().prom_metric_name(),
            description: counter.id().description(),
            value: counter.value(),
        })
        .chain(std::iter::once(CounterSnapshot {
            otel_name: failures.id(),
            prom_name: "stalwart_automatic_reply_queue_failures_total",
            description: failures.description(),
            value: failures.get(),
        }))
}

pub struct HistogramSnapshot {
    pub buckets: [u64; HISTOGRAM_BUCKETS],
    pub bounds: [u64; HISTOGRAM_BOUNDS],
    pub count: u64,
    pub sum: u64,
    pub min: Option<u64>,
    pub max: Option<u64>,
}

impl MetricScale {
    #[inline(always)]
    pub fn from_otel_unit(unit: &str) -> Self {
        if unit == SECONDS_UNIT {
            MetricScale::MillisToSeconds
        } else {
            MetricScale::Identity
        }
    }

    #[inline(always)]
    pub fn apply(self, value: u64) -> f64 {
        match self {
            MetricScale::Identity => value as f64,
            MetricScale::MillisToSeconds => value as f64 / MILLIS_PER_SECOND,
        }
    }
}

impl HistogramSnapshot {
    pub fn new(histogram: &AtomicHistogram<HISTOGRAM_BUCKETS>) -> Self {
        let mut buckets = [0u64; HISTOGRAM_BUCKETS];
        for (slot, value) in buckets.iter_mut().zip(histogram.buckets_iter()) {
            *slot = value;
        }
        let mut bounds = [0u64; HISTOGRAM_BOUNDS];
        for (slot, value) in bounds.iter_mut().zip(histogram.upper_bounds_iter()) {
            *slot = value;
        }
        Self {
            count: buckets.iter().sum(),
            buckets,
            bounds,
            sum: histogram.sum(),
            min: histogram.min(),
            max: histogram.max(),
        }
    }
}
