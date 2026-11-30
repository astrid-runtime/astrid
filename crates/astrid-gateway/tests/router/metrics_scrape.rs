//! `/metrics` renders the process-wide Prometheus recorder. The old test
//! reader stopped at 64 `KiB`. Record a fixed set of series so this test,
//! run on its own, still crosses that size. No published handler runs.

/// Reader ceiling for this test. `/metrics` itself has no body cap. The
/// same 1 `MiB` bound already covers `GET /api/openapi.json`.
pub(super) const METRICS_SCRAPE_CEILING: usize = 1024 * 1024;

/// Previous `to_bytes` limit in this test. It is not a product bound.
pub(super) const FORMER_METRICS_SCRAPE_LIMIT: usize = 64 * 1024;

const REGRESSION_METRIC: &str = "astrid_gateway_metrics_reader_regression";
const INDEX_WIDTH: usize = 4;
const LABEL_LEN: usize = 200;
const LABEL_TAIL: usize = LABEL_LEN - INDEX_WIDTH;
/// 300 lines of at least 254 bytes. That is above 64 `KiB` and well under
/// the 1 `MiB` reader, including the distribution series beside it.
pub(super) const REGRESSION_SERIES: usize = 300;
const LINE_FLOOR: usize = REGRESSION_METRIC.len() + "{series=\"\"} 1\n".len() + LABEL_LEN;

const _: () = assert!(LINE_FLOOR * REGRESSION_SERIES > FORMER_METRICS_SCRAPE_LIMIT);
const _: () = assert!(LINE_FLOOR * REGRESSION_SERIES < METRICS_SCRAPE_CEILING / 4);

/// One counter series per iteration. Labels are owned strings, so this
/// does not intern route templates or call a handler.
pub(super) fn record_bounded_reader_series() {
    for index in 0..REGRESSION_SERIES {
        debug_assert!(index < 10_000, "the four-digit prefix must stay unique");
        let label = format!("{index:04}{}", "x".repeat(LABEL_TAIL));
        metrics::counter!(REGRESSION_METRIC, "series" => label).increment(1);
    }
}
