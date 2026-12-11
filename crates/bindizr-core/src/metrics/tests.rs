use std::collections::BTreeSet;

use super::*;

/// Collect one label's distinct values from the actual Prometheus exposition.
pub(crate) fn metric_labels(metric_name: &str, label_name: &str) -> Vec<String> {
    let output = Metrics::new().unwrap().encode().unwrap();
    let prefix = format!("{metric_name}{{");
    let label_prefix = format!("{label_name}=\"");
    let mut labels = BTreeSet::new();

    for line in output.lines().filter(|line| line.starts_with(&prefix)) {
        let (_, fields) = line.split_once('{').unwrap();
        let (fields, _) = fields.split_once('}').unwrap();
        for field in fields.split(',') {
            if let Some(value) = field.strip_prefix(&label_prefix) {
                labels.insert(value.strip_suffix('"').unwrap().to_string());
            }
        }
    }

    labels.into_iter().collect()
}
