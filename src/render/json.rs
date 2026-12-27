use serde::Serialize;

use crate::Error;

/// Render a serializable report as pretty-printed JSON.
pub fn render<T: Serialize>(report: &T) -> Result<String, Error> {
    serde_json::to_string_pretty(report).map_err(Error::from)
}
