pub mod sarif;

use crate::error::Result;
use crate::model::ScanReport;

pub fn to_json_pretty(report: &ScanReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub fn to_sarif_pretty(report: &ScanReport) -> Result<String> {
    let val = sarif::build_sarif_report(report);
    Ok(serde_json::to_string_pretty(&val)?)
}
