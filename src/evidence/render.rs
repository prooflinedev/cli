//! Terminal-safe human-readable renderer for source evidence inspection reports.

use std::fmt::Write as _;

use crate::text::one_line;

use super::report::{InspectedReference, InspectionReport, Lane, Reason};

fn format_location(item: &InspectedReference) -> String {
    if let Some(path) = &item.repository_path {
        let path = one_line(path);
        return match (item.start_line, item.end_line) {
            (Some(s), Some(e)) if e > s => format!("{path}:{s}-{e}"),
            (Some(s), _) => format!("{path}:{s}"),
            (None, _) => path,
        };
    }
    let label = one_line(&item.label);
    if label.is_empty() {
        one_line(&item.kind)
    } else {
        label
    }
}

fn count(n: usize, unit: &str) -> String {
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

fn join_counts(items: &[(&str, usize)]) -> Option<String> {
    let parts: Vec<String> = items
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(label, n)| format!("{n} {label}"))
        .collect();
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn write_status(out: &mut String, heading: &str, status: &str, reason: Option<Reason>) {
    let _ = match reason {
        Some(r) => writeln!(out, "  {heading:<11} {status} ({})", r.description()),
        None => writeln!(out, "  {heading:<11} {status}"),
    };
}

pub(super) fn render(report: &InspectionReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Source evidence inspection");
    let _ = writeln!(out, "Review:        {}", report.review_id);
    let _ = writeln!(
        out,
        "Repository:    {}",
        one_line(&report.repository_full_name)
    );
    let _ = writeln!(out, "Reviewed head: {}", report.reviewed_head_sha);
    let _ = writeln!(out, "Local HEAD:    {}", report.local_head_sha);
    for w in &report.warnings {
        let _ = writeln!(out, "Warning:       {}", one_line(&w.message));
    }
    if report.references.is_empty() {
        let _ = writeln!(
            out,
            "\nNo source evidence references were recorded on eligible assessments."
        );
    }
    for item in &report.references {
        let lane = match &item.lane {
            Lane::Code => "CODE".to_owned(),
            Lane::Env(env) => format!("ENV: {}", one_line(env)),
        };
        let _ = writeln!(
            out,
            "\n{} ({lane}, finding {})",
            format_location(item),
            item.finding_id
        );
        write_status(
            &mut out,
            "Integrity:",
            item.integrity.as_str(),
            item.integrity.reason(),
        );
        write_status(
            &mut out,
            "Local HEAD:",
            item.local_head.as_str(),
            item.local_head.reason(),
        );
    }

    let _ = writeln!(out, "\nSummary:");
    let s = &report.summary;
    if s.eligible_references == 0 {
        let extra = if s.outside_scope_references > 0 {
            format!(" ({} outside scope)", s.outside_scope_references)
        } else {
            String::new()
        };
        let _ = writeln!(out, "  0 eligible source references inspected{extra}");
    } else {
        let el = count(s.eligible_references, "eligible reference");
        let uf = count(s.unique_files, "unique source file");
        let _ = writeln!(out, "  {el} inspected ({uf})");
        if s.outside_scope_references > 0 {
            let _ = writeln!(
                out,
                "  {} outside scope",
                count(s.outside_scope_references, "reference")
            );
        }
        let i_counts = [
            ("matched", s.integrity.matched),
            ("mismatch", s.integrity.mismatch),
            ("not recorded", s.integrity.not_recorded),
            ("unavailable", s.integrity.unavailable),
        ];
        if let Some(parts) = join_counts(&i_counts) {
            let _ = writeln!(out, "  Integrity:  {parts}");
        }
        let h_counts = [
            ("unchanged", s.local_head.unchanged),
            ("changed", s.local_head.changed),
            ("absent", s.local_head.absent),
            ("unavailable", s.local_head.unavailable),
        ];
        if let Some(parts) = join_counts(&h_counts) {
            let _ = writeln!(out, "  Local HEAD: {parts}");
        }
        let ch = s.unique_files_changed_at_local_head;
        if ch > 0 {
            let verb = if ch == 1 { "differs" } else { "differ" };
            let _ = writeln!(
                out,
                "  {} {verb} at local HEAD",
                count(ch, "unique source file")
            );
        }
        let ab = s.unique_files_absent_at_local_head;
        if ab > 0 {
            let _ = writeln!(
                out,
                "  {} absent at local HEAD",
                count(ab, "unique source file")
            );
        }
    }
    let _ = writeln!(out, "\nUncommitted changes are not inspected.");
    let _ = writeln!(
        out,
        "Source integrity and local HEAD comparison do not establish finding validity."
    );
    out
}
