//! The pages of `export --all`, joined into one document as they arrive.

/// Joins the pages of one export: NDJSON pages one after another, CSV pages
/// under the single header that the first page with any content brought.
pub(super) struct Joiner {
    csv: bool,
    /// The CSV header as it arrived, through its line terminator.
    header: Option<String>,
}

impl Joiner {
    pub(super) const fn new(csv: bool) -> Self {
        Self { csv, header: None }
    }

    /// The part of `page` that belongs in the joined export: all of it, or a
    /// later CSV page without its header. An empty page adds nothing.
    ///
    /// The server is trusted to send whole pages and to begin every CSV page
    /// with the same header. Only the end of the header is looked for,
    /// outside quoted cells; the rows are never parsed.
    pub(super) fn rows<'a>(&mut self, page: &'a str) -> &'a str {
        if !self.csv || page.is_empty() {
            return page;
        }
        if let Some(header) = &self.header {
            return page.strip_prefix(header.as_str()).unwrap_or(page);
        }
        self.header = Some(first_record(page).to_owned());
        page
    }
}

/// The first CSV record of `page`, through the first line feed that is not
/// inside a quoted cell.
fn first_record(page: &str) -> &str {
    let mut quoted = false;
    for (index, byte) in page.bytes().enumerate() {
        match byte {
            b'"' => quoted = !quoted,
            b'\n' if !quoted => return page.get(..=index).unwrap_or(page),
            _ => {}
        }
    }
    page
}

#[cfg(test)]
mod tests {
    use super::Joiner;

    fn joined(csv: bool, pages: &[&str]) -> String {
        let mut joiner = Joiner::new(csv);
        let mut out = String::new();
        for page in pages {
            out.push_str(joiner.rows(page));
        }
        out
    }

    #[test]
    fn csv_pages_share_the_first_header() {
        assert_eq!(
            joined(
                true,
                &[
                    "id,claim\r\n1,a\r\n",
                    "id,claim\r\n2,b\r\n",
                    "id,claim\r\n3,c\r\n"
                ]
            ),
            "id,claim\r\n1,a\r\n2,b\r\n3,c\r\n"
        );
    }

    #[test]
    fn an_empty_first_page_leaves_the_header_to_the_next_page() {
        assert_eq!(
            joined(true, &["", "id,claim\n1,a\n", "id,claim\n2,b\n"]),
            "id,claim\n1,a\n2,b\n"
        );
    }

    #[test]
    fn an_empty_later_page_adds_nothing_with_or_without_its_header() {
        assert_eq!(
            joined(
                true,
                &["id,claim\n1,a\n", "", "id,claim\n", "id,claim\n2,b\n"]
            ),
            "id,claim\n1,a\n2,b\n"
        );
    }

    #[test]
    fn a_first_page_of_only_a_header_still_gives_the_header_once() {
        assert_eq!(
            joined(true, &["id,claim\n", "id,claim\n", "id,claim\n1,a\n"]),
            "id,claim\n1,a\n"
        );
        assert_eq!(joined(true, &["", ""]), "");
    }

    #[test]
    fn a_header_cell_may_hold_a_quoted_line_break() {
        let header = "id,\"claim\nas \"\"written\"\"\"\r\n";
        assert_eq!(
            joined(
                true,
                &[&format!("{header}1,a\r\n"), &format!("{header}2,b\r\n")]
            ),
            format!("{header}1,a\r\n2,b\r\n")
        );
    }

    #[test]
    fn rows_are_bytes_the_joiner_never_parses() {
        // A cell that repeats the header after a line break is still a cell.
        let second = "id,claim\n2,\"b\nid,claim\n\"\n";
        assert_eq!(
            joined(true, &["id,claim\n1,a\n", second]),
            "id,claim\n1,a\n2,\"b\nid,claim\n\"\n"
        );
    }

    #[test]
    fn ndjson_pages_follow_one_another() {
        assert_eq!(
            joined(false, &["{\"n\":1}\n{\"n\":2}\n", "", "{\"n\":3}\n"]),
            "{\"n\":1}\n{\"n\":2}\n{\"n\":3}\n"
        );
        // NDJSON has no header: equal first lines are both rows.
        assert_eq!(
            joined(false, &["{\"n\":1}\n", "{\"n\":1}\n"]),
            "{\"n\":1}\n{\"n\":1}\n"
        );
    }
}
