use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;

use crate::error::Error;

const BEGIN_MARKER: &str = "# >>> minay >>>";
const END_MARKER: &str = "# <<< minay <<<";

#[must_use]
pub fn render_block(entries: &[(String, Ipv4Addr)]) -> String {
    let mut out = String::from(BEGIN_MARKER);
    out.push('\n');
    for (domain, ip) in entries {
        let _ = writeln!(out, "{ip} {domain}");
    }
    out.push_str(END_MARKER);
    out.push('\n');
    out
}

#[must_use]
pub fn merge_hosts(existing: &str, block: &str) -> String {
    let mut kept = Vec::new();
    let mut inside_block = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if trimmed == BEGIN_MARKER {
            inside_block = true;
            continue;
        }
        if trimmed == END_MARKER {
            inside_block = false;
            continue;
        }
        if !inside_block {
            kept.push(line);
        }
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }

    let mut out = String::new();
    for line in kept {
        out.push_str(line);
        out.push('\n');
    }
    if !out.is_empty() {
        out.push('\n');
    }
    out.push_str(block);
    out
}

pub fn write_if_changed(path: &Path, entries: &[(String, Ipv4Addr)]) -> Result<bool, Error> {
    let existing = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(Error::Io(err)),
    };

    let block = render_block(entries);
    let updated = merge_hosts(&existing, &block);
    if existing == updated {
        return Ok(false);
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_name = format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("minay-hosts")
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, updated)?;
    fs::rename(&tmp_path, path)?;

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_existing_block_and_preserves_other_lines() {
        let existing = "127.0.0.1 localhost\n\n# >>> minay >>>\n1.2.3.4 old.example\n# <<< minay <<<\n::1 localhost\n";
        let block = render_block(&[("new.example".to_owned(), Ipv4Addr::new(5, 6, 7, 8))]);
        let merged = merge_hosts(existing, &block);

        assert_eq!(
            merged,
            "127.0.0.1 localhost\n\n::1 localhost\n\n# >>> minay >>>\n5.6.7.8 new.example\n# <<< minay <<<\n"
        );
        assert_eq!(merge_hosts(&merged, &block), merged);
    }
}
