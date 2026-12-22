use super::*;
use crate::backend::{escape_vcard, unescape_vcard};
use crate::identity::{normalize_address, normalize_display_name};

pub(super) struct Parsed {
    pub name: String,
    pub emails: Vec<String>,
    pub raw: String,
}

fn lines(raw: &str) -> Result<Vec<String>> {
    if raw.len() > 1024 * 1024 || raw.contains('\0') {
        return Err(invalid("Invalid or oversized vCard"));
    }
    let mut lines: Vec<String> = vec![];
    for line in raw.lines() {
        if line.contains('\r') {
            return Err(invalid("Invalid vCard line ending"));
        }
        if line.starts_with([' ', '\t']) {
            lines
                .last_mut()
                .ok_or_else(|| invalid("Invalid vCard continuation"))?
                .push_str(&line[1..]);
        } else if !line.is_empty() {
            if lines.len() >= 4096 {
                return Err(invalid("Too many vCard properties"));
            }
            lines.push(line.to_owned());
        }
    }
    Ok(lines)
}

fn property(line: &str) -> Result<(&str, &str)> {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        if c == '"' {
            quoted = !quoted;
        }
        if c == ':' && !quoted {
            let key = line[..i]
                .split(';')
                .next()
                .unwrap()
                .rsplit('.')
                .next()
                .unwrap();
            return Ok((key, &line[i + 1..]));
        }
    }
    Err(invalid("Malformed vCard property"))
}

fn email(value: &str) -> Result<String> {
    if value.contains([';', ':', '"', '\\', '(', ')', '[', ']'])
        || value.chars().any(|c| {
            c.is_whitespace()
                || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200b}'..='\u{200f}' | '\u{feff}')
        })
    {
        return Err(invalid("Invalid address book email"));
    }
    normalize_address(value)
}

// Provider directories can contain free-form or obsolete EMAIL values.
// Leave them intact on the server, outside autocomplete and trust decisions.
fn provider_email(value: &str) -> Option<String> {
    email(unescape_vcard(value).ok()?.trim()).ok()
}

pub(super) fn parse(raw: String) -> Result<Parsed> {
    let lines = lines(&raw)?;
    if lines.len() < 3
        || !lines[0].eq_ignore_ascii_case("BEGIN:VCARD")
        || !lines.last().unwrap().eq_ignore_ascii_case("END:VCARD")
    {
        return Err(invalid("Expected one vCard resource"));
    }
    let mut version = false;
    let mut emails = vec![];
    let mut name = None;
    let mut group = false;
    for line in &lines[1..lines.len() - 1] {
        let (key, value) = property(line)?;
        match key.to_ascii_uppercase().as_str() {
            "BEGIN" | "END" => return Err(invalid("Nested vCard")),
            "VERSION" if !version && matches!(value, "3.0" | "4.0") => version = true,
            "VERSION" => return Err(invalid("Expected vCard 3.0 or 4.0")),
            "FN" if name.is_none() => {
                name = unescape_vcard(value)
                    .ok()
                    .and_then(|v| normalize_display_name(Some(v)).ok().flatten());
            }
            "KIND" | "X-ADDRESSBOOKSERVER-KIND" if value.eq_ignore_ascii_case("group") => {
                group = true
            }
            "EMAIL" if !value.trim().is_empty() => {
                let Some(address) = provider_email(value) else {
                    continue;
                };
                if !emails.contains(&address) {
                    emails.push(address);
                }
                if emails.len() > 64 {
                    return Err(invalid("Too many addresses in one vCard"));
                }
            }
            // Never interpret provider extensions as Lizard permissions or
            // follow embedded photo, key or other resource URLs.
            _ => {}
        }
    }
    if !version {
        return Err(invalid("Missing vCard version"));
    }
    if group {
        emails.clear();
    }
    let name = name
        .or_else(|| emails.first().cloned())
        .unwrap_or_else(|| "Unnamed entry".into());
    Ok(Parsed { name, emails, raw })
}

fn fold(line: &str, out: &mut String) {
    let mut column = 0;
    for c in line.chars() {
        if column + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            column = 1;
        }
        column += c.len_utf8();
        out.push(c);
    }
    out.push_str("\r\n");
}

pub(super) fn render(existing: Option<&str>, name: String, emails: Vec<String>) -> Result<String> {
    let name =
        normalize_display_name(Some(name))?.ok_or_else(|| invalid("Enter a contact name"))?;
    if emails.len() > 64 {
        return Err(invalid("Too many addresses"));
    }
    let mut emails = emails
        .into_iter()
        .map(|s| email(s.trim()))
        .collect::<Result<Vec<_>>>()?;
    emails.sort();
    emails.dedup();
    let mut out = String::new();
    if let Some(raw) = existing {
        let mut replaced = false;
        for line in lines(raw)? {
            let (key, value) = property(&line)?;
            if matches!(
                key.to_ascii_uppercase().as_str(),
                "KIND" | "X-ADDRESSBOOKSERVER-KIND"
            ) && value.eq_ignore_ascii_case("group")
            {
                return Err(invalid("Edit groups in the provider's address book"));
            }
            if key.eq_ignore_ascii_case("END") {
                continue;
            }
            if key.eq_ignore_ascii_case("FN") {
                if !replaced {
                    fold(&format!("FN:{}", escape_vcard(&name)), &mut out);
                    replaced = true;
                }
                continue;
            }
            if key.eq_ignore_ascii_case("EMAIL") {
                let Some(address) = provider_email(value) else {
                    fold(&line, &mut out);
                    continue;
                };
                let Some(pos) = emails.iter().position(|a| *a == address) else {
                    continue;
                };
                emails.remove(pos);
            }
            fold(&line, &mut out);
        }
        if !replaced {
            fold(&format!("FN:{}", escape_vcard(&name)), &mut out);
        }
    } else {
        out.push_str("BEGIN:VCARD\r\nVERSION:3.0\r\n");
        fold(&format!("UID:{}", Uuid::new_v4()), &mut out);
        fold(&format!("FN:{}", escape_vcard(&name)), &mut out);
        fold(&format!("N:{};;;;", escape_vcard(&name)), &mut out);
    }
    for address in emails {
        fold(&format!("EMAIL:{}", escape_vcard(&address)), &mut out);
    }
    out.push_str("END:VCARD\r\n");
    parse(out.clone())?;
    Ok(out)
}
