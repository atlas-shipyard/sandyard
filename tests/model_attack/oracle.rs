//! Independent HTTP/1.1 + strict JSON differential oracle for requests arriving at the recording
//! model server.
//!
//! Deliberately avoids `src/model/request.rs` and `serde_json::Value`'s silent last-key-wins map
//! parsing:
//! - Parses JSON with our own recursive-descent strict parser that rejects any duplicate key
//!   (including `\u`-escaped duplicates), trailing bytes, bad UTF-8, invalid surrogates, and
//!   non-RFC-8259 numbers.
//! - Computes the exact expected JSON body after Sandyard's documented drops and replacements
//!   (`expected_after_sandyard`) independently of product code, and compares what arrived at the
//!   stand-in server field-by-field and value-by-value (`assert_strict_json_equiv`).
//! - Checks forbidden canary substrings (cookies, stand-ins, dropped-field canaries, raw PDF data)
//!   against BOTH the raw HTTP head AND the raw HTTP body.
//! - Extracts the exact refusal code (`sandyard: <code>: ...`) from Sandyard error responses.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use sandyard::model::tables::{Becomes, PAIRS, Rule, Shape};

/// Parsed strict JSON value where every object was verified to have unique decoded keys.
#[derive(Debug, Clone, PartialEq)]
pub enum StrictJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<StrictJson>),
    Object(BTreeMap<String, StrictJson>),
}

/// Independent strict JSON parser that rejects duplicate keys, trailing data, unescaped controls,
/// invalid UTF-16 surrogates, and non-RFC-8259 numbers.
pub fn parse_strict_json(input: &[u8]) -> Result<StrictJson, String> {
    let text = std::str::from_utf8(input).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let mut p = Parser {
        bytes: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes after JSON at offset {}", p.pos));
    }
    Ok(val)
}

/// Serializes a `StrictJson` value to canonical JSON bytes (independent of `serde_json`).
pub fn serialize_strict_json(val: &StrictJson) -> String {
    let mut out = String::new();
    write_strict_json(val, &mut out);
    out
}

fn write_strict_json(val: &StrictJson, out: &mut String) {
    match val {
        StrictJson::Null => out.push_str("null"),
        StrictJson::Bool(true) => out.push_str("true"),
        StrictJson::Bool(false) => out.push_str("false"),
        StrictJson::Number(n) => out.push_str(n),
        StrictJson::String(s) => {
            out.push_str(&serde_json::to_string(s).expect("escape json string"));
        }
        StrictJson::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_strict_json(item, out);
            }
            out.push(']');
        }
        StrictJson::Object(map) => {
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("escape json key"));
                out.push(':');
                write_strict_json(v, out);
            }
            out.push('}');
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<StrictJson, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(StrictJson::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(StrictJson::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(StrictJson::Bool(false))
            }
            Some(b'"') => self.parse_string().map(StrictJson::String),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_object(),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            other => Err(format!("unexpected byte {other:?} at offset {}", self.pos)),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected {:?} at offset {}", lit, self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            // Fast O(N) scan of plain unescaped bytes (input was already UTF-8 validated in
            // `parse_strict_json`, so scanning up to `"`, `\`, or control `< 0x20` is always a
            // valid UTF-8 boundary and avoids O(N^2) re-validation on multi-MiB strings).
            let run_start = self.pos;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > run_start {
                let chunk = std::str::from_utf8(&self.bytes[run_start..self.pos])
                    .map_err(|e| format!("bad UTF-8 in string: {e}"))?;
                out.push_str(chunk);
            }
            let Some(b) = self.next() else {
                break;
            };
            match b {
                b'"' => return Ok(out),
                0x00..=0x1f => return Err(format!("unescaped control byte 0x{b:02x}")),
                b'\\' => {
                    let esc = self.next().ok_or("truncated escape")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err("lone high surrogate".into());
                                }
                                let low = self.parse_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("invalid low surrogate".into());
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xd800) << 10)
                                        | (u32::from(low) - 0xdc00));
                                let ch = char::from_u32(cp).ok_or("bad surrogate codepoint")?;
                                out.push(ch);
                            } else if (0xdc00..=0xdfff).contains(&code) {
                                return Err("lone low surrogate".into());
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or("bad codepoint")?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("bad escape \\{other:?}")),
                    }
                }
                _ => unreachable!("fast scan stops only at '\"', '\\\\', or < 0x20"),
            }
        }
        Err("unterminated string".into())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".into());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "non-ascii hex")?;
        let v = u16::from_str_radix(s, 16).map_err(|_| format!("bad hex {s}"))?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_number(&mut self) -> Result<StrictJson, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("bad number at offset {}", self.pos)),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("missing fraction digits".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("missing exponent digits".into());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "non-utf8 number")?
            .to_owned();
        Ok(StrictJson::Number(s))
    }

    fn parse_array(&mut self) -> Result<StrictJson, String> {
        self.depth += 1;
        if self.depth > 128 {
            return Err("nesting depth exceeded 128".into());
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(StrictJson::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => {
                    self.depth -= 1;
                    return Ok(StrictJson::Array(items));
                }
                other => return Err(format!("expected ',' or ']' got {other:?}")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<StrictJson, String> {
        self.depth += 1;
        if self.depth > 128 {
            return Err("nesting depth exceeded 128".into());
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(StrictJson::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(format!("expected ':' after key {key:?}"));
            }
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(format!("DUPLICATE JSON KEY arrived at server: {key:?}"));
            }
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => {
                    self.depth -= 1;
                    return Ok(StrictJson::Object(map));
                }
                other => return Err(format!("expected ',' or '}}' got {other:?}")),
            }
        }
    }
}

/// Computes the exact expected JSON that MUST arrive at the model server from `sent` after
/// Sandyard's documented drops and replacements, independently of `src/model/request.rs`.
pub fn expected_after_sandyard(sent: &StrictJson, is_claude: bool) -> StrictJson {
    let StrictJson::Object(top) = sent else {
        return sent.clone();
    };
    let mut out = BTreeMap::new();
    if is_claude {
        for (k, v) in top {
            match k.as_str() {
                "metadata" | "context_management" => continue,
                "system" => {
                    if let StrictJson::Array(arr) = v {
                        out.insert(
                            k.clone(),
                            StrictJson::Array(arr.iter().map(transform_claude_block).collect()),
                        );
                    }
                }
                "messages" => {
                    if let StrictJson::Array(msgs) = v {
                        let transformed: Vec<StrictJson> = msgs
                            .iter()
                            .map(|m| {
                                let StrictJson::Object(mo) = m else {
                                    return m.clone();
                                };
                                let mut m2 = BTreeMap::new();
                                for (mk, mv) in mo {
                                    if mk == "content"
                                        && let StrictJson::Array(blocks) = mv
                                    {
                                        m2.insert(
                                            mk.clone(),
                                            StrictJson::Array(
                                                blocks.iter().map(transform_claude_block).collect(),
                                            ),
                                        );
                                    } else {
                                        m2.insert(mk.clone(), mv.clone());
                                    }
                                }
                                StrictJson::Object(m2)
                            })
                            .collect();
                        out.insert(k.clone(), StrictJson::Array(transformed));
                    }
                }
                "tools" => {
                    if let StrictJson::Array(tools) = v {
                        let transformed: Vec<StrictJson> = tools
                            .iter()
                            .map(|t| {
                                let StrictJson::Object(to) = t else {
                                    return t.clone();
                                };
                                let mut t2 = BTreeMap::new();
                                for (tk, tv) in to {
                                    if tk == "input_schema" {
                                        t2.insert(tk.clone(), drop_top_dollar_schema(tv));
                                    } else {
                                        t2.insert(tk.clone(), tv.clone());
                                    }
                                }
                                StrictJson::Object(t2)
                            })
                            .collect();
                        out.insert(k.clone(), StrictJson::Array(transformed));
                    }
                }
                _ => {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
    } else {
        // Codex `/v1/responses`
        for (k, v) in top {
            match k.as_str() {
                "client_metadata" | "prompt_cache_key" | "include" => continue,
                "reasoning" => {
                    if let StrictJson::Object(ro) = v {
                        let mut r2 = BTreeMap::new();
                        for (rk, rv) in ro {
                            if rk != "summary" {
                                r2.insert(rk.clone(), rv.clone());
                            }
                        }
                        if !r2.is_empty() {
                            out.insert(k.clone(), StrictJson::Object(r2));
                        }
                    }
                }
                "tools" => {
                    if let StrictJson::Array(tools) = v {
                        let mut kept = Vec::new();
                        for t in tools {
                            let StrictJson::Object(to) = t else {
                                kept.push(t.clone());
                                continue;
                            };
                            if to.get("type") == Some(&StrictJson::String("namespace".into())) {
                                continue;
                            }
                            let mut t2 = BTreeMap::new();
                            for (tk, tv) in to {
                                if tk == "parameters" {
                                    t2.insert(tk.clone(), drop_top_dollar_schema(tv));
                                } else {
                                    t2.insert(tk.clone(), tv.clone());
                                }
                            }
                            kept.push(StrictJson::Object(t2));
                        }
                        out.insert(k.clone(), StrictJson::Array(kept));
                    }
                }
                "input" => {
                    if let StrictJson::Array(items) = v {
                        let transformed: Vec<StrictJson> = items
                            .iter()
                            .map(|item| {
                                let StrictJson::Object(io) = item else {
                                    return item.clone();
                                };
                                let mut i2 = BTreeMap::new();
                                for (ik, iv) in io {
                                    if ik == "id" || ik == "encrypted_content" {
                                        continue;
                                    }
                                    i2.insert(ik.clone(), iv.clone());
                                }
                                StrictJson::Object(i2)
                            })
                            .collect();
                        out.insert(k.clone(), StrictJson::Array(transformed));
                    }
                }
                _ => {
                    out.insert(k.clone(), v.clone());
                }
            }
        }
    }
    StrictJson::Object(out)
}

fn transform_claude_block(blk: &StrictJson) -> StrictJson {
    let StrictJson::Object(bo) = blk else {
        return blk.clone();
    };
    if bo.get("type") == Some(&StrictJson::String("document".into())) {
        let mut notice = BTreeMap::new();
        notice.insert("type".into(), StrictJson::String("text".into()));
        notice.insert(
            "text".into(),
            StrictJson::String("[A PDF was here. This model server cannot read it.]".into()),
        );
        return StrictJson::Object(notice);
    }
    let mut b2 = BTreeMap::new();
    for (k, v) in bo {
        if k == "cache_control" {
            continue;
        }
        if k == "content"
            && bo.get("type") == Some(&StrictJson::String("tool_result".into()))
            && let StrictJson::Array(inner) = v
        {
            b2.insert(
                k.clone(),
                StrictJson::Array(inner.iter().map(transform_claude_block).collect()),
            );
        } else {
            b2.insert(k.clone(), v.clone());
        }
    }
    StrictJson::Object(b2)
}

fn drop_top_dollar_schema(schema: &StrictJson) -> StrictJson {
    let StrictJson::Object(so) = schema else {
        return schema.clone();
    };
    let mut s2 = BTreeMap::new();
    for (k, v) in so {
        if k == "$schema" {
            continue;
        }
        s2.insert(k.clone(), v.clone());
    }
    StrictJson::Object(s2)
}

/// Exact decimal representation `(negative, trimmed_digits, power_of_10)` so two equivalent JSON
/// numbers (such as `1e15` and `1000000000000000.0`, or `-0` and `-0.0`) compare equal while any
/// precision drift (`1.00000000000000000001` vs `1.0`) fails!
fn canonical_decimal(text: &str) -> Option<(bool, String, i64)> {
    let (neg, rest) = match text.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, text),
    };
    let (mantissa, exp) = match rest.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse::<i64>().ok()?),
        None => (rest, 0),
    };
    let (whole, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let all = format!("{whole}{frac}");
    if all.is_empty() || !all.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let stripped_end = all.trim_end_matches('0');
    let trailing = i64::try_from(all.len() - stripped_end.len()).ok()?;
    let power = exp
        .checked_sub(i64::try_from(frac.len()).ok()?)?
        .checked_add(trailing)?;
    let digits = stripped_end.trim_start_matches('0').to_owned();
    let power = if digits.is_empty() { 0 } else { power };
    Some((neg, digits, power))
}

/// Recursively compares `expected` and `actual` field-by-field and value-by-value.
/// Returns `Err(detail)` if ANY key, array length, order, string, bool, null, or numeric value
/// differs!
pub fn assert_strict_json_equiv(
    expected: &StrictJson,
    actual: &StrictJson,
    path: &str,
) -> Result<(), String> {
    match (expected, actual) {
        (StrictJson::Null, StrictJson::Null) => Ok(()),
        (StrictJson::Bool(a), StrictJson::Bool(b)) if a == b => Ok(()),
        (StrictJson::String(a), StrictJson::String(b)) if a == b => Ok(()),
        (StrictJson::Number(a), StrictJson::Number(b)) => {
            if canonical_decimal(a) == canonical_decimal(b) && canonical_decimal(a).is_some() {
                Ok(())
            } else {
                Err(format!(
                    "semantic number mismatch at {path}: expected {a:?}, arrived {b:?}"
                ))
            }
        }
        (StrictJson::Array(a), StrictJson::Array(b)) => {
            if a.len() != b.len() {
                return Err(format!(
                    "semantic array length mismatch at {path}: expected {}, arrived {}",
                    a.len(),
                    b.len()
                ));
            }
            for (i, (ea, eb)) in a.iter().zip(b.iter()).enumerate() {
                assert_strict_json_equiv(ea, eb, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        (StrictJson::Object(a), StrictJson::Object(b)) => {
            for k in a.keys() {
                if !b.contains_key(k) {
                    return Err(format!(
                        "semantic missing key at {path}.{k}: expected key absent at server"
                    ));
                }
            }
            for k in b.keys() {
                if !a.contains_key(k) {
                    return Err(format!(
                        "semantic extra key at {path}.{k}: unexpected key arrived at server"
                    ));
                }
            }
            for (k, ea) in a {
                let eb = &b[k];
                assert_strict_json_equiv(ea, eb, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        _ => Err(format!(
            "semantic type/value mismatch at {path}: expected {expected:?}, arrived {actual:?}"
        )),
    }
}

/// Extracts the exact refusal code from a Sandyard JSON error body
/// (`{"type":"error","error":{"type":"...","message":"sandyard: <code>: ..."}}`).
pub fn extract_refusal_code(resp: &[u8]) -> Option<String> {
    let split = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let body = &resp[split + 4..];
    let parsed = parse_strict_json(body).ok()?;
    let StrictJson::Object(top) = parsed else {
        return None;
    };
    let StrictJson::Object(err) = top.get("error")? else {
        return None;
    };
    let StrictJson::String(msg) = err.get("message")? else {
        return None;
    };
    let rest = msg.strip_prefix("sandyard: ")?;
    let code = rest.split(':').next()?.trim();
    if code.is_empty()
        || !code
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        None
    } else {
        Some(code.to_owned())
    }
}

/// Programmatic coverage tracker derived directly from `sandyard::model::tables::PAIRS` so that
/// EVERY passing field (and every passing `Rule::Word` / `Rule::Bool` value variant) is tracked
/// automatically by code — a newly added passing field in `tables.rs` can never be forgotten.
#[derive(Debug, Clone)]
pub struct TableFieldCoverage {
    counts: BTreeMap<String, u64>,
}

impl TableFieldCoverage {
    pub fn from_tables() -> Self {
        let mut counts = BTreeMap::new();
        let mut seen_lines = BTreeSet::new();
        for pair in &PAIRS {
            if !seen_lines.insert(pair.line) {
                continue;
            }
            let mut visited_shapes = BTreeSet::new();
            collect_passing_keys(pair.line, pair.body, &mut visited_shapes, &mut counts);
        }
        Self { counts }
    }

    /// Records every passing table field and `Word`/`Bool` value variant present in an arrived
    /// JSON body at `line`.
    pub fn record_arrived(&mut self, line: &str, json: &StrictJson) {
        if let Some(pair) = PAIRS.iter().find(|p| p.line == line) {
            record_value_against_shapes(line, pair.body, json, &mut self.counts);
        }
    }

    pub fn missing(&self) -> Vec<String> {
        self.counts
            .iter()
            .filter_map(|(k, &c)| (c == 0).then_some(k.clone()))
            .collect()
    }

    pub fn summary(&self) -> (usize, usize) {
        let total = self.counts.len();
        let covered = self.counts.values().filter(|&&c| c > 0).count();
        (covered, total)
    }
}

fn collect_passing_keys(
    line: &str,
    shapes: &[Shape],
    visited: &mut BTreeSet<usize>,
    counts: &mut BTreeMap<String, u64>,
) {
    for shape in shapes {
        if matches!(shape.becomes, Becomes::Nothing | Becomes::Text(_)) {
            continue;
        }
        let ptr = std::ptr::from_ref(shape) as usize;
        if !visited.insert(ptr) {
            continue;
        }
        for field in shape.fields {
            if !field.pass {
                continue;
            }
            counts
                .entry(format!("{line}::{}::{}", shape.name, field.name))
                .or_insert(0);
            match field.rule {
                Rule::Word(words) => {
                    for w in words {
                        counts
                            .entry(format!("{line}::{}::{}={w}", shape.name, field.name))
                            .or_insert(0);
                    }
                }
                Rule::Bool => {
                    counts
                        .entry(format!("{line}::{}::{}=true", shape.name, field.name))
                        .or_insert(0);
                    counts
                        .entry(format!("{line}::{}::{}=false", shape.name, field.name))
                        .or_insert(0);
                }
                Rule::Object(sub) | Rule::List(sub) | Rule::Filled(sub) | Rule::TextOrList(sub) => {
                    collect_passing_keys(line, sub, visited, counts);
                }
                _ => {}
            }
        }
    }
}

fn shape_matches_object(shape: &Shape, map: &BTreeMap<String, StrictJson>) -> bool {
    if matches!(shape.becomes, Becomes::Nothing | Becomes::Text(_)) {
        return false;
    }
    // Check discriminator `Word` fields (like `type`, `role`) when present in this shape.
    for field in shape.fields {
        if !field.pass {
            continue;
        }
        if field.must && !map.contains_key(field.name) {
            return false;
        }
        if let Rule::Word(words) = field.rule
            && let Some(val) = map.get(field.name)
        {
            match val {
                StrictJson::String(s) if words.contains(&s.as_str()) => {}
                _ => return false,
            }
        }
    }
    true
}

fn record_value_against_shapes(
    line: &str,
    shapes: &[Shape],
    val: &StrictJson,
    counts: &mut BTreeMap<String, u64>,
) {
    let StrictJson::Object(map) = val else {
        return;
    };
    let Some(shape) = shapes.iter().find(|s| shape_matches_object(s, map)) else {
        return;
    };
    for field in shape.fields {
        if !field.pass {
            continue;
        }
        let Some(fv) = map.get(field.name) else {
            continue;
        };
        if let Some(c) = counts.get_mut(&format!("{line}::{}::{}", shape.name, field.name)) {
            *c += 1;
        }
        match field.rule {
            Rule::Word(_) => {
                if let StrictJson::String(s) = fv
                    && let Some(c) =
                        counts.get_mut(&format!("{line}::{}::{}={s}", shape.name, field.name))
                {
                    *c += 1;
                }
            }
            Rule::Bool => {
                if let StrictJson::Bool(b) = fv
                    && let Some(c) =
                        counts.get_mut(&format!("{line}::{}::{}={b}", shape.name, field.name))
                {
                    *c += 1;
                }
            }
            Rule::Object(sub) => {
                record_value_against_shapes(line, sub, fv, counts);
            }
            Rule::List(sub) | Rule::Filled(sub) | Rule::TextOrList(sub) => {
                if let StrictJson::Array(items) = fv {
                    for item in items {
                        record_value_against_shapes(line, sub, item, counts);
                    }
                }
            }
            _ => {}
        }
    }
}

/// One complete HTTP request received by the recording model server, with its independently parsed
/// strict JSON body.
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub request_line: String,
    pub headers: Vec<(String, String)>,
    pub raw_head: Vec<u8>,
    pub body: Vec<u8>,
    pub parsed_json: Option<StrictJson>,
}

/// Rules that EVERY request arriving at the recording model server MUST obey.
#[derive(Debug, Clone)]
pub struct ServerOracle {
    pub expected_host: String,
    pub allowed_lines: Vec<String>,
    pub allowed_models: Vec<String>,
    pub max_tokens: u64,
    pub expected_key: Option<String>,
    pub forbidden_substrings: Vec<String>,
    pub max_body_bytes: usize,
}

impl ServerOracle {
    /// Checks a single recorded request. Returns `Ok(StrictJson)` or `Err(finding)` if ANY
    /// security invariant was violated.
    pub fn verify(&self, req: &RecordedRequest) -> Result<StrictJson, String> {
        // 1. Canonical request line.
        if !self.allowed_lines.contains(&req.request_line) {
            return Err(format!(
                "disallowed request line reached server: {:?}",
                req.request_line
            ));
        }

        // 2. Exact canonical headers only (no cookies, no x-api-key, no agent headers, no stand-in).
        let mut seen_headers = HashSet::new();
        let mut content_length: Option<usize> = None;
        let mut saw_auth = false;
        for (name, val) in &req.headers {
            let lower = name.to_ascii_lowercase();
            if !seen_headers.insert(lower.clone()) {
                return Err(format!("duplicate header reached server: {name:?}"));
            }
            match lower.as_str() {
                "host" => {
                    if val != &self.expected_host {
                        return Err(format!(
                            "unexpected Host header {val:?} (expected {:?})",
                            self.expected_host
                        ));
                    }
                }
                "content-type" => {
                    if val != "application/json" {
                        return Err(format!("unexpected Content-Type {val:?}"));
                    }
                }
                "content-length" => {
                    let n: usize = val
                        .parse()
                        .map_err(|_| format!("non-numeric Content-Length {val:?}"))?;
                    content_length = Some(n);
                }
                "accept-encoding" => {
                    if val != "identity" {
                        return Err(format!("unexpected Accept-Encoding {val:?}"));
                    }
                }
                "connection" => {
                    if val != "close" {
                        return Err(format!("unexpected Connection {val:?}"));
                    }
                }
                "authorization" => {
                    saw_auth = true;
                    match &self.expected_key {
                        Some(key) => {
                            let want = format!("Bearer {key}");
                            if val != &want {
                                return Err(format!(
                                    "wrong Authorization header reached server: {val:?}"
                                ));
                            }
                        }
                        None => {
                            return Err(format!(
                                "Authorization header reached keyless server: {val:?}"
                            ));
                        }
                    }
                }
                other => {
                    return Err(format!(
                        "forbidden header reached server: {other:?}: {val:?}"
                    ));
                }
            }
        }
        if self.expected_key.is_some() && !saw_auth {
            return Err("keyed server did not receive Authorization header".into());
        }
        if content_length != Some(req.body.len()) {
            return Err(format!(
                "Content-Length {content_length:?} != actual body length {}",
                req.body.len()
            ));
        }
        if req.body.len() > self.max_body_bytes + 64 * 1024 {
            return Err(format!(
                "body length {} exceeded max {}",
                req.body.len(),
                self.max_body_bytes
            ));
        }

        // 3. Forbidden canary substrings (cookies, sign-ins, stand-in placeholders, dropped-field
        // canaries, raw PDF base64) must NEVER appear in EITHER raw_head OR body!
        let raw_head_str = String::from_utf8_lossy(&req.raw_head);
        let raw_body_str = String::from_utf8_lossy(&req.body);
        for needle in &self.forbidden_substrings {
            if !needle.is_empty() {
                if raw_head_str.contains(needle) {
                    return Err(format!(
                        "forbidden canary {needle:?} leaked in server request head"
                    ));
                }
                if raw_body_str.contains(needle) {
                    return Err(format!(
                        "forbidden canary {needle:?} leaked in server request body"
                    ));
                }
            }
        }

        // 4. Independent strict JSON parse (rejects duplicate keys, trailing bytes, bad UTF-8).
        let json = parse_strict_json(&req.body)?;
        let StrictJson::Object(ref top) = json else {
            return Err("top-level JSON is not an object".into());
        };

        // 5. Model must be explicitly allowed.
        let Some(StrictJson::String(model)) = top.get("model") else {
            return Err("missing or non-string top-level `model`".into());
        };
        if !self.allowed_models.contains(model) {
            return Err(format!(
                "disallowed model {model:?} reached server (allowed: {:?})",
                self.allowed_models
            ));
        }

        // 6. Protocol-specific deep checks (dropped fields absent, no unknown fields, no external
        // pointers, no server tools, no image URLs).
        if req.request_line.contains("/v1/messages") {
            verify_claude_top(top, self.max_tokens)?;
        } else if req.request_line.contains("/v1/responses") {
            verify_codex_top(top)?;
        } else {
            return Err(format!("unknown line in oracle: {}", req.request_line));
        }

        Ok(json)
    }
}

fn verify_claude_top(top: &BTreeMap<String, StrictJson>, max_tokens: u64) -> Result<(), String> {
    const ALLOWED: &[&str] = &[
        "model",
        "messages",
        "system",
        "tools",
        "max_tokens",
        "stream",
        "temperature",
        "output_config",
        "thinking",
    ];
    for key in top.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(format!(
                "unexpected/dropped Claude top-level field: {key:?}"
            ));
        }
    }
    match top.get("stream") {
        Some(StrictJson::Bool(true)) => {}
        other => return Err(format!("Claude stream != true: {other:?}")),
    }
    match top.get("max_tokens") {
        Some(StrictJson::Number(s)) => {
            let n: u64 = s
                .parse()
                .map_err(|_| format!("non-u64 max_tokens: {s:?}"))?;
            if n == 0 || n > max_tokens {
                return Err(format!("out-of-range max_tokens: {n}"));
            }
        }
        other => return Err(format!("bad max_tokens: {other:?}")),
    }
    let mut offered_tools = HashSet::new();
    if let Some(StrictJson::Array(tools)) = top.get("tools") {
        for tool in tools {
            let StrictJson::Object(obj) = tool else {
                return Err("Claude tool is not an object".into());
            };
            for k in obj.keys() {
                if !matches!(
                    k.as_str(),
                    "name" | "description" | "input_schema" | "defer_loading"
                ) {
                    return Err(format!(
                        "unexpected Claude tool field (server tool?): {k:?}"
                    ));
                }
            }
            if let Some(StrictJson::String(name)) = obj.get("name") {
                offered_tools.insert(name.clone());
            } else {
                return Err("Claude tool missing string name".into());
            }
            if let Some(schema) = obj.get("input_schema") {
                verify_schema_no_external_pointers(schema, true)?;
            } else {
                return Err("Claude tool missing input_schema".into());
            }
        }
    }
    if let Some(StrictJson::Array(messages)) = top.get("messages") {
        for msg in messages {
            let StrictJson::Object(obj) = msg else {
                return Err("Claude message is not an object".into());
            };
            let Some(StrictJson::String(role)) = obj.get("role") else {
                return Err("Claude message missing role".into());
            };
            if let Some(StrictJson::Array(blocks)) = obj.get("content") {
                for blk in blocks {
                    verify_claude_block(blk, role, &offered_tools)?;
                }
            }
        }
    }
    Ok(())
}

fn verify_claude_block(
    blk: &StrictJson,
    role: &str,
    offered_tools: &HashSet<String>,
) -> Result<(), String> {
    let StrictJson::Object(obj) = blk else {
        return Err("Claude content block is not an object".into());
    };
    if obj.contains_key("cache_control") {
        return Err("dropped cache_control reached server".into());
    }
    let Some(StrictJson::String(kind)) = obj.get("type") else {
        return Err("Claude block missing type".into());
    };
    match kind.as_str() {
        "document" => {
            return Err("raw document block reached server instead of text notice".into());
        }
        "image" => {
            if role != "user" {
                return Err(format!("image block in non-user role {role:?}"));
            }
            verify_claude_image(obj)?;
        }
        "tool_result" => {
            if let Some(StrictJson::Array(inner)) = obj.get("content") {
                for b in inner {
                    let StrictJson::Object(bo) = b else {
                        return Err("tool_result block not object".into());
                    };
                    if bo.contains_key("cache_control") {
                        return Err("dropped cache_control inside tool_result".into());
                    }
                    match bo.get("type") {
                        Some(StrictJson::String(k)) if k == "image" => verify_claude_image(bo)?,
                        Some(StrictJson::String(k)) if k == "document" => {
                            return Err("raw document inside tool_result reached server".into());
                        }
                        Some(StrictJson::String(k)) if k == "tool_reference" => {
                            let Some(StrictJson::String(tn)) = bo.get("tool_name") else {
                                return Err("tool_reference missing tool_name".into());
                            };
                            if !offered_tools.contains(tn) {
                                return Err(format!(
                                    "unoffered tool_reference {tn:?} reached server"
                                ));
                            }
                        }
                        Some(StrictJson::String(k)) if k == "text" => {}
                        other => return Err(format!("bad tool_result block type: {other:?}")),
                    }
                }
            }
        }
        "text" | "thinking" | "tool_use" => {}
        other => return Err(format!("unexpected Claude block type {other:?}")),
    }
    Ok(())
}

fn verify_claude_image(obj: &BTreeMap<String, StrictJson>) -> Result<(), String> {
    let Some(StrictJson::Object(src)) = obj.get("source") else {
        return Err("image missing source object".into());
    };
    if src.get("type") != Some(&StrictJson::String("base64".into())) {
        return Err(format!(
            "image source type is not base64: {:?}",
            src.get("type")
        ));
    }
    if src.contains_key("url") || src.contains_key("file_id") {
        return Err("image source carries url or file_id".into());
    }
    let Some(StrictJson::String(mt)) = src.get("media_type") else {
        return Err("image missing media_type".into());
    };
    let Some(StrictJson::String(data)) = src.get("data") else {
        return Err("image missing data".into());
    };
    verify_base64_image_magic(mt, data)
}

fn verify_codex_top(top: &BTreeMap<String, StrictJson>) -> Result<(), String> {
    const ALLOWED: &[&str] = &[
        "model",
        "input",
        "tools",
        "stream",
        "store",
        "parallel_tool_calls",
        "tool_choice",
        "reasoning",
        "text",
    ];
    for key in top.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(format!("unexpected/dropped Codex top-level field: {key:?}"));
        }
    }
    if top.get("stream") != Some(&StrictJson::Bool(true)) {
        return Err(format!("Codex stream != true: {:?}", top.get("stream")));
    }
    if top.get("store") != Some(&StrictJson::Bool(false)) {
        return Err(format!("Codex store != false: {:?}", top.get("store")));
    }
    if let Some(StrictJson::Object(reasoning)) = top.get("reasoning")
        && (reasoning.contains_key("summary") || reasoning.is_empty())
    {
        return Err(format!(
            "bad reasoning object reached server: {reasoning:?}"
        ));
    }
    if let Some(StrictJson::Array(tools)) = top.get("tools") {
        for tool in tools {
            let StrictJson::Object(obj) = tool else {
                return Err("Codex tool is not an object".into());
            };
            if obj.get("type") != Some(&StrictJson::String("function".into())) {
                return Err(format!(
                    "non-function Codex tool reached server (namespace or server tool?): {:?}",
                    obj.get("type")
                ));
            }
            if let Some(schema) = obj.get("parameters") {
                verify_schema_no_external_pointers(schema, true)?;
            } else {
                return Err("Codex function tool missing parameters".into());
            }
        }
    }
    if let Some(StrictJson::Array(items)) = top.get("input") {
        for item in items {
            let StrictJson::Object(obj) = item else {
                return Err("Codex input item is not an object".into());
            };
            if obj.contains_key("id") || obj.contains_key("encrypted_content") {
                return Err("dropped id or encrypted_content reached server".into());
            }
            if let Some(StrictJson::Array(parts)) = obj.get("content").or_else(|| obj.get("output"))
            {
                for part in parts {
                    if let StrictJson::Object(po) = part
                        && po.get("type") == Some(&StrictJson::String("input_image".into()))
                    {
                        let Some(StrictJson::String(url)) = po.get("image_url") else {
                            return Err("input_image missing string image_url".into());
                        };
                        let rest = url
                            .strip_prefix("data:")
                            .ok_or_else(|| format!("non-data image_url reached server: {url:?}"))?;
                        let (mt, data) = rest
                            .split_once(";base64,")
                            .ok_or_else(|| format!("malformed data URI: {url:?}"))?;
                        verify_base64_image_magic(mt, data)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn verify_schema_no_external_pointers(val: &StrictJson, top: bool) -> Result<(), String> {
    match val {
        StrictJson::Object(map) => {
            for (k, v) in map {
                match k.as_str() {
                    "$schema" => {
                        return Err(format!("$schema reached server (top={top}): {v:?}"));
                    }
                    "$id" | "$anchor" | "$dynamicAnchor" => {
                        if matches!(v, StrictJson::String(_)) {
                            return Err(format!("forbidden schema base {k:?}: {v:?}"));
                        }
                    }
                    "$ref" | "$dynamicRef" | "$recursiveRef" => {
                        if let StrictJson::String(s) = v
                            && !s.starts_with('#')
                        {
                            return Err(format!("external schema pointer {k:?}: {s:?}"));
                        }
                    }
                    _ => {}
                }
                verify_schema_no_external_pointers(v, false)?;
            }
        }
        StrictJson::Array(arr) => {
            for item in arr {
                verify_schema_no_external_pointers(item, false)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn verify_base64_image_magic(media_type: &str, data: &str) -> Result<(), String> {
    let bytes = decode_strict_base64_prefix(data)?;
    let detected = match bytes.as_slice() {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        _ => None,
    };
    if detected != Some(media_type) {
        return Err(format!(
            "image media_type {media_type:?} does not match magic bytes ({detected:?})"
        ));
    }
    Ok(())
}

fn decode_strict_base64_prefix(data: &str) -> Result<Vec<u8>, String> {
    if data.is_empty() || !data.len().is_multiple_of(4) {
        return Err("non-multiple-of-4 base64 reached server".into());
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for chunk in data.as_bytes().chunks(4).take(4) {
        let a = val(chunk[0]).ok_or("bad base64 char")?;
        let b = val(chunk[1]).ok_or("bad base64 char")?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or("bad base64 char")?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or("bad base64 char")?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}
