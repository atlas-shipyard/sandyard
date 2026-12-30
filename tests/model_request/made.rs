//! Made-up requests with the shapes of the recorded ones, and how the tests hand them over.
#![allow(dead_code)]

use std::io::{self, Read};
use std::time::Instant;

use sandyard::model::request::{self, Allowed, Asked, Code, Limits, Refused, Request, Source};
use sandyard::model::tables::{Field, PAIRS, Pair, Rule, Shape};
use serde_json::Value;

/// Hands a request over in pieces: the first with `first` bytes, and then `then` at a time.
pub struct Given<'a> {
    pub rest: &'a [u8],
    pub first: usize,
    pub then: usize,
}

impl Source for Given<'_> {
    fn read(&mut self, into: &mut [u8], _: Instant) -> io::Result<usize> {
        let size = into.len().min(self.rest.len()).min(self.first);
        self.first = self.then;
        into[..size].copy_from_slice(&self.rest[..size]);
        self.rest = &self.rest[size..];
        Ok(size)
    }

    fn more(&mut self) -> io::Result<bool> {
        Ok(!self.rest.is_empty())
    }
}

pub fn allowed() -> Allowed {
    Allowed {
        models: ["qwen3-coder", "small", "claude-sonnet-4-6", "gpt-5.4"]
            .map(str::to_owned)
            .into(),
        max_tokens: 4096,
        limits: Limits::default(),
    }
}

/// Reads the head of a request to one server.
pub fn head<'a>(
    from: &'a mut dyn Source,
    pair: &'static Pair,
    allowed: &'a Allowed,
) -> Result<Request<'a>, Refused> {
    match request::head(from, &[pair], allowed)? {
        Asked::Request(request) => Ok(request),
        Asked::Models => panic!("it asks for the models"),
    }
}

/// The new text, or why there is none. The place of a refusal is always one of the table.
pub fn check_from(
    from: &mut dyn Source,
    pair: &'static Pair,
    allowed: &Allowed,
) -> Result<String, Refused> {
    let checked = head(from, pair, allowed).and_then(|request| request.check());
    match checked {
        Ok(mut checked) => {
            let mut text = String::new();
            checked.body.read_to_string(&mut text).unwrap();
            assert_eq!(text.len(), checked.length);
            assert_eq!(checked.pair, pair);
            Ok(text)
        }
        Err(refused) => {
            let place = refused.place;
            let known = shapes(pair).iter().any(|shape| {
                let fields = shape.fields.iter().any(|field| field.name == place.field);
                shape.name == place.shape && (place.field.is_empty() || fields)
            });
            assert!(known || place == Default::default(), "{refused:?}");
            assert!(!refused.pictures || refused.code == Code::TooLarge);
            Err(refused)
        }
    }
}

pub fn check_all(request: &[u8], pair: &'static Pair) -> Result<String, Refused> {
    let mut given = Given {
        rest: request,
        first: usize::MAX,
        then: usize::MAX,
    };
    check_from(&mut given, pair, &allowed())
}

pub fn check_body(body: &[u8], pair: &'static Pair) -> Result<String, Refused> {
    check_all(&with_length(body, pair), pair)
}

pub fn with_length(body: &[u8], pair: &Pair) -> Vec<u8> {
    let length = format!("Content-Length: {}", body.len());
    [with_head(&length, pair), body.to_vec()].concat()
}

pub fn with_head(framing: &str, pair: &Pair) -> Vec<u8> {
    let line = pair.line;
    format!("{line}\r\nHost: model\r\nAuthorization: Bearer planted\r\nCookie: planted\r\n{framing}\r\n\r\n").into()
}

/// The body in pieces of the protocol, each with `size` bytes.
pub fn in_pieces(body: &[u8], size: usize, pair: &Pair) -> Vec<u8> {
    let mut all = with_head("Transfer-Encoding: chunked", pair);
    for piece in body.chunks(size) {
        all.extend_from_slice(format!("{:X}\r\n", piece.len()).as_bytes());
        all.extend_from_slice(piece);
        all.extend_from_slice(b"\r\n");
    }
    all.extend_from_slice(b"0\r\n\r\n");
    all
}

/// The same request from a program that sorts the fields by name, from A to Z or from Z to A, and
/// that may write each letter as `\u0061`.
pub fn written(value: &Value, backwards: bool, escaped: bool) -> String {
    let text = |text: &str| match escaped {
        true => {
            let units = text.encode_utf16().map(|unit| format!("\\u{unit:04x}"));
            format!("\"{}\"", units.collect::<String>())
        }
        false => Value::from(text).to_string(),
    };
    let inner = |value| written(value, backwards, escaped);
    match value {
        Value::String(value) => text(value),
        Value::Array(all) => format!("[{}]", all.iter().map(inner).collect::<Vec<_>>().join(",")),
        Value::Object(all) => {
            let mut all: Vec<_> = all.iter().collect();
            all.sort_by_key(|(name, _)| *name);
            if backwards {
                all.reverse();
            }
            let all = all
                .iter()
                .map(|(name, value)| format!("{}:{}", text(name), inner(value)));
            format!("{{{}}}", all.collect::<Vec<_>>().join(","))
        }
        other => other.to_string(),
    }
}

/// The shapes that a field may hold.
pub fn inside(field: &Field) -> &'static [Shape] {
    match field.rule {
        Rule::Object(of) | Rule::List(of) | Rule::Filled(of) | Rule::TextOrList(of) => of,
        _ => &[],
    }
}

/// Each shape of a table.
pub fn shapes(pair: &'static Pair) -> Vec<&'static Shape> {
    fn add(shapes: &'static [Shape], all: &mut Vec<&'static Shape>) {
        for shape in shapes {
            if all.contains(&shape) {
                continue;
            }
            all.push(shape);
            for field in shape.fields {
                add(inside(field), all);
            }
        }
    }
    let mut all = Vec::new();
    add(pair.body, &mut all);
    all
}

pub fn is_claude(pair: &Pair) -> bool {
    pair.agent.starts_with("Claude")
}

/// One pair of each agent.
pub fn claude() -> &'static Pair {
    PAIRS.iter().find(|pair| is_claude(pair)).unwrap()
}

pub fn codex() -> &'static Pair {
    PAIRS.iter().find(|pair| !is_claude(pair)).unwrap()
}

/// A request that holds each field of its table, and what the server gets of it.
pub fn full(pair: &Pair) -> (&'static str, &'static str) {
    match is_claude(pair) {
        true => (
            include_str!("claude.json").trim_end(),
            include_str!("claude-sent.json").trim_end(),
        ),
        false => (
            include_str!("codex.json").trim_end(),
            include_str!("codex-sent.json").trim_end(),
        ),
    }
}
