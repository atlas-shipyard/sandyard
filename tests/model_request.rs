//! What of an agent's request reaches a model server of the owner, and what is refused.
//!
//! No network: a request goes in as bytes, and a sealed file or a refusal comes out. Each refused
//! request differs in one place from one that passes. The examples in `model_request/README.md`
//! use made-up requests.

#[path = "model_request/made.rs"]
mod made;
#[path = "model_request/reader.rs"]
mod reader;

use std::io::{self, ErrorKind, Write};
use std::os::fd::AsRawFd;
use std::thread;
use std::time::{Duration, Instant};

use made::*;
use sandyard::model::request::{Allowed, Code, Place, Source};
use sandyard::model::tables::{PAIRS, Pair, Rule, Shape};
use sandyard::presets::checked_version;
use sandyard::types::PresetKind;
use serde_json::Value;

const MIB: usize = 1024 * 1024;

#[test]
fn what_passes_is_written_anew_without_what_is_dropped_and_nobody_can_change_it() {
    for pair in &PAIRS {
        let (given, sent) = full(pair);
        let new = check_body(given.as_bytes(), pair).unwrap();
        assert_eq!(new, sent, "{}", pair.agent);
        // The new text passes too and stays the same, so nothing in it is written in two ways.
        assert_eq!(
            check_body(sent.as_bytes(), pair).unwrap(),
            sent,
            "{}",
            pair.agent
        );
        for field in shapes(pair).iter().flat_map(|shape| shape.fields) {
            assert!(given.contains(&format!("\"{}\":", field.name)), "{field:?}");
        }
    }

    let (given, _) = full(claude());
    let request = with_length(given.as_bytes(), claude());
    let mut from = whole(&request);
    let allowed = allowed();
    let request = head(&mut from, claude(), &allowed).unwrap();
    let mut body = request.check().unwrap().body;
    // The control: the same calls work on a file in memory without seals.
    let mut open = memory_file();
    open.write_all(b"x").unwrap();
    open.set_len(0).unwrap();
    for error in [
        body.write(b"x").unwrap_err(),
        body.set_len(0).unwrap_err(),
        body.set_len(MIB as u64).unwrap_err(),
    ] {
        assert_eq!(error.raw_os_error(), Some(libc::EPERM));
    }
    // SAFETY: the descriptor is open, and the call has no memory argument.
    let seals = unsafe { libc::fcntl(body.as_raw_fd(), libc::F_GET_SEALS) };
    let all = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    assert_eq!(seals, all);
}

/// llama-server puts an empty text into each reasoning item, and Codex sends it back with its next
/// request. For vLLM, which puts nothing there, it sends `null`. Neither reaches the server.
#[test]
fn nothing_encrypted_may_be_written_in_two_ways_and_is_dropped() {
    let (given, sent) = full(codex());
    let null = r#""encrypted_content":null"#;
    for nothing in [null, r#""encrypted_content":"""#] {
        let given = changed(given.as_bytes(), null.as_bytes(), nothing.as_bytes());
        assert_eq!(check_body(&given, codex()).unwrap(), sent, "{nothing}");
    }
    assert!(!sent.contains("encrypted"), "{sent}");
}

/// llama-server says so when a limit ended its answer, and Codex sends the message again each time.
#[test]
fn a_message_that_the_server_cut_off_passes_as_it_is() {
    let (given, sent) = full(codex());
    let whole = r#""logprobs":[]}],"status":"completed""#;
    let cut = r#""logprobs":[]}],"status":"incomplete""#;
    let given = changed(given.as_bytes(), whole.as_bytes(), cut.as_bytes());
    let sent = changed(sent.as_bytes(), whole.as_bytes(), cut.as_bytes());
    let new = check_body(&given, codex()).unwrap();
    assert_eq!(new, String::from_utf8(sent).unwrap());
}

fn memory_file() -> std::fs::File {
    use std::os::fd::FromRawFd;
    // SAFETY: the name is a C string, and the descriptor is new, checked and owned only here.
    unsafe {
        let fd = libc::memfd_create(c"open".as_ptr(), libc::MFD_CLOEXEC);
        assert!(fd >= 0);
        std::fs::File::from_raw_fd(fd)
    }
}

fn whole(request: &[u8]) -> Given<'_> {
    Given {
        rest: request,
        first: usize::MAX,
        then: usize::MAX,
    }
}

/// `good` with its first `from` replaced. It passes before.
fn changed(good: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let at = good.windows(from.len()).position(|part| part == from);
    let at = at.unwrap_or_else(|| panic!("no {}", String::from_utf8_lossy(from)));
    [&good[..at], to, &good[at + from.len()..]].concat()
}

fn refused(pair: &'static Pair, from: &[u8], to: &[u8], code: Code, place: (&str, &str)) {
    let good = full(pair).0.as_bytes();
    let what = String::from_utf8_lossy(to);
    check_body(good, pair).unwrap();
    let refused = check_body(&changed(good, from, to), pair).expect_err(&what);
    assert_eq!(refused.code, code, "{what} {refused:?}");
    let Place { shape, field } = refused.place;
    assert_eq!((shape, field), place, "{what}");
}

#[test]
fn a_field_twice_is_refused_at_each_depth_also_when_it_is_dropped_or_written_in_another_way() {
    let twice = |pair, from: &str, to: &str, place| {
        refused(
            pair,
            from.as_bytes(),
            to.as_bytes(),
            Code::FieldTwice,
            place,
        );
    };
    let body = ("Body", "");
    let model = r#""model":"qwen3-coder""#;
    for pair in &PAIRS {
        for again in [model, r#""\u006dodel":"qwen3-coder""#, r#""model":"other""#] {
            twice(pair, model, &format!("{model},{again}"), body);
        }
        let stream = r#""stream":true"#;
        twice(pair, stream, r#""stream":true,"\u0073tream":true"#, body);
        let path = r#""path":{"type":"string"}"#;
        let schema = match is_claude(pair) {
            true => ("tools[]", "input_schema"),
            false => ("tools[] function", "parameters"),
        };
        twice(
            pair,
            path,
            &format!(r#"{path},"\u0070ath":{{"type":"number"}}"#),
            schema,
        );
    }
    twice(
        claude(),
        r#""path":"a.txt""#,
        r#""path":"a.txt","p\u0061th":"b.txt""#,
        ("tool_use block", "input"),
    );
    twice(
        claude(),
        r#""user_id":"u""#,
        r#""user_id":"u","user_id":"u""#,
        ("metadata", ""),
    );
    twice(
        claude(),
        r#"{"type":"ephemeral"}"#,
        r#"{"type":"ephemeral","type":"ephemeral"}"#,
        ("cache_control", ""),
    );
    let schema = r#""$schema":"http://json-schema.org/draft-07/schema#""#;
    twice(
        claude(),
        schema,
        &format!("{schema},{schema}"),
        ("tools[]", "input_schema"),
    );
    twice(
        codex(),
        r#""session_id":"a""#,
        r#""session_id":"a","session_id":"a""#,
        ("client_metadata", ""),
    );
}

#[test]
fn an_unknown_field_is_refused_in_each_object_that_has_a_table() {
    for pair in &PAIRS {
        let good = full(pair).0;
        for name in ["Model", "sandyard_planted", "", "model "] {
            let (mut free, mut tables) = (0, 0);
            for (at, _) in good.match_indices('{') {
                // The arguments of a function are a text for us.
                if good[at..].starts_with(r#"{\""#) || good[at..].starts_with(r#"{}""#) {
                    continue;
                }
                let request = format!("{}\"{name}\":[],{}", &good[..=at], &good[at + 1..]);
                match check_body(request.as_bytes(), pair) {
                    Ok(_) => free += 1,
                    Err(refused) => {
                        assert_eq!(refused.code, Code::UnknownField, "{name} {at} {refused:?}");
                        tables += 1;
                    }
                }
            }
            // Free are the input of a tool and the description of one, with all that is in them.
            // Of what is dropped or replaced, each object is checked as well.
            let of_agent = if is_claude(pair) { (10, 38) } else { (9, 27) };
            assert_eq!((free, tables), of_agent, "{} {name}", pair.agent);
        }
    }
}

#[test]
fn only_what_the_table_says_passes() {
    use Code::*;
    type Case = (
        &'static str,
        &'static str,
        Code,
        (&'static str, &'static str),
    );
    let png = r#"{"type":"base64","media_type":"image/png","data":"iVBORw0KGgoAAAANSUhEUg=="}"#;
    let pdf = r#"{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQ="}"#;
    let both: &[Case] = &[
        (
            r#""model":"qwen3-coder""#,
            r#""model":"qwen3-coder ""#,
            OtherModel,
            ("Body", "model"),
        ),
        (
            r#""model":"qwen3-coder""#,
            r#""model":["qwen3-coder"]"#,
            WrongType,
            ("Body", "model"),
        ),
        (
            r#""model":"qwen3-coder","#,
            "",
            MissingField,
            ("Body", "model"),
        ),
        (
            r#""stream":true"#,
            r#""stream":false"#,
            WrongValue,
            ("Body", "stream"),
        ),
        (
            r#""stream":true"#,
            r#""stream":1"#,
            WrongType,
            ("Body", "stream"),
        ),
        (
            r#""stream":true"#,
            r#""stream":null"#,
            WrongType,
            ("Body", "stream"),
        ),
    ];
    let of_claude: &[Case] = &[
        // Tools of the server.
        (
            r#""tools":["#,
            r#""tools":[{"type":"web_search_20250305","name":"web_search"},"#,
            UnknownField,
            ("tools[]", ""),
        ),
        // A picture by its address, also in a result, and a PDF by its address.
        (
            png,
            r#"{"type":"url","url":"http://10.0.0.1/a.png"}"#,
            WrongValue,
            ("image source", "type"),
        ),
        (
            png,
            r#"{"url":"file:///etc/passwd"}"#,
            UnknownField,
            ("image source", ""),
        ),
        (
            png,
            r#""http://10.0.0.1/a.png""#,
            WrongType,
            ("image in user content or tool result", "source"),
        ),
        (
            pdf,
            r#"{"type":"url","url":"http://10.0.0.1/a.pdf"}"#,
            WrongValue,
            ("document source", "type"),
        ),
        (
            "JVBERi0xLjQ=",
            "JVBERi0x LjQ=",
            Picture,
            ("document source", "data"),
        ),
        // A picture that is another one than it says, or no strict base64.
        ("image/png", "image/jpeg", Picture, ("image source", "")),
        (
            "image/png",
            "image/svg+xml",
            WrongValue,
            ("image source", "media_type"),
        ),
        ("SUhEUg==", "SUhEUg=", Picture, ("image source", "data")),
        ("SUhEUg==", "SUhEUh==", Picture, ("image source", "data")),
        ("SUhEUg==", "SUhE\\nUg==", Picture, ("image source", "data")),
        (
            "SUhEUg==",
            "SUhEUg==SUhEUg==",
            Picture,
            ("image source", "data"),
        ),
        // Only the user and a tool give pictures.
        (
            r#"{"type":"thinking","thinking":"Hm.","signature":"c2ln"}"#,
            r#"{"type":"image"}"#,
            WrongValue,
            ("messages[]", "content"),
        ),
        // Pointers out of the description of a tool.
        (
            "#/properties/path",
            "http://10.0.0.1/a.json",
            Pointer,
            ("tools[]", "input_schema"),
        ),
        (
            "#/properties/path",
            "file:///etc/passwd",
            Pointer,
            ("tools[]", "input_schema"),
        ),
        (
            "#/properties/path",
            "",
            Pointer,
            ("tools[]", "input_schema"),
        ),
        (
            r##""next":{"$ref":"##,
            r##""next":{"$dynamicRef":"x","$ref":"##,
            Pointer,
            ("tools[]", "input_schema"),
        ),
        (
            r##""next":{"$ref":"##,
            r##""next":{"$id":"http://10.0.0.1/","$ref":"##,
            Pointer,
            ("tools[]", "input_schema"),
        ),
        (
            r##""next":{"$ref":"##,
            r##""next":{"$schema":"http://10.0.0.1/","$ref":"##,
            Pointer,
            ("tools[]", "input_schema"),
        ),
        (
            r#""$schema":"http://json-schema.org/draft-07/schema#""#,
            r#""$schema":{}"#,
            WrongType,
            ("tools[]", "input_schema"),
        ),
        (
            r#""tool_name":"Write""#,
            r#""tool_name":"Delete""#,
            UnknownTool,
            ("tool_reference in result", "tool_name"),
        ),
        // Values.
        ("4096", "4097", WrongValue, ("Body", "max_tokens")),
        ("4096", "0", WrongValue, ("Body", "max_tokens")),
        ("4096", "-1", WrongType, ("Body", "max_tokens")),
        ("4096", "4096.0", WrongType, ("Body", "max_tokens")),
        ("4096", "\"4096\"", WrongType, ("Body", "max_tokens")),
        (
            r#""temperature":1"#,
            r#""temperature":2"#,
            WrongValue,
            ("Body", "temperature"),
        ),
        (
            r#""display":"omitted""#,
            r#""budget_tokens":9"#,
            UnknownField,
            ("thinking", ""),
        ),
        (
            r#"{"type":"adaptive","display":"omitted"}"#,
            r#"{"display":"omitted"}"#,
            MissingField,
            ("thinking", "type"),
        ),
        (
            r#""effort":"high""#,
            r#""effort":"max""#,
            WrongValue,
            ("output_config", "effort"),
        ),
        (
            r#""required":["title"]"#,
            r#""required":["title","title"]"#,
            WrongValue,
            ("format schema", "required"),
        ),
        (
            r#""required":["title"]"#,
            r#""required":[]"#,
            WrongValue,
            ("format schema", "required"),
        ),
        (
            r#""is_error":true"#,
            r#""is_error":"yes""#,
            WrongType,
            ("tool_result block", "is_error"),
        ),
        (
            r#""role":"system""#,
            r#""role":"tool""#,
            WrongValue,
            ("Body", "messages"),
        ),
        (
            r#"{"role":"system","content":"Be short."}"#,
            r#"{"role":"system"}"#,
            MissingField,
            ("messages[]", "content"),
        ),
        (
            r#""signature":"c2ln""#,
            r#""signature":null"#,
            WrongType,
            ("thinking block", "signature"),
        ),
        (
            r#""user_id":"u""#,
            r#""user_id":["u"]"#,
            WrongType,
            ("metadata", "user_id"),
        ),
        (
            r#""keep":"all""#,
            r#""keep":"none""#,
            WrongValue,
            ("context_management edit", "keep"),
        ),
        (
            r#"{"type":"ephemeral"}"#,
            r#"{"type":"ephemeral","ttl":"1h"}"#,
            UnknownField,
            ("cache_control", ""),
        ),
    ];
    let of_codex: &[Case] = &[
        (
            r#""tools":["#,
            r#""tools":[{"type":"web_search"},"#,
            WrongValue,
            ("Body", "tools"),
        ),
        (
            r#""tools":["#,
            r#""tools":[{"type":"mcp","server_url":"http://10.0.0.1/"},"#,
            WrongValue,
            ("Body", "tools"),
        ),
        (
            r#""name":"goals""#,
            r#""name":"mcp__other""#,
            WrongValue,
            ("tools[] namespace", "name"),
        ),
        (
            r#""call_id":"c1","status":"completed""#,
            r#""call_id":"c1","status":"incomplete""#,
            CutOff,
            ("function_call", "status"),
        ),
        (
            r#""call_id":"c1","status":"completed""#,
            r#""call_id":"c1","status":"in_progress""#,
            WrongValue,
            ("function_call", "status"),
        ),
        (
            r#""call_id":"c1","status":"completed""#,
            r#""call_id":"c1","status":"planted""#,
            WrongValue,
            ("function_call", "status"),
        ),
        (
            r#""call_id":"c1","status":"completed""#,
            r#""call_id":"c1","status":"Incomplete""#,
            WrongValue,
            ("function_call", "status"),
        ),
        (
            r#""logprobs":[]}],"status":"completed""#,
            r#""logprobs":[]}],"status":"in_progress""#,
            WrongValue,
            ("message", "status"),
        ),
        (
            r#""logprobs":[]}],"status":"completed""#,
            r#""logprobs":[]}],"status":"planted""#,
            WrongValue,
            ("message", "status"),
        ),
        (
            r#""call_id":"c1","status""#,
            r#""call_id":"c1","namespace":"goals","status""#,
            UnknownField,
            ("function_call", ""),
        ),
        (
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
            "http://10.0.0.1/a.png",
            Picture,
            ("input_image", "image_url"),
        ),
        (
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==",
            "file:///etc/passwd",
            Picture,
            ("input_image", "image_url"),
        ),
        (
            r#""data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==""#,
            r#"{"url":"http://10.0.0.1/a.png"}"#,
            WrongType,
            ("input_image", "image_url"),
        ),
        (
            "data:image/png",
            "data:image/jpeg",
            Picture,
            ("input_image", "image_url"),
        ),
        (
            "data:image/png",
            "DATA:image/png",
            Picture,
            ("input_image", "image_url"),
        ),
        (
            r#""encrypted_content":null"#,
            r#""encrypted_content":"x""#,
            WrongType,
            ("reasoning item", "encrypted_content"),
        ),
        (
            r#""encrypted_content":null"#,
            r#""encrypted_content":" ""#,
            WrongType,
            ("reasoning item", "encrypted_content"),
        ),
        (
            r#""encrypted_content":null"#,
            r#""encrypted_content":"gAAAAABn""#,
            WrongType,
            ("reasoning item", "encrypted_content"),
        ),
        (
            r#""encrypted_content":null"#,
            r#""encrypted_content":0"#,
            WrongType,
            ("reasoning item", "encrypted_content"),
        ),
        (
            r#""encrypted_content":null"#,
            r#""encrypted_content":[]"#,
            WrongType,
            ("reasoning item", "encrypted_content"),
        ),
        (
            r#"[{"type":"reasoning_text","text":"Hm."}]"#,
            "[]",
            MissingField,
            ("reasoning item", "content"),
        ),
        (
            r#""store":false"#,
            r#""store":true"#,
            WrongValue,
            ("Body", "store"),
        ),
        (r#""store":false,"#, "", MissingField, ("Body", "store")),
        (
            r#""store":false"#,
            r#""store":false,"previous_response_id":"r""#,
            UnknownField,
            ("Body", ""),
        ),
        (
            r#""tool_choice":"auto""#,
            r#""tool_choice":"required""#,
            WrongValue,
            ("Body", "tool_choice"),
        ),
        (
            r#""annotations":[]"#,
            r#""annotations":[""]"#,
            WrongValue,
            ("input_text, output_text", "annotations"),
        ),
        (
            r#""maxLength":36"#,
            r#""maxLength":37"#,
            WrongValue,
            ("format title", "maxLength"),
        ),
        (
            r#""parameters":{"$schema""#,
            r#""parameters":{"$ref":"http://10.0.0.1/","$schema""#,
            Pointer,
            ("tools[] function", "parameters"),
        ),
    ];
    for pair in &PAIRS {
        let own = if is_claude(pair) { of_claude } else { of_codex };
        for (from, to, code, place) in both.iter().chain(own) {
            refused(pair, from.as_bytes(), to.as_bytes(), *code, *place);
        }
    }
}

/// The name of the model counts wherever it stands.
/// The programs of other people write the fields in another order, for example sorted by name. So
/// what tells the shape of an object can stand behind what depends on it.
#[test]
fn the_fields_of_an_object_may_come_in_any_order() {
    for pair in &PAIRS {
        let (given, sent) = full(pair);
        let given: Value = serde_json::from_str(given).unwrap();
        let sent: Value = serde_json::from_str(sent).unwrap();
        for (backwards, escaped) in [(false, false), (true, false), (false, true), (true, true)] {
            let body = written(&given, backwards, escaped);
            let new = check_body(body.as_bytes(), pair).unwrap_or_else(|e| panic!("{e:?} {body}"));
            assert_eq!(serde_json::from_str::<Value>(&new).unwrap(), sent, "{body}");
        }
    }

    use Code::*;
    let system = r#"{"role":"system","content":"Be short."}"#;
    let image = r#"{"type":"image","source":{"data":"iVBORw0KGgoAAAAN","media_type":"image/png","type":"base64"}}"#;
    // The words that we look for stand further inside too, and as a value.
    let tool = r#"{"input":{"role":"assistant","type":["}"],"a":"\"role"},"name":"role","id":"type","type":"tool_use"}"#;
    let message = |role: &str| format!(r#"{{"content":[{tool},{image}],{role}}}"#);
    let good = full(claude()).0.as_bytes();
    let passes = |message: &str| {
        check_body(
            &changed(good, system.as_bytes(), message.as_bytes()),
            claude(),
        )
        .unwrap()
    };
    passes(&message(r#""role":"user""#));
    passes(&message(r#""\u0072ole" : "us\u0065r""#));
    let (outer, inner) = (("Body", "messages"), ("messages[]", "content"));
    for (message, code, place) in [
        // The rule is that of the role, though it comes last.
        (message(r#""role":"assistant""#), WrongValue, inner),
        (message(r#""role":"tool""#), WrongValue, outer),
        (message(r#""Role":"user""#), MissingField, outer),
        (message(r#""role":["user"]"#), MissingField, outer),
        (r#"{"content":"a"}"#.into(), MissingField, outer),
        (
            message(r#""role":"user","role":"user""#),
            FieldTwice,
            ("messages[]", ""),
        ),
        (
            message(r#""role":"user","role":"assistant""#),
            FieldTwice,
            ("messages[]", ""),
        ),
        (
            message(r#""role":"user","more":1"#),
            UnknownField,
            ("messages[]", ""),
        ),
        (
            r#"{"content":"a","role":"user""#.into(),
            NotJson,
            ("messages[]", ""),
        ),
    ] {
        refused(claude(), system.as_bytes(), message.as_bytes(), code, place);
    }
    // Of the two kinds of tools of Codex only one has a free name.
    let tool = r#""name":"goals","description":"Goals","tools":[{"type":"function","name":"view_image","description":"Shows","strict":false,"parameters":{"type":"object","properties":{"path":{"type":"string"}}}}]"#;
    let first = format!(r#"{{"type":"namespace",{tool}}}"#);
    let last = |tool: &str| format!(r#"{{{tool},"type":"namespace"}}"#);
    let good = full(codex());
    let same = changed(good.0.as_bytes(), first.as_bytes(), last(tool).as_bytes());
    assert_eq!(check_body(&same, codex()).unwrap(), good.1);
    refused(
        codex(),
        first.as_bytes(),
        last(&tool.replacen("goals", "web", 1)).as_bytes(),
        WrongValue,
        ("tools[] namespace", "name"),
    );
}

/// How often a byte can be looked at before it is read is a matter of the table and not of the
/// request: at most once for each of these objects that lie one inside another.
#[test]
fn looking_ahead_costs_no_more_than_the_table_allows() {
    fn levels(shapes: &'static [Shape]) -> usize {
        let fields = shapes.iter().flat_map(|shape| shape.fields);
        let below = fields.map(|field| levels(inside(field))).max();
        below.unwrap_or(0) + usize::from(shapes.len() > 1)
    }
    assert_eq!(levels(claude().body), 3);
    assert_eq!(levels(codex().body), 2);

    let mut allowed: Allowed = allowed();
    allowed.limits.time *= 10;
    let time = |body: Vec<u8>| {
        let request = with_length(&body, claude());
        let begin = Instant::now();
        check_from(&mut whole(&request), claude(), &allowed).unwrap();
        begin.elapsed()
    };
    let with_messages = |messages: &str| {
        let system = r#"{"role":"system","content":"Be short."}"#;
        changed(
            full(claude()).0.as_bytes(),
            system.as_bytes(),
            messages.as_bytes(),
        )
    };
    let object = |tells: &str, rest: &str, last: bool| match last {
        true => format!("{{{rest},{tells}}}"),
        false => format!("{{{tells},{rest}}}"),
    };
    // Three times one inside another, with everything in the innermost.
    let png = format!("iVBORw0KGgoAAAAN{}", "AAAA".repeat(2 * MIB));
    let deep = |last| {
        let source =
            format!(r#""source":{{"data":"{png}","media_type":"image/png","type":"base64"}}"#);
        let image = object(r#""type":"image""#, &source, last);
        let result = format!(r#""content":[{image}],"tool_use_id":"t""#);
        let result = object(r#""type":"tool_result""#, &result, last);
        let content = format!(r#""content":[{result}]"#);
        with_messages(&object(r#""role":"user""#, &content, last))
    };
    let many = |last| {
        let message = object(r#""role":"user""#, r#""content":"""#, last);
        with_messages(&vec![message; 24_000].join(","))
    };
    for (what, first, last) in [
        (
            "8 MiB in the innermost",
            time(deep(false)),
            time(deep(true)),
        ),
        ("24,000 messages", time(many(false)), time(many(true))),
    ] {
        println!("{what}: {first:?}, and {last:?} with the type or role last");
        assert!(
            last < 5 * first + Duration::from_secs(1),
            "{first:?} {last:?}"
        );
    }
}

/// A new version of an agent can send other fields. So whoever changes the version of a preset
/// records its requests again, and then changes the tables and their versions.
#[test]
fn the_tables_are_for_the_versions_of_the_presets() {
    for (name, kind) in [
        ("Claude Code", PresetKind::Claude),
        ("Codex", PresetKind::Codex),
    ] {
        let agent = format!("{name} {}", checked_version(kind));
        let of_agent = PAIRS.iter().filter(|pair| pair.agent == agent).count();
        assert_eq!(of_agent, 2, "the requests of {agent} were not recorded");
    }
    assert_eq!(PAIRS.len(), 4);
}

#[test]
fn another_model_is_refused_also_at_the_end() {
    for pair in &PAIRS {
        let good = full(pair).0;
        let at_end = |model: &str| {
            let rest = good.replacen(r#""model":"qwen3-coder","#, "", 1);
            let rest = rest.strip_suffix('}').unwrap();
            check_body(format!("{rest},\"model\":\"{model}\"}}").as_bytes(), pair)
        };
        at_end("qwen3-coder").unwrap();
        let refused = at_end("qwen3").unwrap_err();
        assert_eq!(refused.code, Code::OtherModel);
        assert_eq!(refused.place.field, "model");
    }
}

#[test]
fn what_is_no_strict_json_is_refused() {
    use Code::*;
    let input = ("tool_use block", "input");
    let good = full(claude()).0.as_bytes();
    type Case<'a> = (&'a [u8], &'a [u8], Code, (&'a str, &'a str));
    let cases: &[Case] = &[
        (b"a.txt", b"a\xff.txt", NotJson, input),
        (b"a.txt", b"a\xed\xa0\x80.txt", NotJson, input),
        (b"a.txt", br"a\ud83d.txt", NotJson, input),
        (b"a.txt", br"a\udf50.txt", NotJson, input),
        (b"a.txt", br"a\ud83dx\udf50.txt", NotJson, input),
        (b"a.txt", b"a\n.txt", NotJson, input),
        (b"-2.5", b"12345678901234567890123", Number, input),
        (b"-2.5", b"0.10000000000000000555", Number, input),
        (b"-2.5", b"1e400", NotJson, input),
        (b"-2.5", b"-1e400", NotJson, input),
        (b"-2.5", b"1e-400", Number, input),
        (b"-2.5", b"1e99999999999999999999", NotJson, input),
        (b"-2.5", b"NaN", NotJson, input),
        (b"-2.5", b"01", NotJson, input),
        (b"-2.5", b"+1", NotJson, input),
        (b"-2.5", b"'a'", NotJson, input),
        (b"-2.5,", b"-2.5,,", NotJson, input),
        (b"-2.5", b"-2.5 /* */", NotJson, input),
    ];
    for (from, to, code, place) in cases {
        refused(claude(), from, to, *code, *place);
    }
    // These come out as the same number.
    for (number, new) in [
        ("1.0", "1.0"),
        ("-0", "-0.0"),
        ("0.1", "0.1"),
        ("0.30000000000000004", "0.30000000000000004"),
        ("1e3", "1000.0"),
        ("1.50E+1", "15.0"),
        ("18446744073709551615", "18446744073709551615"),
        ("-9223372036854775808", "-9223372036854775808"),
        ("1.7976931348623157e308", "1.7976931348623157e308"),
        ("5e-324", "5e-324"),
    ] {
        let sent = check_body(&changed(good, b"-2.5", number.as_bytes()), claude()).unwrap();
        let sent = sent.replace("e+", "e");
        assert!(sent.contains(&format!("[1,{new},0")), "{number} {sent}");
    }
    for behind in ["{}", "x", "\0", ",", "}"] {
        for pair in &PAIRS {
            let good = full(pair).0;
            let body = format!("{good}{behind}");
            let refused = check_body(body.as_bytes(), pair).unwrap_err();
            assert_eq!(refused.code, NotJson, "{behind}");
            check_body(format!("{good} \r\n\t").as_bytes(), pair).unwrap();
        }
    }
    let bom = [b"\xef\xbb\xbf", good].concat();
    assert_eq!(check_body(&bom, claude()).unwrap_err().code, NotJson);
    for other in ["", "[]", "null", "\"a\"", "1"] {
        check_body(other.as_bytes(), claude()).unwrap_err();
    }
}

/// `good`, with this as one more input of the tool.
fn with_input(input: &str) -> Vec<u8> {
    let good = full(claude()).0.as_bytes();
    let to = format!("\"more\":{input},\"path\":\"a.txt\"");
    changed(good, br#""path":"a.txt""#, to.as_bytes())
}

#[test]
fn levels_names_and_parts_have_a_limit() {
    // Body, messages, message, content, block and input are six levels.
    let below = 6;
    let nested = move |open: &str, close: &str, levels: usize| {
        let levels = levels - below;
        with_input(&format!("{}1{}", open.repeat(levels), close.repeat(levels)))
    };
    // As much stack as a thread of the process has that will do this.
    let small = thread::Builder::new().stack_size(2 * MIB);
    let deep = small.spawn(move || {
        for (open, close) in [("[", "]"), (r#"{"a":"#, "}"), (r#"[{"a":"#, "}]")] {
            let of_each = open.matches(['[', '{']).count();
            let (inside, outside) = match of_each {
                1 => (64, 65),
                _ => (below + 29, below + 30),
            };
            check_body(&nested(open, close, inside), claude()).unwrap();
            let refused = check_body(&nested(open, close, outside), claude()).unwrap_err();
            assert_eq!(refused.code, Code::TooDeep);
        }
    });
    deep.unwrap().join().unwrap();

    let names = |count: usize| {
        let names: Vec<_> = (0..count).map(|i| format!("\"n{i}\":0")).collect();
        format!("{{{}}}", names.join(","))
    };
    // Counted in each object: two with the most pass, and so do two tools with `path`.
    check_body(
        &with_input(&format!("[{},{}]", names(1000), names(1000))),
        claude(),
    )
    .unwrap();
    let refused = check_body(&with_input(&names(1001)), claude()).unwrap_err();
    assert_eq!(refused.code, Code::TooManyNames);

    // Objects, lists, names and what is in lists, all together.
    fn parts(value: &serde_json::Value) -> usize {
        use serde_json::Value::{Array, Object};
        match value {
            Array(all) => 1 + all.iter().map(|v| 1 + parts(v)).sum::<usize>(),
            Object(all) => 1 + all.values().map(|v| 1 + parts(v)).sum::<usize>(),
            _ => 0,
        }
    }
    let empty = parts(&serde_json::from_slice(&with_input("[]")).unwrap());
    for tiny in ["0", "[]", "{}"] {
        let of_one = if tiny == "0" { 1 } else { 2 };
        let count = (100_000 - empty) / of_one;
        let fill = |count: usize, rest: usize| {
            let all = [vec![tiny; count], vec!["0"; rest]].concat();
            with_input(&format!("[{}]", all.join(",")))
        };
        let rest = (100_000 - empty) % of_one;
        check_body(&fill(count, rest), claude()).unwrap();
        let refused = check_body(&fill(count, rest + 1), claude()).unwrap_err();
        assert_eq!(refused.code, Code::TooManyParts, "{tiny}");
    }
}

#[test]
fn only_one_line_passes_and_the_body_has_one_clear_end() {
    use Code::*;
    for pair in &PAIRS {
        let body = full(pair).0.as_bytes();
        let good = with_length(body, pair);
        let sent = check_all(&good, pair).unwrap();
        let path = pair.line.split(' ').nth(1).unwrap();
        let other = |to: &str| changed(&good, format!(" {path} ").as_bytes(), to.as_bytes());
        let (plain, query) = path.split_once('?').unwrap_or((path, ""));
        let mut lines = vec![
            other(&format!(" http://model{path} ")),
            other(&format!(" /{path} ")),
            other(&format!(" {plain}/ ")),
            other(&format!(" {plain}/count_tokens?{query} ")),
            other(&format!(" {plain}?beta=false ")),
            other(&format!(" {plain}?beta=true&autoload=1 ")),
            other(&format!(" {plain}? ")),
            other(&format!(" {} ", path.replace("/v1/", "/v1//"))),
            other(&format!(" {} ", path.replace("/v1/", "/v1/%2e/"))),
            other(&format!(" {} ", path.replace("/v1/", "/v1/../v1/"))),
            other(&format!(" {} ", path.replace("/v1/", "/%761/"))),
            other(&format!(" {} ", path.to_uppercase())),
            other(&format!("  {path} ")),
            other(" /v1/models "),
            changed(&good, b"POST", b"GET"),
            changed(&good, b"POST", b"post"),
            changed(&good, b"HTTP/1.1", b"HTTP/1.0"),
            changed(&good, b"HTTP/1.1", b"HTTP/1.1 "),
        ];
        lines.push([b"\r\n", &good[..]].concat());
        for request in lines {
            let refused = check_all(&request, pair).unwrap_err();
            let line = String::from_utf8_lossy(&request[..60]).into_owned();
            assert_eq!(refused.code, Line, "{line}");
        }

        let framed = |framing: &str| [with_head(framing, pair), body.to_vec()].concat();
        let n = body.len();
        let same = [
            format!("content-LENGTH:{n}"),
            format!("Content-Length: \t{n} "),
            format!("X-Other: a\u{fc}: b\r\nContent-Length: {n}"),
        ];
        for framing in same {
            assert_eq!(check_all(&framed(&framing), pair).unwrap(), sent);
        }
        for (framing, code) in [
            (
                format!("Content-Length: {n}\r\nContent-Length: {n}"),
                Length,
            ),
            (format!("Content-Length: {n}, {n}"), Length),
            (format!("Content-Length: +{n}"), Length),
            (format!("Content-Length: 0x{n:x}"), Length),
            ("Content-Length:".into(), Length),
            ("Content-Length: 99999999999999999999999".into(), Length),
            ("X-Other: 1".into(), Length),
            (
                format!("Content-Length: {n}\r\nTransfer-Encoding: chunked"),
                Length,
            ),
            ("Transfer-Encoding: gzip, chunked".into(), Pieces),
            (
                "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked".into(),
                Pieces,
            ),
            (
                format!("Content-Length: {n}\r\nContent-Encoding: gzip"),
                Packed,
            ),
            (
                format!("Content-Length: {n}\r\ncontent-encoding: identity"),
                Packed,
            ),
            (format!("Content-Length : {n}"), Head),
            (format!("Content-Length: {n}\r\n X: folded"), Head),
            (format!("Content-Length: {n}\r\nX: a\nY: b"), Head),
            (format!("Content-Length: {n}\r\nX: a\rY: b"), Head),
            (format!("Content-Length: {n}\r\nX: a\0"), Head),
            (format!("Content-Length: {n}\r\nX: a\u{c}"), Head),
            (format!("Content-Length: {n}\r\nX"), Head),
            (
                format!("Content-Length: {n}\r\nX: {}", "a".repeat(64 * 1024)),
                Head,
            ),
        ] {
            let refused = check_all(&framed(&framing), pair).unwrap_err();
            assert_eq!(refused.code, code, "{}", &framing[..framing.len().min(80)]);
        }

        // One byte too few and too many.
        assert_eq!(
            check_all(&good[..good.len() - 1], pair).unwrap_err().code,
            Length
        );
        let longer = [&good[..], b" "].concat();
        assert_eq!(check_all(&longer, pair).unwrap_err().code, Length);
        let more = framed(&format!("Content-Length: {}", n + 1));
        assert_eq!(check_all(&more, pair).unwrap_err().code, Length);
        let less = framed(&format!("Content-Length: {}", n - 1));
        assert_eq!(check_all(&less, pair).unwrap_err().code, NotJson);

        for size in [1, 7, 1000, n] {
            assert_eq!(check_all(&in_pieces(body, size, pair), pair).unwrap(), sent);
        }
        let pieces = in_pieces(body, n, pair);
        let size = format!("{n:X}\r\n");
        let end: &[u8] = b"\r\n0\r\n\r\n";
        let ended = |to: &[u8]| [&pieces[..pieces.len() - end.len()], to].concat();
        assert_eq!(ended(end), pieces);
        for (request, code) in [
            (
                changed(
                    &pieces,
                    size.as_bytes(),
                    format!("{n:X};a=b\r\n").as_bytes(),
                ),
                Pieces,
            ),
            (
                changed(&pieces, size.as_bytes(), format!("{n:X} \r\n").as_bytes()),
                Pieces,
            ),
            (
                changed(&pieces, size.as_bytes(), format!("0x{n:X}\r\n").as_bytes()),
                Pieces,
            ),
            (
                changed(&pieces, size.as_bytes(), format!("{n:09X}\r\n").as_bytes()),
                Pieces,
            ),
            (
                changed(&pieces, size.as_bytes(), format!("{n:X}\n").as_bytes()),
                Pieces,
            ),
            (changed(&pieces, size.as_bytes(), b"\r\n"), Pieces),
            (ended(b"0\r\n\r\n"), Pieces),
            (ended(b"\r\n0\r\nX: y\r\n\r\n"), Pieces),
            (ended(b"\r\n0\r\n"), Length),
            (ended(b"\r\n"), Length),
            (ended(b"\r\n0\r\n\r\nx"), Length),
        ] {
            assert_eq!(check_all(&request, pair).unwrap_err().code, code);
        }
    }
}

#[test]
fn each_cut_gives_the_same_answer_and_a_part_never_passes() {
    for pair in [claude(), codex()] {
        let good = full(pair).0.as_bytes();
        let mut requests = vec![with_length(good, pair), in_pieces(good, 100, pair)];
        // Some that are refused, at the beginning, in the middle and at the end.
        for (from, to) in [
            (
                &br#""stream":true"#[..],
                &br#""stream":true,"\u0073tream":true"#[..],
            ),
            (b"\\u00fc", b"\\ud83d"),
            (b"qwen3-coder", b"qwen3-coder2"),
        ] {
            requests.push(with_length(&changed(good, from, to), pair));
        }
        requests.push([with_length(good, pair), b"x".to_vec()].concat());
        for (number, request) in requests.iter().enumerate() {
            let answer = check_all(request, pair);
            assert_eq!(answer.is_ok(), number < 2);
            for first in 1..request.len() {
                let mut cut = whole(request);
                cut.first = first;
                let same = check_from(&mut cut, pair, &allowed());
                assert_eq!(same, answer, "cut at {first} of request {number}");
                if number < 2 {
                    check_all(&request[..first], pair).unwrap_err();
                }
            }
            let mut single = whole(request);
            (single.first, single.then) = (1, 1);
            assert_eq!(check_from(&mut single, pair, &allowed()), answer);
        }
    }
}

/// The body with one text that is as long as it takes to make `size` bytes.
fn of_size(size: usize) -> Vec<u8> {
    let empty = with_input("\"\"").len();
    with_input(&format!("\"{}\"", "a".repeat(size - empty)))
}

#[test]
fn the_largest_request_passes_in_all_pieces_and_one_byte_more_does_not() {
    // Without optimization, and beside the other tests, this takes a while.
    let mut allowed = allowed();
    allowed.limits.time *= 10;
    let check_all = |request: &[u8], pair| check_from(&mut whole(request), pair, &allowed);
    let largest = of_size(32 * MIB);
    assert_eq!(largest.len(), 32 * MIB);
    let request = with_length(&largest, claude());
    let sent = check_all(&request, claude()).unwrap();
    assert!(sent.len() > 32 * MIB - 2000);
    // At each border of our own buffers, beside them, and as single bytes.
    for (first, then) in [(64 * 1024, 64 * 1024), (1, 64 * 1024), (1, 1)] {
        let mut from = Given {
            rest: &request,
            first,
            then,
        };
        assert_eq!(check_from(&mut from, claude(), &allowed), Ok(sent.clone()));
    }
    let pieces = in_pieces(&largest, 64 * 1024 - 1, claude());
    assert_eq!(check_all(&pieces, claude()), Ok(sent));

    let more = of_size(32 * MIB + 1);
    for request in [
        with_length(&more, claude()),
        in_pieces(&more, 64 * 1024, claude()),
    ] {
        let refused = check_all(&request, claude()).unwrap_err();
        assert_eq!((refused.code, refused.pictures), (Code::TooLarge, false));
    }
    // The limit counts bytes, also those that say nothing.
    let good = full(claude()).0.as_bytes();
    allowed.limits.bytes = good.len();
    let check = |body: &[u8]| {
        let request = with_length(body, claude());
        check_from(&mut whole(&request), claude(), &allowed).map_err(|refused| refused.code)
    };
    check(good).unwrap();
    assert_eq!(check(&[good, b" "].concat()), Err(Code::TooLarge));
}

#[test]
fn a_request_that_is_too_large_says_whether_pictures_are_the_reason() {
    let png = format!("iVBORw0KGgoAAAAN{}", "AAAA".repeat(5000));
    let text = "a".repeat(20_000);
    for pair in &PAIRS {
        let good = full(pair).0;
        let small = good.len() + 100;
        // Many small pictures, one that is just being read at the limit, a PDF, and a long text.
        let picture = good.replacen("iVBORw0KGgoAAAANSUhEUg==", &png, 1);
        let mut cases = vec![(picture.clone(), small + 10_000, true)];
        cases.push((picture.clone(), picture.len() - 10, true));
        // What tells that it is a picture, and in whose message, stands behind the limit.
        let sorted = written(&serde_json::from_str(&picture).unwrap(), false, false);
        let inside = sorted.find(&png).unwrap() + png.len() - 100;
        cases.push((sorted, inside, true));
        let long = match is_claude(pair) {
            true => good.replacen("a.txt", &text, 1),
            false => good.replacen("\"output\":\"a.txt", &format!("\"output\":\"{text}"), 1),
        };
        cases.push((long.clone(), small + 10_000, false));
        cases.push((long.clone(), long.len() - 1, false));
        if is_claude(pair) {
            let pdf = good.replacen("JVBERi0xLjQ=", &png, 1);
            cases.push((pdf.clone(), pdf.len() - 1, true));
        }
        for (body, bytes, pictures) in cases {
            let mut allowed = allowed();
            let request = with_length(body.as_bytes(), pair);
            check_from(&mut whole(&request), pair, &allowed).unwrap();
            allowed.limits.bytes = body.len();
            check_from(&mut whole(&request), pair, &allowed).unwrap();
            allowed.limits.bytes = bytes;
            for request in [request, in_pieces(body.as_bytes(), 999, pair)] {
                let refused = check_from(&mut whole(&request), pair, &allowed).unwrap_err();
                assert_eq!(refused.code, Code::TooLarge);
                assert_eq!(refused.pictures, pictures, "{} {bytes}", pair.agent);
            }
        }
    }
}

/// Gives one byte at a time with a pause before each, or nothing after the first `stop` bytes.
struct Slow<'a> {
    rest: &'a [u8],
    pause: Duration,
    stop: usize,
    /// It never gives up by itself, so only the check can end it.
    deaf: bool,
    /// How long it takes to say that nothing more is there.
    more: Duration,
}

impl Source for Slow<'_> {
    fn read(&mut self, into: &mut [u8], until: Instant) -> io::Result<usize> {
        let left = until.saturating_duration_since(Instant::now());
        if self.stop == 0 || left < self.pause && !self.deaf {
            thread::sleep(left);
            return Err(ErrorKind::TimedOut.into());
        }
        thread::sleep(self.pause);
        let size = self.stop.min(into.len()).min(self.rest.len());
        let size = if self.pause.is_zero() {
            size
        } else {
            size.min(1)
        };
        into[..size].copy_from_slice(&self.rest[..size]);
        self.rest = &self.rest[size..];
        self.stop -= size;
        Ok(size)
    }

    fn more(&mut self) -> io::Result<bool> {
        thread::sleep(self.more);
        Ok(!self.rest.is_empty())
    }
}

#[test]
fn a_check_ends_after_its_time_also_while_bytes_drip() {
    let body = full(claude()).0.as_bytes();
    let request = with_length(body, claude());
    let end_of_head = request.len() - body.len();
    let drip = Duration::from_millis(5);
    let check = |pause, stop, time, deaf, more| {
        let mut allowed = allowed();
        allowed.limits.time = time;
        let mut from = Slow {
            rest: &request,
            pause,
            stop,
            deaf,
            more,
        };
        let begin = Instant::now();
        let answer = check_from(&mut from, claude(), &allowed).map_err(|refused| refused.code);
        (answer.map(|_| ()), begin.elapsed())
    };
    let (zero, short) = (Duration::ZERO, Duration::from_millis(500));
    let all = usize::MAX;
    assert_eq!(check(zero, all, short * 40, false, short).0, Ok(()));
    for (pause, stop, deaf, more) in [
        (zero, end_of_head - 1, false, zero),
        (zero, end_of_head, false, zero),
        (zero, request.len() - 1, false, zero),
        (drip, all, false, zero),
        (drip, all, true, zero),
        // Everything is there and right, and the time ends with the last question.
        (zero, all, false, short),
    ] {
        let (answer, took) = check(pause, stop, short, deaf, more);
        assert_eq!(answer, Err(Code::TooSlow));
        // Once for the head and once for the body.
        assert!(
            took >= short && took < 2 * short + Duration::from_secs(2),
            "{took:?}"
        );
    }
}

#[test]
fn the_memory_to_set_aside_comes_from_the_head() {
    let allowed = allowed();
    let room = |framing: &str| {
        let request = with_head(framing, claude());
        let mut from = whole(&request);
        head(&mut from, claude(), &allowed).unwrap().room()
    };
    let most = room("Transfer-Encoding: chunked");
    assert!((72 * MIB..73 * MIB).contains(&most), "{most}");
    assert_eq!(room(&format!("Content-Length: {}", 32 * MIB)), most);
    assert_eq!(room(&format!("Content-Length: {}", u64::MAX)), most);
    let small = room("Content-Length: 1000");
    assert!((3000..MIB).contains(&small), "{small}");
}

/// A table has no field twice in one shape, and where a place can hold several shapes, their first
/// field tells them apart.
#[test]
fn the_tables_are_clear() {
    for pair in &PAIRS {
        for shape in shapes(pair) {
            for (at, field) in shape.fields.iter().enumerate() {
                assert!(shape.fields[..at].iter().all(|f| f.name != field.name));
                let of = inside(field);
                let first = |i: usize| match of[i].fields[0].rule {
                    Rule::Word(words) if of[i].fields[0].must => words,
                    _ => &[],
                };
                for i in 1..of.len() {
                    assert!(!first(i).is_empty() && !first(0).is_empty());
                    assert_eq!(of[i].fields[0].name, of[0].fields[0].name);
                    assert!((0..i).all(|j| first(i).iter().all(|w| !first(j).contains(w))));
                }
            }
        }
    }
}

/// 100,000 made-up requests, half of them with a fault. A second reader in another language makes
/// them and judges what comes out: the same as it reads itself, less the dropped fields.
#[test]
fn a_second_reader_sees_the_same_in_what_passes() {
    let runs: Vec<_> = (1..=4)
        .map(|seed| thread::spawn(move || reader::judge(&["made-up", &seed.to_string(), "25000"])))
        .collect();
    for run in runs {
        println!("{}", run.join().unwrap());
    }
}
