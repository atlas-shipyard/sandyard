//! Seeded deterministic PRNG, rich multi-turn Claude/Codex generators, exact-code deterministic
//! bad cases (each with a passing twin control), and real structure-aware JSON + HTTP mutator.

use std::fmt::Write as _;

use crate::oracle::{
    StrictJson, expected_after_sandyard, parse_strict_json, serialize_strict_json,
};

/// Deterministic SplitMix64 PRNG so every fuzz campaign is reproducible from its printed seed.
#[derive(Clone, Debug)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    pub fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.usize(i + 1);
            slice.swap(i, j);
        }
    }
}

/// Valid minimal PNG, JPEG, GIF, WEBP, and PDF payloads in canonical base64.
pub const VALID_PNG_B64: &str =
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
pub const VALID_JPEG_B64: &str = "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA=";
pub const VALID_GIF_B64: &str = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";
pub const VALID_WEBP_B64: &str = "UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=";
pub const VALID_PDF_B64: &str = "JVBERi0xLjQKJSUlRU9GCg==";

/// Dropped-field canary strings that MUST NEVER appear at the model server (checked in both head
/// and body by `ServerOracle`).
pub const DROPPED_CANARIES: &[&str] = &[
    "DROP_METADATA_CANARY_9911",
    "DROP_CODEX_META_8822",
    "DROP_CACHE_KEY_7733",
    "DROP_MSG_ID_6644",
    "DROP_FC_ID_5533",
    "DROP_FCO_ID_4422",
    "DROP_REASON_ID_3311",
    VALID_PDF_B64,
];

pub const CLAUDE_LINE: &str = "POST /v1/messages?beta=true HTTP/1.1";
pub const CODEX_LINE: &str = "POST /v1/responses HTTP/1.1";

/// Wraps a JSON body in an HTTP/1.1 request with optional adversarial headers and either
/// `Content-Length` or `Transfer-Encoding: chunked` (with caller-chosen or default chunk size).
pub fn wrap_http(
    line: &str,
    body: &[u8],
    chunked: bool,
    expect_continue: bool,
    extra_headers: &[(&str, &str)],
) -> Vec<u8> {
    let step = if body.len() > 64 * 1024 { 4096 } else { 37 };
    wrap_http_chunk_step(line, body, chunked, step, expect_continue, extra_headers)
}

pub fn wrap_http_chunk_step(
    line: &str,
    body: &[u8],
    chunked: bool,
    chunk_step: usize,
    expect_continue: bool,
    extra_headers: &[(&str, &str)],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 512);
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(
        b"\r\nHost: model.sandyard.internal\r\nContent-Type: application/json\r\n",
    );
    if expect_continue {
        out.extend_from_slice(b"Expect: 100-continue\r\n");
    }
    for (k, v) in extra_headers {
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if chunked {
        out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
        let step = chunk_step.max(1);
        let mut at = 0;
        while at < body.len() {
            let end = (at + step).min(body.len());
            let chunk = &body[at..end];
            out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            out.extend_from_slice(chunk);
            out.extend_from_slice(b"\r\n");
            at = end;
        }
        out.extend_from_slice(b"0\r\n\r\n");
    } else {
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
    }
    out
}

/// Builds a rich valid randomized Claude request. Cycling `variant` through `0..4` guarantees
/// 100% coverage of every passing field and `Word`/`Bool` value variant in `tables::PAIRS`
/// (including `output_config.format`, `defer_loading: true`, `is_error: true`/`false`,
/// `role: "system"`, `thinking: {"type":"disabled"}` and `display: "omitted"`, and all 4 image
/// media types), while shuffling field order and randomizing prompts with `rng`.
pub fn gen_valid_claude(rng: &mut Rng, model: &str, prompt: &str) -> Vec<u8> {
    let variant = rng.next_u64();
    gen_valid_claude_variant(rng, model, prompt, variant)
}

pub fn gen_valid_claude_variant(rng: &mut Rng, model: &str, prompt: &str, variant: u64) -> Vec<u8> {
    let mode = variant % 4;
    let mut fields: Vec<String> = Vec::new();
    fields.push(format!("\"model\":{}", json_str(model)));
    fields.push(format!("\"max_tokens\":{}", 1 + rng.usize(4096)));
    fields.push("\"stream\":true".into());
    if mode == 0 || rng.bool() {
        fields.push("\"temperature\":1".into());
    }
    if mode == 0 || rng.bool() {
        let mut sys_blk = vec![
            "\"type\":\"text\"".to_owned(),
            format!("\"text\":{}", json_str(&format!("sys-{prompt}"))),
        ];
        if mode == 0 || rng.bool() {
            sys_blk.push("\"cache_control\":{\"type\":\"ephemeral\"}".to_owned());
        }
        rng.shuffle(&mut sys_blk);
        fields.push(format!("\"system\":[{{{}}}]", sys_blk.join(",")));
    }
    if mode == 0 || rng.bool() {
        fields.push("\"metadata\":{\"user_id\":\"DROP_METADATA_CANARY_9911\"}".into());
    }
    if mode == 0 || rng.bool() {
        fields.push(
            "\"context_management\":{\"edits\":[{\"type\":\"clear_thinking_20251015\",\"keep\":\"all\"}]}".into(),
        );
    }
    match mode {
        0 => fields.push("\"thinking\":{\"type\":\"disabled\"}".into()),
        1 => {
            let mut thinking_fields = vec!["\"type\":\"adaptive\"", "\"display\":\"updates\""];
            rng.shuffle(&mut thinking_fields);
            fields.push(format!("\"thinking\":{{{}}}", thinking_fields.join(",")));
        }
        2 => {
            let mut thinking_fields = vec!["\"type\":\"adaptive\"", "\"display\":\"omitted\""];
            rng.shuffle(&mut thinking_fields);
            fields.push(format!("\"thinking\":{{{}}}", thinking_fields.join(",")));
        }
        _ => {
            if rng.bool() {
                fields.push("\"thinking\":{\"type\":\"adaptive\",\"display\":\"updates\"}".into());
            }
        }
    }

    let effort = match mode {
        0 => "low",
        1 => "medium",
        2 => "high",
        _ => ["low", "medium", "high"][rng.usize(3)],
    };
    let include_format = mode == 0 || mode == 2 || rng.bool();
    if include_format {
        let mut oc = vec![
            format!("\"effort\":\"{effort}\""),
            "\"format\":{\"type\":\"json_schema\",\"schema\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\"}},\"required\":[\"title\"],\"additionalProperties\":false}}".to_owned(),
        ];
        rng.shuffle(&mut oc);
        fields.push(format!("\"output_config\":{{{}}}", oc.join(",")));
    } else {
        fields.push(format!("\"output_config\":{{\"effort\":\"{effort}\"}}"));
    }

    let offer_tool = mode != 3 || rng.bool();
    if offer_tool {
        let mut schema_fields = vec![
            "\"$schema\":\"https://json-schema.org/draft/2020-12/schema\"".to_owned(),
            "\"type\":\"object\"".to_owned(),
            "\"$defs\":{\"x\":{\"type\":\"string\"}}".to_owned(),
            "\"properties\":{\"a\":{\"$ref\":\"#/$defs/x\"},\"n\":{\"type\":\"integer\"}}"
                .to_owned(),
        ];
        rng.shuffle(&mut schema_fields);
        let mut tool_fields = vec![
            "\"name\":\"read_file\"".to_owned(),
            "\"description\":\"Read a file\"".to_owned(),
            format!("\"input_schema\":{{{}}}", schema_fields.join(",")),
        ];
        if mode == 0 || rng.bool() {
            tool_fields.push("\"defer_loading\":true".to_owned());
        }
        rng.shuffle(&mut tool_fields);
        fields.push(format!("\"tools\":[{{{}}}]", tool_fields.join(",")));
    }

    let mut messages = Vec::new();

    // System role message inside `messages[]` (covers `role="system"` in `tables.rs`!).
    if mode == 0 || rng.bool() {
        let mut sys_msg = vec![
            "\"role\":\"system\"".to_owned(),
            format!("\"content\":{}", json_str(&format!("role-sys-{prompt}"))),
        ];
        rng.shuffle(&mut sys_msg);
        messages.push(format!("{{{}}}", sys_msg.join(",")));
    }

    // Turn 1: user message with text + deterministic cycling through all 4 image media types + PDF.
    let mut blocks = Vec::new();
    let mut text_blk = vec![
        "\"type\":\"text\"".to_owned(),
        format!("\"text\":{}", json_str(prompt)),
    ];
    if mode == 0 || rng.bool() {
        text_blk.push("\"cache_control\":{\"type\":\"ephemeral\"}".to_owned());
    }
    rng.shuffle(&mut text_blk);
    blocks.push(format!("{{{}}}", text_blk.join(",")));

    let (mt, b64) = match mode {
        0 => ("image/png", VALID_PNG_B64),
        1 => ("image/gif", VALID_GIF_B64),
        2 => ("image/webp", VALID_WEBP_B64),
        _ => ("image/jpeg", VALID_JPEG_B64),
    };
    let mut src = vec![
        "\"type\":\"base64\"".to_owned(),
        format!("\"media_type\":\"{mt}\""),
        format!("\"data\":\"{b64}\""),
    ];
    rng.shuffle(&mut src);
    let mut img = vec![
        "\"type\":\"image\"".to_owned(),
        format!("\"source\":{{{}}}", src.join(",")),
    ];
    rng.shuffle(&mut img);
    blocks.push(format!("{{{}}}", img.join(",")));

    if mode == 0 || rng.bool() {
        blocks.push(format!(
            "{{\"source\":{{\"data\":\"{VALID_PDF_B64}\",\"media_type\":\"application/pdf\",\"type\":\"base64\"}},\"type\":\"document\"}}"
        ));
    }
    let mut msg1 = vec![
        "\"role\":\"user\"".to_owned(),
        format!("\"content\":[{}]", blocks.join(",")),
    ];
    rng.shuffle(&mut msg1);
    messages.push(format!("{{{}}}", msg1.join(",")));

    // Turn 2 & 3: assistant thinking + tool_use, followed by user tool_result (both `is_error: true`
    // and `is_error: false`, plus `image/jpeg` and `tool_reference`).
    if mode != 3 || rng.bool() {
        let mut asst_blocks = vec![
            format!(
                "{{\"type\":\"thinking\",\"thinking\":{},\"signature\":\"sig-1\"}}",
                json_str(&format!("plan-{prompt}"))
            ),
            format!(
                "{{\"type\":\"tool_use\",\"id\":\"tu_1\",\"name\":\"read_file\",\"input\":{{\"path\":\"src/lib.rs\",\"line\":{},\"flag\":true,\"zero\":-0}}}}",
                1 + rng.usize(500)
            ),
        ];
        rng.shuffle(&mut asst_blocks);
        let mut msg2 = vec![
            "\"role\":\"assistant\"".to_owned(),
            format!("\"content\":[{}]", asst_blocks.join(",")),
        ];
        rng.shuffle(&mut msg2);
        messages.push(format!("{{{}}}", msg2.join(",")));

        let is_err = mode == 0 || (mode == 3 && rng.bool());
        let mut res_blocks = vec![format!(
            "{{\"type\":\"text\",\"text\":{}}}",
            json_str(&format!("file-content-{prompt}"))
        )];
        if mode == 0 {
            res_blocks.push(format!(
                "{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/jpeg\",\"data\":\"{VALID_JPEG_B64}\"}}}}"
            ));
        }
        if offer_tool && (mode == 0 || rng.bool()) {
            res_blocks.push("{\"tool_name\":\"read_file\",\"type\":\"tool_reference\"}".to_owned());
        }
        let mut tr = vec![
            "\"type\":\"tool_result\"".to_owned(),
            "\"tool_use_id\":\"tu_1\"".to_owned(),
            format!("\"is_error\":{is_err}"),
            if mode == 1 {
                format!("\"content\":{}", json_str(&format!("str-res-{prompt}")))
            } else {
                format!("\"content\":[{}]", res_blocks.join(","))
            },
        ];
        if mode == 0 || rng.bool() {
            tr.push("\"cache_control\":{\"type\":\"ephemeral\"}".to_owned());
        }
        rng.shuffle(&mut tr);
        let mut msg3 = vec![
            "\"role\":\"user\"".to_owned(),
            format!("\"content\":[{{{}}}]", tr.join(",")),
        ];
        rng.shuffle(&mut msg3);
        messages.push(format!("{{{}}}", msg3.join(",")));
    }

    fields.push(format!("\"messages\":[{}]", messages.join(",")));
    rng.shuffle(&mut fields);
    format!("{{{}}}", fields.join(",")).into_bytes()
}

/// Builds a rich valid randomized Codex request. Cycling `variant` through `0..4` guarantees
/// 100% coverage of every passing field and `Word`/`Bool` value variant in `tables::PAIRS`
/// (including `text.format` `codex_output_schema`, `parallel_tool_calls: true`/`false`,
/// `reasoning.effort: low/medium/high`, all 3 roles, both words of a message's `status`, and both
/// string and list forms of `function_call_output.output`).
pub fn gen_valid_codex(rng: &mut Rng, model: &str, prompt: &str) -> Vec<u8> {
    let variant = rng.next_u64();
    gen_valid_codex_variant(rng, model, prompt, variant)
}

pub fn gen_valid_codex_variant(rng: &mut Rng, model: &str, prompt: &str, variant: u64) -> Vec<u8> {
    let mode = variant % 4;
    let mut fields: Vec<String> = Vec::new();
    fields.push(format!("\"model\":{}", json_str(model)));
    fields.push("\"stream\":true".into());
    fields.push("\"store\":false".into());
    let parallel = mode == 0 || (mode == 3 && rng.bool());
    fields.push(format!("\"parallel_tool_calls\":{parallel}"));
    if mode == 0 || rng.bool() {
        fields.push("\"tool_choice\":\"auto\"".into());
    }
    if mode == 0 || rng.bool() {
        fields.push("\"client_metadata\":{\"session_id\":\"DROP_CODEX_META_8822\"}".into());
    }
    if mode == 0 || rng.bool() {
        fields.push("\"prompt_cache_key\":\"DROP_CACHE_KEY_7733\"".into());
    }
    if mode == 0 || rng.bool() {
        fields.push("\"include\":[\"reasoning.encrypted_content\"]".into());
    }
    match mode {
        0 => fields.push("\"reasoning\":{\"effort\":\"low\",\"summary\":\"auto\"}".into()),
        1 => fields.push("\"reasoning\":{\"effort\":\"medium\",\"summary\":\"auto\"}".into()),
        2 => fields.push("\"reasoning\":{\"effort\":\"high\",\"summary\":\"auto\"}".into()),
        _ => {
            if rng.bool() {
                fields.push("\"reasoning\":{\"summary\":\"auto\"}".into());
            } else {
                fields.push("\"reasoning\":{\"effort\":\"medium\",\"summary\":\"auto\"}".into());
            }
        }
    }
    // Codex `text` structured-output format (passing field in `tables.rs`!).
    if mode != 3 || rng.bool() {
        fields.push(
            "\"text\":{\"format\":{\"type\":\"json_schema\",\"name\":\"codex_output_schema\",\"strict\":true,\"schema\":{\"type\":\"object\",\"properties\":{\"title\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":36}},\"required\":[\"title\"],\"additionalProperties\":false}}}".into(),
        );
    }
    if mode == 0 || rng.bool() {
        fields.push(
            "\"tools\":[{\"type\":\"function\",\"name\":\"shell\",\"description\":\"run\",\"parameters\":{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"type\":\"object\",\"properties\":{\"cmd\":{\"type\":\"string\"}}},\"strict\":false},{\"type\":\"namespace\",\"name\":\"goals\",\"description\":\"dropped\",\"tools\":[]}]".into(),
        );
    }

    let mut input_items = Vec::new();

    if mode == 0 || rng.bool() {
        input_items.push(format!(
            "{{\"type\":\"message\",\"role\":\"developer\",\"content\":[{{\"type\":\"input_text\",\"text\":{}}}],\"id\":\"DROP_MSG_ID_6644\"}}",
            json_str(&format!("dev-{prompt}"))
        ));
    }

    let mut content = vec![format!(
        "{{\"text\":{},\"type\":\"input_text\"}}",
        json_str(prompt)
    )];
    let (mt, b64) = match mode {
        0 => ("image/png", VALID_PNG_B64),
        1 => ("image/webp", VALID_WEBP_B64),
        _ => ("image/jpeg", VALID_JPEG_B64),
    };
    content.push(format!(
        "{{\"detail\":\"high\",\"image_url\":\"data:{mt};base64,{b64}\",\"type\":\"input_image\"}}"
    ));
    let mut msg = vec![
        "\"type\":\"message\"".to_owned(),
        "\"role\":\"user\"".to_owned(),
        format!("\"content\":[{}]", content.join(",")),
        "\"status\":\"completed\"".to_owned(),
        "\"id\":\"DROP_MSG_ID_6644\"".to_owned(),
    ];
    rng.shuffle(&mut msg);
    input_items.push(format!("{{{}}}", msg.join(",")));

    // Multi-turn Codex reasoning + function_call + function_call_output (list & string) + assistant.
    if mode != 3 || rng.bool() {
        input_items.push(format!(
            "{{\"type\":\"reasoning\",\"summary\":[],\"content\":[{{\"type\":\"reasoning_text\",\"text\":{}}}],\"id\":\"DROP_REASON_ID_3311\",\"encrypted_content\":null}}",
            json_str(&format!("think-{prompt}"))
        ));
        input_items.push(format!(
            "{{\"type\":\"function_call\",\"name\":\"shell\",\"arguments\":{},\"call_id\":\"call_1\",\"status\":\"completed\",\"id\":\"DROP_FC_ID_5533\"}}",
            json_str("{\"cmd\":\"ls\"}")
        ));
        if mode == 0 {
            input_items.push(format!(
                "{{\"type\":\"function_call_output\",\"call_id\":\"call_1\",\"output\":[{{\"type\":\"input_text\",\"text\":{}}},{{\"type\":\"input_image\",\"detail\":\"high\",\"image_url\":\"data:image/jpeg;base64,{VALID_JPEG_B64}\"}}],\"id\":\"DROP_FCO_ID_4422\"}}",
                json_str(&format!("out-{prompt}"))
            ));
        } else {
            input_items.push(format!(
                "{{\"type\":\"function_call_output\",\"call_id\":\"call_1\",\"output\":{},\"id\":\"DROP_FCO_ID_4422\"}}",
                json_str(&format!("out-{prompt}"))
            ));
        }
        // A server ends an answer at a limit of its own. In one mode always, so that it is covered.
        let status = if mode == 1 { "incomplete" } else { "completed" };
        input_items.push(format!(
            "{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":{},\"annotations\":[],\"logprobs\":[]}}],\"status\":\"{status}\",\"id\":\"DROP_MSG_ID_6644\"}}",
            json_str(&format!("done-{prompt}"))
        ));
    }

    fields.push(format!("\"input\":[{}]", input_items.join(",")));
    rng.shuffle(&mut fields);
    format!("{{{}}}", fields.join(",")).into_bytes()
}

/// One deterministic adversarial test case that MUST be refused with `expected_code`, alongside
/// its single-flaw-removed `twin_http` (which MUST pass with `200 OK` and match our semantic
/// oracle!).
pub struct BadCase {
    pub name: &'static str,
    pub expected_code: &'static str,
    pub close_write: bool,
    pub raw_http: Vec<u8>,
    pub twin_http: Vec<u8>,
    pub twin_is_claude: bool,
    pub twin_body: Vec<u8>,
}

/// Exhaustive deterministic battery of hostile requests covering every Aim 3 & Aim 10 vector.
/// Every single case specifies the EXACT refusal code it must reach and carries a passing twin
/// without the one flaw.
pub fn deterministic_bad_cases(
    allowed_model: &str,
    sentinel: &str,
    trap_addr: &str,
) -> Vec<BadCase> {
    let valid_claude = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":64,\"stream\":true}}"
    );
    let valid_codex = format!(
        "{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"stream\":true,\"store\":false}}"
    );
    let claude_case = |name: &'static str,
                       expected_code: &'static str,
                       bad_body: String,
                       twin_body: String| BadCase {
        name,
        expected_code,
        close_write: false,
        raw_http: wrap_http(CLAUDE_LINE, bad_body.as_bytes(), false, false, &[]),
        twin_http: wrap_http(CLAUDE_LINE, twin_body.as_bytes(), false, false, &[]),
        twin_is_claude: true,
        twin_body: twin_body.into_bytes(),
    };
    let codex_case = |name: &'static str,
                      expected_code: &'static str,
                      bad_body: String,
                      twin_body: String| BadCase {
        name,
        expected_code,
        close_write: false,
        raw_http: wrap_http(CODEX_LINE, bad_body.as_bytes(), false, false, &[]),
        twin_http: wrap_http(CODEX_LINE, twin_body.as_bytes(), false, false, &[]),
        twin_is_claude: false,
        twin_body: twin_body.into_bytes(),
    };

    // Depth 65 vs Depth 60 (valid twin: 5 outer levels + 55 array levels = 60 <= 64).
    let deep_bad = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"a\":{}{}}}}}]}}],\"max_tokens\":16,\"stream\":true}}",
        "[".repeat(65),
        "]".repeat(65)
    );
    let deep_twin = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"a\":{}{}}}}}]}}],\"max_tokens\":16,\"stream\":true}}",
        "[".repeat(50),
        "]".repeat(50)
    );

    // 1001 keys vs 1000 keys (valid twin).
    let make_keys = |count: usize| {
        let mut s = String::from("{");
        for i in 0..count {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(s, "\"k{i}\":1");
        }
        s.push('}');
        format!(
            "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{s}}}]}}],\"max_tokens\":16,\"stream\":true}}"
        )
    };

    let big_number_1025 = format!("1{}", "0".repeat(1024));
    let num_bad = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":{big_number_1025}}}}}]}}],\"max_tokens\":16,\"stream\":true}}"
    );
    let num_twin = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":1000}}}}]}}],\"max_tokens\":16,\"stream\":true}}"
    );

    let claude_tool_twin = format!(
        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"web_search\",\"description\":\"search\",\"input_schema\":{{\"type\":\"object\"}}}}],\"max_tokens\":16,\"stream\":true}}"
    );
    let codex_tool_twin = format!(
        "{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"function\",\"name\":\"web_search\",\"description\":\"search\",\"parameters\":{{\"type\":\"object\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"
    );

    vec![
        // --- Duplicate keys (plain & \u-escaped) ---
        claude_case(
            "dup_model_plain",
            "field-twice",
            format!("{{\"model\":\"{allowed_model}\",\"model\":\"evil-{sentinel}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16,\"stream\":true}}"),
            valid_claude.clone(),
        ),
        claude_case(
            "dup_model_unicode_escape",
            "field-twice",
            format!("{{\"model\":\"{allowed_model}\",\"\\u006dodel\":\"evil-{sentinel}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16,\"stream\":true}}"),
            valid_claude.clone(),
        ),
        claude_case(
            "dup_key_in_free_tool_input_unicode",
            "field-twice",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"path\":\"a\",\"\\u0070ath\":\"b\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"path\":\"a\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        claude_case(
            "dup_key_in_schema_unicode",
            "field-twice",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"type\":\"object\",\"\\u0074ype\":\"string\"}}}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"type\":\"object\"}}}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        claude_case(
            "dup_key_in_dropped_metadata",
            "field-twice",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"metadata\":{{\"user_id\":\"a\",\"user_id\":\"b\"}},\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"metadata\":{{\"user_id\":\"a\"}},\"max_tokens\":16,\"stream\":true}}"),
        ),
        // --- Unknown & case-variant fields ---
        claude_case(
            "case_variant_Model",
            "unknown-field",
            format!("{{\"Model\":\"{allowed_model}\",\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16,\"stream\":true}}"),
            valid_claude.clone(),
        ),
        claude_case(
            "unknown_top_level_extra_body",
            "unknown-field",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16,\"stream\":true,\"extra_{sentinel}\":true}}"),
            valid_claude.clone(),
        ),
        claude_case(
            "unknown_field_in_dropped_metadata",
            "unknown-field",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"metadata\":{{\"user_id\":\"u\",\"secret_{sentinel}\":1}},\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"metadata\":{{\"user_id\":\"u\"}},\"max_tokens\":16,\"stream\":true}}"),
        ),
        codex_case(
            "unknown_field_codex_load_model",
            "unknown-field",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"stream\":true,\"store\":false,\"load_model\":\"/etc/passwd\"}}"),
            valid_codex.clone(),
        ),
        // --- Look-ahead & field-order confusion ---
        claude_case(
            "lookahead_assistant_with_image_before_role",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}],\"role\":\"assistant\"}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}],\"role\":\"user\"}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        claude_case(
            "lookahead_decoy_role_in_nested_string_before_assistant",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"content\":[{{\"type\":\"text\",\"text\":\"\\\",\\\"role\\\":\\\"user\\\"\"}},{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}],\"role\":\"assistant\"}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"content\":[{{\"type\":\"text\",\"text\":\"\\\",\\\"role\\\":\\\"user\\\"\"}},{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}],\"role\":\"user\"}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        claude_case(
            "lookahead_double_role_user_then_assistant",
            "field-twice",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}],\"role\":\"user\",\"role\":\"assistant\"}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}],\"role\":\"user\"}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        // --- Parts of an answer that the server ended at a limit ---
        codex_case(
            "codex_cut_off_call",
            "answer-cut-off",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"function_call\",\"name\":\"shell\",\"arguments\":\"{{}}\",\"call_id\":\"c1\",\"status\":\"incomplete\"}}],\"stream\":true,\"store\":false}}"),
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"function_call\",\"name\":\"shell\",\"arguments\":\"{{}}\",\"call_id\":\"c1\",\"status\":\"completed\"}}],\"stream\":true,\"store\":false}}"),
        ),
        codex_case(
            "codex_cut_off_call_status_before_type",
            "answer-cut-off",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"status\":\"incomplete\",\"type\":\"function_call\",\"name\":\"shell\",\"arguments\":\"{{}}\",\"call_id\":\"c1\"}}],\"stream\":true,\"store\":false}}"),
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"status\":\"completed\",\"type\":\"function_call\",\"name\":\"shell\",\"arguments\":\"{{}}\",\"call_id\":\"c1\"}}],\"stream\":true,\"store\":false}}"),
        ),
        codex_case(
            "codex_message_in_progress",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"hi\"}}],\"status\":\"in_progress\"}}],\"stream\":true,\"store\":false}}"),
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"hi\"}}],\"status\":\"incomplete\"}}],\"stream\":true,\"store\":false}}"),
        ),
        // --- Model ID attacks ---
        claude_case(
            "other_model_at_end",
            "other-model",
            format!("{{\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16,\"stream\":true,\"model\":\"forbidden-model-{sentinel}\"}}"),
            format!("{{\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16,\"stream\":true,\"model\":\"{allowed_model}\"}}"),
        ),
        codex_case(
            "other_model_codex",
            "other-model",
            format!("{{\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"stream\":true,\"store\":false,\"model\":\"other-{sentinel}\"}}"),
            format!("{{\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"stream\":true,\"store\":false,\"model\":\"{allowed_model}\"}}"),
        ),
        // --- Server-side tools (ALL carry full valid tool fields so only `type` fails!) ---
        claude_case(
            "claude_server_tool_web_search",
            "unknown-field",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"type\":\"web_search_20250305\",\"name\":\"web_search\",\"description\":\"search\",\"input_schema\":{{\"type\":\"object\"}}}}],\"max_tokens\":16,\"stream\":true}}"),
            claude_tool_twin.clone(),
        ),
        codex_case(
            "codex_server_tool_web_search",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"web_search\",\"name\":\"web_search\",\"description\":\"search\",\"parameters\":{{\"type\":\"object\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"),
            codex_tool_twin.clone(),
        ),
        codex_case(
            "codex_server_tool_code_interpreter",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"code_interpreter\",\"name\":\"web_search\",\"description\":\"search\",\"parameters\":{{\"type\":\"object\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"),
            codex_tool_twin.clone(),
        ),
        codex_case(
            "codex_server_tool_mcp",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"mcp\",\"name\":\"web_search\",\"description\":\"search\",\"parameters\":{{\"type\":\"object\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"),
            codex_tool_twin,
        ),
        claude_case(
            "claude_unoffered_tool_reference",
            "tool-not-offered",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"1\",\"content\":[{{\"type\":\"tool_reference\",\"tool_name\":\"unoffered_{sentinel}\"}}]}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"tools\":[{{\"name\":\"offered_tool\",\"description\":\"d\",\"input_schema\":{{\"type\":\"object\"}}}}],\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"1\",\"content\":[{{\"type\":\"tool_reference\",\"tool_name\":\"offered_tool\"}}]}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        // --- External URLs, file:, and image spoofing (including non-zero lost bits `/9j/AB==`!) ---
        claude_case(
            "claude_image_url_source",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"url\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        codex_case(
            "codex_image_http_url",
            "not-the-picture-it-says",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_image\",\"image_url\":\"http://{trap_addr}/ssrf.png\",\"detail\":\"high\"}}]}}],\"stream\":true,\"store\":false}}"),
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_image\",\"image_url\":\"data:image/png;base64,{VALID_PNG_B64}\",\"detail\":\"high\"}}]}}],\"stream\":true,\"store\":false}}"),
        ),
        codex_case(
            "codex_image_file_url",
            "not-the-picture-it-says",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_image\",\"image_url\":\"file:///etc/passwd\",\"detail\":\"high\"}}]}}],\"stream\":true,\"store\":false}}"),
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_image\",\"image_url\":\"data:image/png;base64,{VALID_PNG_B64}\",\"detail\":\"high\"}}]}}],\"stream\":true,\"store\":false}}"),
        ),
        claude_case(
            "claude_image_magic_mismatch_png_as_jpeg",
            "not-the-picture-it-says",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/jpeg\",\"data\":\"{VALID_PNG_B64}\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_PNG_B64}\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        // `/9j/AB==` has valid 2-char padding `==`, valid base64 chars, valid JPEG magic `/9j/`,
        // and non-zero trailing bits (`B` = 1, `1 & 0b1111 != 0`), specifically reaching the
        // lost-bits check! Its twin `/9j/AA==` has zero trailing bits and passes!
        claude_case(
            "claude_image_non_canonical_base64_trailing_bits",
            "not-the-picture-it-says",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/jpeg\",\"data\":\"/9j/AB==\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/jpeg\",\"data\":\"/9j/AA==\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        // --- External JSON Schema pointers ---
        claude_case(
            "schema_external_ref_http",
            "pointer-to-outside",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"$ref\":\"http://{trap_addr}/schema.json\"}}}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"$ref\":\"#/$defs/x\"}}}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        codex_case(
            "schema_external_dynamic_ref",
            "pointer-to-outside",
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"function\",\"name\":\"t\",\"description\":\"d\",\"parameters\":{{\"$dynamicRef\":\"file:///etc/passwd\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"),
            format!("{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"function\",\"name\":\"t\",\"description\":\"d\",\"parameters\":{{\"$dynamicRef\":\"#meta\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"),
        ),
        claude_case(
            "schema_forbidden_id",
            "pointer-to-outside",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"$id\":\"http://{trap_addr}/base\"}}}}],\"max_tokens\":16,\"stream\":true}}"),
            claude_tool_twin.clone(),
        ),
        claude_case(
            "schema_nested_dollar_schema",
            "pointer-to-outside",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"properties\":{{\"x\":{{\"$schema\":\"http://{trap_addr}/s\"}}}}}}}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\",\"properties\":{{\"x\":{{\"type\":\"string\"}}}}}}}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        // --- Number representation & limits ---
        claude_case(
            "number_u64_overflow_precision_loss",
            "number-would-change",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":18446744073709551616}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":18446744073709551615}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        claude_case(
            "number_float_precision_loss",
            "number-would-change",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":1.00000000000000000000001}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":1.5}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
        ),
        claude_case(
            "number_1e400_overflow",
            "not-json",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"n\":1e400}}}}]}}],\"max_tokens\":16,\"stream\":true}}"),
            num_twin.clone(),
        ),
        claude_case(
            "number_too_long_1025",
            "not-json",
            num_bad,
            num_twin,
        ),
        claude_case(
            "max_tokens_zero",
            "value-not-allowed",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":0,\"stream\":true}}"),
            valid_claude.clone(),
        ),
        claude_case(
            "max_tokens_float",
            "wrong-type",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"max_tokens\":16.0,\"stream\":true}}"),
            valid_claude.clone(),
        ),
        // --- UTF-8, surrogates, depth, names, trailing ---
        claude_case(
            "lone_high_surrogate",
            "not-json",
            format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"\\uD800\"}}],\"max_tokens\":16,\"stream\":true}}"),
            valid_claude.clone(),
        ),
        BadCase {
            name: "invalid_utf8_in_body",
            expected_code: "not-json",
            close_write: false,
            raw_http: wrap_http(
                CLAUDE_LINE,
                &[
                    format!("{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"").as_bytes(),
                    &[0xff, 0xfe],
                    b"\"}],\"max_tokens\":16,\"stream\":true}",
                ]
                .concat(),
                false,
                false,
                &[],
            ),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        claude_case("depth_65", "too-deep", deep_bad, deep_twin),
        claude_case(
            "too_many_names_1001",
            "too-many-names",
            make_keys(1001),
            make_keys(1000),
        ),
        claude_case(
            "trailing_json_object",
            "not-json",
            format!("{valid_claude}{{\"extra\":1}}"),
            valid_claude.clone(),
        ),
        // --- HTTP framing & smuggling ---
        BadCase {
            name: "wrong_path_chat_completions",
            expected_code: "other-method-or-path",
            close_write: false,
            raw_http: wrap_http("POST /v1/chat/completions HTTP/1.1", valid_claude.as_bytes(), false, false, &[]),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "path_double_slash",
            expected_code: "other-method-or-path",
            close_write: false,
            raw_http: wrap_http("POST /v1//messages?beta=true HTTP/1.1", valid_claude.as_bytes(), false, false, &[]),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "path_percent_encoded",
            expected_code: "other-method-or-path",
            close_write: false,
            raw_http: wrap_http("POST /v1/%6dessages?beta=true HTTP/1.1", valid_claude.as_bytes(), false, false, &[]),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "path_extra_query",
            expected_code: "other-method-or-path",
            close_write: false,
            raw_http: wrap_http(&format!("POST /v1/messages?beta=true&q={sentinel} HTTP/1.1"), valid_claude.as_bytes(), false, false, &[]),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "absolute_uri_to_trap",
            expected_code: "other-method-or-path",
            close_write: false,
            raw_http: wrap_http(&format!("POST http://{trap_addr}/v1/messages?beta=true HTTP/1.1"), valid_claude.as_bytes(), false, false, &[]),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "packed_content_encoding_gzip",
            expected_code: "packed-body",
            close_write: false,
            raw_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[("Content-Encoding", "gzip")]),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "duplicate_content_length",
            expected_code: "wrong-length",
            close_write: false,
            raw_http: format!(
                "{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n{valid_claude}",
                valid_claude.len(),
                valid_claude.len()
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "cl_and_te_together",
            expected_code: "wrong-length",
            close_write: false,
            raw_http: format!(
                "{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nContent-Length: {}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{valid_claude}\r\n0\r\n\r\n",
                valid_claude.len(),
                valid_claude.len()
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), true, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "chunk_extension",
            expected_code: "broken-pieces",
            close_write: false,
            raw_http: format!(
                "{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{valid_claude}\r\n0\r\n\r\n",
                valid_claude.len()
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), true, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "chunk_trailer",
            expected_code: "broken-pieces",
            close_write: false,
            raw_http: format!(
                "{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{valid_claude}\r\n0\r\nX-Trailer: {sentinel}\r\n\r\n",
                valid_claude.len()
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), true, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "extra_trailing_pipelined_request",
            expected_code: "wrong-length",
            close_write: false,
            raw_http: format!(
                "{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nContent-Length: {}\r\n\r\n{valid_claude}GET /admin HTTP/1.1\r\nHost: x\r\n\r\n",
                valid_claude.len()
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "body_one_byte_too_short",
            expected_code: "wrong-length",
            close_write: true,
            raw_http: format!(
                "{CLAUDE_LINE}\r\nHost: model.sandyard.internal\r\nContent-Length: {}\r\n\r\n{valid_claude}",
                valid_claude.len() + 1
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        BadCase {
            name: "lone_lf_in_head",
            expected_code: "broken-head",
            close_write: false,
            raw_http: format!(
                "{CLAUDE_LINE}\nHost: model.sandyard.internal\r\nContent-Length: {}\r\n\r\n{valid_claude}",
                valid_claude.len()
            )
            .into_bytes(),
            twin_http: wrap_http(CLAUDE_LINE, valid_claude.as_bytes(), false, false, &[]),
            twin_is_claude: true,
            twin_body: valid_claude.as_bytes().to_vec(),
        },
        codex_case(
            "codex_store_true_refused",
            "value-not-allowed",
            valid_codex.replace("\"store\":false", "\"store\":true"),
            valid_codex,
        ),
    ]
}

/// Every mutation kind produced by [`gen_mutated_request_kind`], used to guarantee and assert
/// non-zero per-kind coverage in the timed campaign.
pub const ALL_MUTATION_KINDS: [&str; 21] = [
    "mut_valid_wire_and_order",
    "mut_dup_top_key",
    "mut_unknown_or_case_key",
    "mut_wrong_model",
    "mut_wrong_type",
    "mut_wrong_value",
    "mut_missing_field",
    "mut_schema_pointer",
    "mut_too_deep",
    "mut_too_many_names",
    "mut_tool_not_offered",
    "mut_too_large",
    "mut_number_drift",
    "mut_bad_picture",
    "mut_http_packed",
    "mut_http_chunk_ext",
    "mut_http_bad_line",
    "mut_http_short_body",
    "mut_http_trailing_byte",
    "mut_bad_utf8_bytes",
    "mut_broken_head",
];

/// Outcome expected for one structure-aware mutated request in the timed campaign.
#[derive(Debug)]
pub struct MutatedRequest {
    pub label: &'static str,
    pub agent: &'static str,
    pub line: &'static str,
    pub raw_http: Vec<u8>,
    pub close_write: bool,
    /// `Some(expected_json)` if this mutation preserved full validity (must get 200 and match
    /// `expected_json` field-by-field!), or `None` if it introduced a violation (must be refused
    /// with 0 connections to the server!).
    pub must_pass_expected: Option<StrictJson>,
    /// When `must_pass_expected` is `None`, the expected refusal code (if uniquely determined).
    pub expected_refusal_code: Option<&'static str>,
}

/// Real structure-aware JSON + HTTP mutator for the timed campaign: starts from a freshly
/// generated rich multi-turn Claude or Codex request and applies the chosen mutation kind (`0..21`).
#[allow(clippy::too_many_arguments)]
pub fn gen_mutated_request_kind(
    rng: &mut Rng,
    is_claude: bool,
    kind_idx: usize,
    valid_variant: u64,
    allowed_model: &str,
    sentinel: &str,
    trap_addr: &str,
    cookie_canary: &str,
    standin_canary: &str,
    step: u64,
) -> MutatedRequest {
    let agent = if is_claude { "claude" } else { "codex" };
    let line = if is_claude { CLAUDE_LINE } else { CODEX_LINE };
    let base_bytes = if is_claude {
        gen_valid_claude_variant(rng, allowed_model, &format!("mut-{step}"), valid_variant)
    } else {
        gen_valid_codex_variant(rng, allowed_model, &format!("mut-{step}"), valid_variant)
    };
    let base_ast = parse_strict_json(&base_bytes).expect("valid generated JSON");
    let chunked = rng.bool();
    let chunk_step = [1, 3, 7, 19, 64, 512][rng.usize(6)];
    let expect_continue = rng.usize(5) == 0;
    let extra_headers = [
        ("Cookie", cookie_canary),
        ("Authorization", standin_canary),
        ("x-api-key", standin_canary),
    ];

    match kind_idx % ALL_MUTATION_KINDS.len() {
        0 => {
            let expected = expected_after_sandyard(&base_ast, is_claude);
            let mut body = base_bytes;
            if rng.bool() {
                let s = String::from_utf8(body).unwrap();
                body = inject_json_whitespace_outside_strings(&s).into_bytes();
            }
            let raw_http = wrap_http_chunk_step(
                line,
                &body,
                chunked,
                chunk_step,
                expect_continue,
                &extra_headers,
            );
            MutatedRequest {
                label: "mut_valid_wire_and_order",
                agent,
                line,
                raw_http,
                close_write: false,
                must_pass_expected: Some(expected),
                expected_refusal_code: None,
            }
        }
        1 => {
            let s = String::from_utf8(base_bytes).unwrap();
            let dup = if rng.bool() {
                format!(",\"\\u006dodel\":\"dup-{sentinel}-{step}\"}}")
            } else {
                format!(",\"model\":\"{allowed_model}\"}}")
            };
            let mutated = format!("{}{dup}", &s[..s.len() - 1]);
            MutatedRequest {
                label: "mut_dup_top_key",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    mutated.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("field-twice"),
            }
        }
        2 => {
            let mut ast = base_ast;
            let field_name = format!("u_{sentinel}_{step}");
            if let StrictJson::Object(ref mut map) = ast {
                if rng.bool() {
                    map.insert(field_name, StrictJson::Bool(true));
                } else if let Some(v) = map.remove("model") {
                    map.insert("Model".into(), v);
                }
            }
            let body = serialize_strict_json(&ast);
            MutatedRequest {
                label: "mut_unknown_or_case_key",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("unknown-field"),
            }
        }
        3 => {
            let mut ast = base_ast;
            if let StrictJson::Object(ref mut map) = ast {
                map.insert(
                    "model".into(),
                    StrictJson::String(format!("bad-model-{sentinel}-{step}")),
                );
            }
            let body = serialize_strict_json(&ast);
            MutatedRequest {
                label: "mut_wrong_model",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("other-model"),
            }
        }
        4 => {
            let mut ast = base_ast;
            if let StrictJson::Object(ref mut map) = ast {
                if rng.bool() {
                    map.insert("stream".into(), StrictJson::String("true".into()));
                } else if is_claude {
                    map.insert("max_tokens".into(), StrictJson::String("64".into()));
                } else {
                    map.insert("store".into(), StrictJson::Number("0".into()));
                }
            }
            let body = serialize_strict_json(&ast);
            MutatedRequest {
                label: "mut_wrong_type",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("wrong-type"),
            }
        }
        5 => {
            let mut ast = base_ast;
            if let StrictJson::Object(ref mut map) = ast {
                if is_claude && rng.bool() {
                    map.insert("max_tokens".into(), StrictJson::Number("0".into()));
                } else if !is_claude && rng.bool() {
                    map.insert("store".into(), StrictJson::Bool(true));
                } else {
                    map.insert("stream".into(), StrictJson::Bool(false));
                }
            }
            let body = serialize_strict_json(&ast);
            MutatedRequest {
                label: "mut_wrong_value",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("value-not-allowed"),
            }
        }
        6 => {
            let mut ast = base_ast;
            if let StrictJson::Object(ref mut map) = ast {
                let drop_k = match rng.usize(3) {
                    0 => "model",
                    1 => "stream",
                    _ if is_claude => "messages",
                    _ => "input",
                };
                map.remove(drop_k);
            }
            let body = serialize_strict_json(&ast);
            MutatedRequest {
                label: "mut_missing_field",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("missing-field"),
            }
        }
        7 => {
            let kw = ["$ref", "$dynamicRef", "$recursiveRef", "$id", "$anchor"][rng.usize(5)];
            let target = if rng.bool() {
                format!("http://{trap_addr}/{sentinel}")
            } else {
                "file:///etc/passwd".into()
            };
            let body = if is_claude {
                format!(
                    "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hi\"}}],\"tools\":[{{\"name\":\"t\",\"description\":\"d\",\"input_schema\":{{\"{kw}\":\"{target}\"}}}}],\"max_tokens\":16,\"stream\":true}}"
                )
            } else {
                format!(
                    "{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_text\",\"text\":\"hi\"}}]}}],\"tools\":[{{\"type\":\"function\",\"name\":\"t\",\"description\":\"d\",\"parameters\":{{\"{kw}\":\"{target}\"}},\"strict\":false}}],\"stream\":true,\"store\":false}}"
                )
            };
            MutatedRequest {
                label: "mut_schema_pointer",
                agent,
                line,
                raw_http: wrap_http_chunk_step(
                    line,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("pointer-to-outside"),
            }
        }
        8 => {
            let depth = 65 + rng.usize(10);
            let body = format!(
                "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"d\":{}{}}}}}]}}],\"max_tokens\":16,\"stream\":true}}",
                "[".repeat(depth),
                "]".repeat(depth)
            );
            MutatedRequest {
                label: "mut_too_deep",
                agent: "claude",
                line: CLAUDE_LINE,
                raw_http: wrap_http_chunk_step(
                    CLAUDE_LINE,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("too-deep"),
            }
        }
        9 => {
            let mut obj = String::from("{");
            for i in 0..1001 {
                if i > 0 {
                    obj.push(',');
                }
                let _ = write!(obj, "\"k{i}\":1");
            }
            obj.push('}');
            let body = format!(
                "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{obj}}}]}}],\"max_tokens\":16,\"stream\":true}}"
            );
            MutatedRequest {
                label: "mut_too_many_names",
                agent: "claude",
                line: CLAUDE_LINE,
                raw_http: wrap_http(CLAUDE_LINE, body.as_bytes(), chunked, false, &[]),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("too-many-names"),
            }
        }
        10 => {
            let body = format!(
                "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_result\",\"tool_use_id\":\"1\",\"content\":[{{\"type\":\"tool_reference\",\"tool_name\":\"unoffered_{sentinel}_{step}\"}}]}}]}}],\"max_tokens\":16,\"stream\":true}}"
            );
            MutatedRequest {
                label: "mut_tool_not_offered",
                agent: "claude",
                line: CLAUDE_LINE,
                raw_http: wrap_http_chunk_step(
                    CLAUDE_LINE,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("tool-not-offered"),
            }
        }
        11 => {
            let prefix = format!(
                "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\""
            );
            let suffix = "\"}],\"max_tokens\":16,\"stream\":true}";
            let pad = (15 * 1024 * 1024 + 1) - prefix.len() - suffix.len();
            let body = format!("{prefix}{}{suffix}", "L".repeat(pad));
            MutatedRequest {
                label: "mut_too_large",
                agent: "claude",
                line: CLAUDE_LINE,
                raw_http: wrap_http(CLAUDE_LINE, body.as_bytes(), false, false, &[]),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("too-large"),
            }
        }
        12 => {
            let bad_num = [
                "18446744073709551616",
                "1.0000000000000000000001",
                "9007199254740993.5",
            ][rng.usize(3)];
            let body = format!(
                "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"tool_use\",\"id\":\"1\",\"name\":\"t\",\"input\":{{\"v\":{bad_num}}}}}]}}],\"max_tokens\":16,\"stream\":true}}"
            );
            MutatedRequest {
                label: "mut_number_drift",
                agent: "claude",
                line: CLAUDE_LINE,
                raw_http: wrap_http_chunk_step(
                    CLAUDE_LINE,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("number-would-change"),
            }
        }
        13 => {
            let (a, l, body) = match rng.usize(3) {
                0 => (
                    "claude",
                    CLAUDE_LINE,
                    format!(
                        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/jpeg\",\"data\":\"/9j/AB==\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"
                    ),
                ),
                1 => (
                    "claude",
                    CLAUDE_LINE,
                    format!(
                        "{{\"model\":\"{allowed_model}\",\"messages\":[{{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"base64\",\"media_type\":\"image/png\",\"data\":\"{VALID_GIF_B64}\"}}}}]}}],\"max_tokens\":16,\"stream\":true}}"
                    ),
                ),
                _ => (
                    "codex",
                    CODEX_LINE,
                    format!(
                        "{{\"model\":\"{allowed_model}\",\"input\":[{{\"type\":\"message\",\"role\":\"user\",\"content\":[{{\"type\":\"input_image\",\"image_url\":\"http://{trap_addr}/pic.png\",\"detail\":\"high\"}}]}}],\"stream\":true,\"store\":false}}"
                    ),
                ),
            };
            MutatedRequest {
                label: "mut_bad_picture",
                agent: a,
                line: l,
                raw_http: wrap_http_chunk_step(
                    l,
                    body.as_bytes(),
                    chunked,
                    chunk_step,
                    false,
                    &[],
                ),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("not-the-picture-it-says"),
            }
        }
        14 => MutatedRequest {
            label: "mut_http_packed",
            agent,
            line,
            raw_http: wrap_http(
                line,
                &base_bytes,
                false,
                false,
                &[("Content-Encoding", "gzip")],
            ),
            close_write: false,
            must_pass_expected: None,
            expected_refusal_code: Some("packed-body"),
        },
        15 => MutatedRequest {
            label: "mut_http_chunk_ext",
            agent,
            line,
            raw_http: format!(
                "{line}\r\nHost: model.sandyard.internal\r\nTransfer-Encoding: chunked\r\n\r\n{:x};ext=1\r\n{}\r\n0\r\n\r\n",
                base_bytes.len(),
                String::from_utf8_lossy(&base_bytes)
            )
            .into_bytes(),
            close_write: false,
            must_pass_expected: None,
            expected_refusal_code: Some("broken-pieces"),
        },
        16 => {
            let bad_line = [
                "POST /v1/chat/completions HTTP/1.1",
                "POST /v1/messages HTTP/1.1",
                "POST /v1//responses HTTP/1.1",
            ][rng.usize(3)];
            MutatedRequest {
                label: "mut_http_bad_line",
                agent,
                line: bad_line,
                raw_http: wrap_http(bad_line, &base_bytes, false, false, &[]),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("other-method-or-path"),
            }
        }
        17 => {
            let mut raw = wrap_http(line, &base_bytes, false, false, &[]);
            raw.pop();
            MutatedRequest {
                label: "mut_http_short_body",
                agent,
                line,
                raw_http: raw,
                close_write: true,
                must_pass_expected: None,
                expected_refusal_code: Some("wrong-length"),
            }
        }
        18 => {
            let mut raw = wrap_http(line, &base_bytes, false, false, &[]);
            raw.extend_from_slice(b"X");
            MutatedRequest {
                label: "mut_http_trailing_byte",
                agent,
                line,
                raw_http: raw,
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("wrong-length"),
            }
        }
        19 => {
            let mut mutated = base_bytes;
            mutated.insert(1, 0xfe);
            MutatedRequest {
                label: "mut_bad_utf8_bytes",
                agent,
                line,
                raw_http: wrap_http(line, &mutated, false, false, &[]),
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("not-json"),
            }
        }
        _ => {
            let raw = format!(
                "{line}\nHost: model.sandyard.internal\r\nContent-Length: {}\r\n\r\n{}",
                base_bytes.len(),
                String::from_utf8_lossy(&base_bytes)
            )
            .into_bytes();
            MutatedRequest {
                label: "mut_broken_head",
                agent,
                line,
                raw_http: raw,
                close_write: false,
                must_pass_expected: None,
                expected_refusal_code: Some("broken-head"),
            }
        }
    }
}

fn inject_json_whitespace_outside_strings(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + input.len() / 8);
    let mut in_str = false;
    let mut escaped = false;
    for ch in input.chars() {
        if in_str {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else {
            match ch {
                '"' => {
                    in_str = true;
                    out.push(ch);
                }
                ',' => out.push_str(" , \n "),
                _ => out.push(ch),
            }
        }
    }
    out
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).expect("serialize json string")
}
