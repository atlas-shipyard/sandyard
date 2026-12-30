//! What a request to a model server of the owner may hold: one table for each pair of agent and
//! server, as data. [`super::request`] reads a request with it. What is not in here is refused.
//!
//! The tables are what fixed versions of the agents really sent. Each [`Shape`] has the name of
//! its row in the record of that, and a test compares the two field by field. So nobody adds a
//! field here without looking at what a server does with it.

use Becomes::{Itself, Nothing, NothingIfEmpty, Text as Notice};
use Rule::*;

/// One agent with one server.
#[derive(Debug, PartialEq)]
pub struct Pair {
    pub agent: &'static str,
    pub server: &'static str,
    /// The only first line that passes. This text goes to the server, not that of the agent.
    pub line: &'static str,
    pub body: &'static [Shape],
}

/// The first lines of all pairs, each once: what a command of the owner's choice may use.
pub fn lines() -> Vec<String> {
    let mut lines: Vec<String> = PAIRS.iter().map(|pair| pair.line.to_owned()).collect();
    lines.dedup();
    lines
}

/// An object with these fields and no others.
#[derive(Debug, PartialEq)]
pub struct Shape {
    pub name: &'static str,
    pub fields: &'static [Field],
    pub becomes: Becomes,
}

#[derive(Debug, PartialEq)]
pub struct Field {
    pub name: &'static str,
    pub rule: Rule,
    /// Goes to the server. If not, it is checked all the same, and left out.
    pub pass: bool,
    /// The object is refused without it.
    pub must: bool,
}

/// What the server gets in the place of an object that was checked.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Becomes {
    /// Its fields that pass, written anew.
    Itself,
    Nothing,
    /// Nothing, if no field is left.
    NothingIfEmpty,
    /// A block with this text of ours.
    Text(&'static str),
}

/// What the value of a field may be.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Rule {
    /// Any text.
    Text,
    /// A model that the owner has named.
    Model,
    /// From 1 to the longest answer that the owner allows.
    MaxTokens,
    /// This whole number.
    Number(u64),
    Bool,
    Is(bool),
    /// `null` or the empty text. Both say that there is nothing: Codex writes the one where the
    /// server named nothing, as vLLM does, and gives back the other from llama-server.
    NullOrEmpty,
    /// One of these texts. Where several shapes are possible, it tells them apart.
    Word(&'static [&'static str]),
    /// A list of exactly these texts.
    Words(&'static [&'static str]),
    /// An object in one of these shapes.
    Object(&'static [Shape]),
    /// A list of such objects.
    List(&'static [Shape]),
    /// The same with at least one.
    Filled(&'static [Shape]),
    TextOrList(&'static [Shape]),
    /// An object with any names: what the model gave to a tool.
    Input,
    /// An object with any names that describes the input of a tool. No pointer leads out of it.
    Schema,
    /// The name of a tool that the agent offers.
    Tool,
    /// The name of a tool that this request offers too.
    ToolOffered,
    /// A file in strict base64.
    File,
    /// A picture in strict base64. Its first bytes fit the media type beside it.
    Picture,
    /// The same as one text, `data:TYPE;base64,` and the picture, with one of these types.
    PictureText(&'static [&'static str]),
}

const fn must(name: &'static str, rule: Rule) -> Field {
    Field {
        name,
        rule,
        pass: true,
        must: true,
    }
}

const fn may(name: &'static str, rule: Rule) -> Field {
    Field {
        must: false,
        ..must(name, rule)
    }
}

const fn drop(name: &'static str, rule: Rule) -> Field {
    Field {
        pass: false,
        ..may(name, rule)
    }
}

const fn is(kind: &'static [&'static str]) -> Field {
    must("type", Word(kind))
}

const fn shape(name: &'static str, fields: &'static [Field]) -> Shape {
    Shape {
        name,
        fields,
        becomes: Itself,
    }
}

const MESSAGES: &str = "POST /v1/messages?beta=true HTTP/1.1";
const RESPONSES: &str = "POST /v1/responses HTTP/1.1";
const CLAUDE_CODE: &str = "Claude Code 2.1.346";
const CODEX_CLI: &str = "Codex 0.177.3";
const LLAMA_SERVER: &str = "llama-server b13368";
const VLLM: &str = "vLLM 0.23.0";

/// Both servers took the same requests of an agent, so its two pairs share one table today.
pub static PAIRS: [Pair; 4] = [
    pair(CLAUDE_CODE, LLAMA_SERVER, MESSAGES, CLAUDE),
    pair(CLAUDE_CODE, VLLM, MESSAGES, CLAUDE),
    pair(CODEX_CLI, LLAMA_SERVER, RESPONSES, CODEX),
    pair(CODEX_CLI, VLLM, RESPONSES, CODEX),
];

const fn pair(
    agent: &'static str,
    server: &'static str,
    line: &'static str,
    body: &'static [Shape],
) -> Pair {
    Pair {
        agent,
        server,
        line,
        body,
    }
}

/// What llama-server says about the last part of an answer that it ended at a limit.
pub const CUT_OFF: &str = "incomplete";

const EFFORT: Rule = Word(&["low", "medium", "high"]);

// Claude Code

const CLAUDE: &[Shape] = &[shape(
    "Body",
    &[
        must("model", Model),
        must("messages", List(CLAUDE_MESSAGE)),
        may("system", List(&[CLAUDE_TEXT])),
        may("tools", List(&[CLAUDE_TOOL])),
        must("max_tokens", MaxTokens),
        must("stream", Is(true)),
        may("temperature", Number(1)),
        may("output_config", Object(&[OUTPUT_CONFIG])),
        may("thinking", Object(THINKING)),
        drop("metadata", Object(&[METADATA])),
        drop("context_management", Object(&[CONTEXT_MANAGEMENT])),
    ],
)];

const CLAUDE_MESSAGE: &[Shape] = &[
    shape(
        "messages[]",
        &[
            must("role", Word(&["user"])),
            must(
                "content",
                TextOrList(&[
                    CLAUDE_TEXT,
                    CLAUDE_THINKING,
                    TOOL_USE,
                    TOOL_RESULT,
                    IMAGE,
                    DOCUMENT,
                ]),
            ),
        ],
    ),
    shape(
        "messages[]",
        &[
            must("role", Word(&["system", "assistant"])),
            must(
                "content",
                TextOrList(&[CLAUDE_TEXT, CLAUDE_THINKING, TOOL_USE, TOOL_RESULT]),
            ),
        ],
    ),
];

const CLAUDE_TEXT: Shape = shape("text block", &[is(&["text"]), must("text", Text), CACHE]);

const CLAUDE_THINKING: Shape = shape(
    "thinking block",
    &[
        is(&["thinking"]),
        must("thinking", Text),
        must("signature", Text),
    ],
);

const TOOL_USE: Shape = shape(
    "tool_use block",
    &[
        is(&["tool_use"]),
        must("id", Text),
        must("name", Text),
        must("input", Input),
        CACHE,
    ],
);

const TOOL_RESULT: Shape = shape(
    "tool_result block",
    &[
        is(&["tool_result"]),
        must("tool_use_id", Text),
        may("is_error", Bool),
        must(
            "content",
            TextOrList(&[CLAUDE_TEXT, IMAGE, DOCUMENT, TOOL_REFERENCE]),
        ),
        CACHE,
    ],
);

const IMAGE: Shape = shape(
    "image in user content or tool result",
    &[
        is(&["image"]),
        must("source", Object(&[IMAGE_SOURCE])),
        CACHE,
    ],
);

const IMAGE_SOURCE: Shape = shape(
    "image source",
    &[
        is(&["base64"]),
        must(
            "media_type",
            Word(&["image/png", "image/jpeg", "image/webp", "image/gif"]),
        ),
        must("data", Picture),
    ],
);

/// No server can read it, and a refusal would end the session for good, because the agent sends
/// its history again with each request. So the server gets a sentence in its place.
const DOCUMENT: Shape = Shape {
    becomes: Notice("[A PDF was here. This model server cannot read it.]"),
    ..shape(
        "document in user content or tool result",
        &[
            is(&["document"]),
            must("source", Object(&[DOCUMENT_SOURCE])),
            CACHE,
        ],
    )
};

const DOCUMENT_SOURCE: Shape = shape(
    "document source",
    &[
        is(&["base64"]),
        must("media_type", Word(&["application/pdf"])),
        must("data", File),
    ],
);

const TOOL_REFERENCE: Shape = shape(
    "tool_reference in result",
    &[is(&["tool_reference"]), must("tool_name", ToolOffered)],
);

const CLAUDE_TOOL: Shape = shape(
    "tools[]",
    &[
        must("name", Tool),
        must("description", Text),
        must("input_schema", Schema),
        may("defer_loading", Is(true)),
    ],
);

const THINKING: &[Shape] = &[
    shape("thinking", &[is(&["disabled"])]),
    shape(
        "thinking",
        &[
            is(&["adaptive"]),
            may("display", Word(&["updates", "omitted"])),
        ],
    ),
];

const OUTPUT_CONFIG: Shape = shape(
    "output_config",
    &[
        may("effort", EFFORT),
        may("format", Object(&[CLAUDE_FORMAT])),
    ],
);

const CACHE: Field = drop(
    "cache_control",
    Object(&[shape("cache_control", &[is(&["ephemeral"])])]),
);

const METADATA: Shape = shape("metadata", &[must("user_id", Text)]);

const CONTEXT_MANAGEMENT: Shape = shape(
    "context_management",
    &[must(
        "edits",
        List(&[shape(
            "context_management edit",
            &[
                is(&["clear_thinking_20251015"]),
                must("keep", Word(&["all"])),
            ],
        )]),
    )],
);

/// The form that the answer must have when Claude Code asks for a title.
const CLAUDE_FORMAT: Shape = shape(
    "output_config.format",
    &[
        is(&["json_schema"]),
        must("schema", Object(&[CLAUDE_FORMAT_SCHEMA])),
    ],
);

const CLAUDE_FORMAT_SCHEMA: Shape = shape(
    "format schema",
    &[
        is(&["object"]),
        must("properties", Object(&[CLAUDE_FORMAT_FIELDS])),
        must("required", Words(&["title"])),
        must("additionalProperties", Is(false)),
    ],
);

const CLAUDE_FORMAT_FIELDS: Shape = shape(
    "format properties",
    &[must(
        "title",
        Object(&[shape("format title", &[is(&["string"])])]),
    )],
);

// Codex

const CODEX: &[Shape] = &[shape(
    "Body",
    &[
        must("model", Model),
        must(
            "input",
            List(&[
                CODEX_MESSAGE,
                FUNCTION_CALL,
                FUNCTION_CALL_OUTPUT,
                REASONING_ITEM,
            ]),
        ),
        may("tools", List(&[FUNCTION, NAMESPACE])),
        must("stream", Is(true)),
        must("store", Is(false)),
        may("parallel_tool_calls", Bool),
        may("tool_choice", Word(&["auto"])),
        may("reasoning", Object(&[REASONING])),
        may("text", Object(&[TEXT])),
        drop("client_metadata", Object(&[CLIENT_METADATA])),
        drop("prompt_cache_key", Text),
        drop("include", Words(&["reasoning.encrypted_content"])),
    ],
)];

const CODEX_MESSAGE: Shape = shape(
    "message",
    &[
        is(&["message"]),
        must("role", Word(&["developer", "user", "assistant"])),
        must("content", List(&[INPUT_TEXT, OUTPUT_TEXT, INPUT_IMAGE])),
        // The answer was cut off by a limit of the server. Codex sends it again with each request.
        may("status", Word(&["completed", CUT_OFF])),
        ID,
    ],
);

const INPUT_TEXT: Shape = shape(
    "input_text, output_text",
    &[is(&["input_text"]), must("text", Text)],
);

const OUTPUT_TEXT: Shape = shape(
    "input_text, output_text",
    &[
        is(&["output_text"]),
        must("text", Text),
        may("annotations", Words(&[])),
        may("logprobs", Words(&[])),
    ],
);

const INPUT_IMAGE: Shape = shape(
    "input_image",
    &[
        is(&["input_image"]),
        must(
            "image_url",
            PictureText(&["image/png", "image/jpeg", "image/webp"]),
        ),
        must("detail", Word(&["high"])),
    ],
);

const FUNCTION_CALL: Shape = shape(
    "function_call",
    &[
        is(&["function_call"]),
        must("name", Text),
        must("arguments", Text),
        must("call_id", Text),
        // Both servers would read a call that was cut off as a whole one.
        may("status", Word(&["completed"])),
        ID,
    ],
);

const FUNCTION_CALL_OUTPUT: Shape = shape(
    "function_call_output",
    &[
        is(&["function_call_output"]),
        must("call_id", Text),
        must("output", TextOrList(&[INPUT_TEXT, INPUT_IMAGE])),
        ID,
    ],
);

const REASONING_ITEM: Shape = shape(
    "reasoning item",
    &[
        is(&["reasoning"]),
        must("summary", Words(&[])),
        must(
            "content",
            Filled(&[shape(
                "reasoning_text",
                &[is(&["reasoning_text"]), must("text", Text)],
            )]),
        ),
        ID,
        drop("encrypted_content", NullOrEmpty),
    ],
);

const FUNCTION: Shape = shape(
    "tools[] function",
    &[
        is(&["function"]),
        must("name", Tool),
        must("description", Text),
        must("parameters", Schema),
        must("strict", Is(false)),
    ],
);

/// Tools of Codex itself. One of the two servers does not know this form, so they are left out.
const NAMESPACE: Shape = Shape {
    becomes: Nothing,
    ..shape(
        "tools[] namespace",
        &[
            is(&["namespace"]),
            must("name", Word(&["message_user", "goals", "mcp__codex_tui"])),
            must("description", Text),
            must("tools", List(&[FUNCTION])),
        ],
    )
};

const REASONING: Shape = Shape {
    becomes: NothingIfEmpty,
    ..shape(
        "reasoning",
        &[may("effort", EFFORT), drop("summary", Word(&["auto"]))],
    )
};

const TEXT: Shape = shape("text", &[must("format", Object(&[CODEX_FORMAT]))]);

const ID: Field = drop("id", Rule::Text);

const CLIENT_METADATA: Shape = shape(
    "client_metadata",
    &[
        drop("root_turn_id", Rule::Text),
        drop("parent_turn_id", Rule::Text),
        drop("session_id", Rule::Text),
        drop("thread_id", Rule::Text),
        drop("turn_id", Rule::Text),
        drop("x-codex-installation-id", Rule::Text),
        drop("x-codex-turn-metadata", Rule::Text),
        drop("x-codex-window-id", Rule::Text),
        drop("x-codex-parent-thread-id", Rule::Text),
        drop("x-openai-subagent", Rule::Text),
    ],
);

/// The form that the answer must have when Codex asks for a title.
const CODEX_FORMAT: Shape = shape(
    "text.format",
    &[
        is(&["json_schema"]),
        must("name", Word(&["codex_output_schema"])),
        must("strict", Is(true)),
        must("schema", Object(&[CODEX_FORMAT_SCHEMA])),
    ],
);

const CODEX_FORMAT_SCHEMA: Shape = shape(
    "format schema",
    &[
        is(&["object"]),
        must("properties", Object(&[CODEX_FORMAT_FIELDS])),
        must("required", Words(&["title"])),
        must("additionalProperties", Is(false)),
    ],
);

const CODEX_FORMAT_FIELDS: Shape = shape(
    "format properties",
    &[must(
        "title",
        Object(&[shape(
            "format title",
            &[
                is(&["string"]),
                must("minLength", Number(1)),
                must("maxLength", Number(36)),
            ],
        )]),
    )],
);
