//! Text that crosses several modules. The private parsers have tests beside their definitions.

use crate::cli::{parse_byte_size, parse_duration_secs};
use crate::escape::{escape_already_escaped, escape_untrusted, shell_name};
use crate::generated::{Inputs, plain, refused};
use crate::project_settings::parse_settings;
use crate::rules::parse_rules_toml;
use crate::secrets::{validate_new_name, validate_secret_name};
use crate::terminal::OutputFilter;
use crate::types::{
    RefusalKind::InvalidRules, RunId, SandyardPaths, YardId, duration, shown_bytes,
};
use std::path::Path;

#[test]
fn generated_sizes_and_times_keep_their_exact_units() {
    let mut inputs = Inputs::new();
    for (size, unit, scale) in [
        (true, "B", 1_u64),
        (true, "K", 1024),
        (true, "kB", 1024),
        (true, "KiB", 1024),
        (true, "M", 1 << 20),
        (true, "MB", 1 << 20),
        (true, "MiB", 1 << 20),
        (true, "G", 1 << 30),
        (true, "gB", 1 << 30),
        (true, "GiB", 1 << 30),
        (false, "S", 1),
        (false, "sec", 1),
        (false, "secs", 1),
        (false, "m", 60),
        (false, "min", 60),
        (false, "MINS", 60),
        (false, "h", 3600),
        (false, "hr", 3600),
        (false, "hrs", 3600),
    ] {
        let parse = if size {
            parse_byte_size
        } else {
            parse_duration_secs
        };
        let reason = if size { "A size needs" } else { "A time needs" };
        let last = u64::MAX / scale;
        for i in 0..131 {
            let n = match i {
                0 => 1,
                1 => last - 1,
                2 => last,
                _ => 1 + inputs.number() % last,
            };
            inputs.case((n, unit));
            let value = n * scale;
            assert_eq!(parse(&format!(" 0{n}{unit}\t")), Ok(value));
            assert_eq!(parse(&format!("{n} {unit}")), Ok(value));
            // The labels for people use a space, and spell B as "bytes".
            let label = if size {
                shown_bytes(value)
            } else {
                duration(value)
            };
            let (number, suffix) = label.split_once(' ').unwrap();
            let suffix = if suffix == "bytes" { "B" } else { suffix };
            assert_eq!(parse(&format!("{number}{suffix}")), Ok(value), "{label}");
        }
        for n in [
            "0",
            "-1",
            "1.5",
            "",
            "1\t",
            "1 1 ",
            &(u128::from(last) + 1).to_string(),
        ] {
            inputs.case((n, unit));
            refused(
                parse(&format!("{n}{unit}")).unwrap_err(),
                InvalidRules,
                reason,
            );
        }
        for _ in 0..32 {
            let raw = format!("{}!{}{unit}", inputs.number(), inputs.text());
            inputs.case(&raw);
            refused(parse(&raw).unwrap_err(), InvalidRules, reason);
        }
    }

    for i in 0..128 {
        let percent = match i {
            0 => 10,
            1 => 102_400,
            _ => 10 + inputs.number() % 102_391,
        };
        inputs.case(percent);
        assert_eq!(
            crate::cli::parse_cpus(percent as f64 / 100.0),
            Ok(percent as u32)
        );
    }
    for cpus in [0.09, 0.0, -1.0, 1024.1, f64::NAN, f64::INFINITY] {
        inputs.case(cpus);
        let reason = if cpus == 0.09 {
            "smallest number of processors"
        } else {
            "number of processors must be"
        };
        refused(
            crate::cli::parse_cpus(cpus).unwrap_err(),
            InvalidRules,
            reason,
        );
    }
}

#[test]
fn generated_names_remain_one_component_after_reading() {
    let paths = SandyardPaths::with_base(Path::new("/example"));
    let mut inputs = Inputs::new();
    for i in 0..512 {
        let len = inputs.pick(&[1, 2, 16, 127, 128]);
        let mut name = String::from(inputs.pick(&["a", "Z", "1", "_", "-"]));
        for _ in 1..len {
            name.push(inputs.pick(&['a', 'X', '8', '-', '_', '.']));
        }
        inputs.case(&name);
        let yard = YardId::new(&name).unwrap();
        let run = RunId::new(&name).unwrap();
        let wire = serde_json::to_string(&yard).unwrap();
        assert_eq!(serde_json::from_str::<YardId>(&wire).unwrap(), yard);
        assert_eq!(serde_json::from_str::<RunId>(&wire).unwrap(), run);
        assert_eq!(paths.yard_dir(&yard), paths.yards_dir.join(&name));
        assert_eq!(
            paths.run_log_path(&run),
            paths.logs_dir.join(format!("{name}.jsonl"))
        );
        validate_secret_name(&name).unwrap();
        if name.starts_with('-') {
            refused(validate_new_name(&name).unwrap_err(), InvalidRules, "dash");
        } else {
            validate_new_name(&name).unwrap();
        }

        let mut wrong = name.clone();
        wrong.insert(
            inputs.below(len + 1),
            inputs.pick(&['/', '\\', ' ', '\0', '\n', '界']),
        );
        let bad = match i % 4 {
            0 => wrong,
            1 => format!(".{name}"),
            2 => format!("{name}{}", "a".repeat(129 - len)),
            _ => String::new(),
        };
        inputs.case(&bad);
        let wire = serde_json::to_string(&bad).unwrap();
        assert!(serde_json::from_str::<YardId>(&wire).is_err());
        assert!(serde_json::from_str::<RunId>(&wire).is_err());
        refused(
            YardId::new(&bad).unwrap_err(),
            InvalidRules,
            "name of a yard",
        );
        refused(RunId::new(&bad).unwrap_err(), InvalidRules, "name of a run");
        refused(
            validate_secret_name(&bad).unwrap_err(),
            InvalidRules,
            "name of a secret",
        );
    }
}

#[test]
fn generated_settings_agree_with_the_limits_and_paths_written() {
    fn rewrite(text: &str) -> String {
        let doc: toml::Value = toml::from_str(text).unwrap();
        toml::to_string(&doc).unwrap()
    }

    let mut inputs = Inputs::new();
    inputs.case("");
    assert_eq!(
        parse_settings(b"").unwrap(),
        crate::types::ProjectSettings::default()
    );
    assert_eq!(
        parse_rules_toml("").unwrap(),
        crate::types::Rules::default()
    );
    inputs.case(("spaces", (1 << 20) + 1));
    let huge = " ".repeat((1 << 20) + 1);
    refused(
        parse_settings(huge.as_bytes()).unwrap_err(),
        InvalidRules,
        "exceeds",
    );
    refused(
        parse_rules_toml(&huge).unwrap_err(),
        InvalidRules,
        "exceeds",
    );
    for _ in 0..192 {
        let memory = 256 + inputs.number() % 8192;
        let minutes = 1 + inputs.number() % 1440;
        let quota = 1 + inputs.number() % 100;
        let host = format!("s{}.example", inputs.number());
        let text = format!(
            "allowed_servers = ['{host}', '{}.:443']\n[limits]\n\
             memory = '{memory}MiB'\ntime_limit = '{minutes}m'\ncpus = {}.{}\n",
            host.to_ascii_uppercase(),
            quota / 10,
            quota % 10
        );
        let value = format!("build #{minutes} [a]=b");
        let project = format!("{text}[env]\nBUILD_LABEL = '{value}'\n");
        inputs.case(&project);
        let settings = parse_settings(project.as_bytes()).unwrap();
        assert_eq!(settings.env, [("BUILD_LABEL".to_owned(), value)]);
        assert_eq!(
            parse_settings(rewrite(&project).as_bytes()).unwrap(),
            settings
        );
        inputs.case(&text);
        let rules = parse_rules_toml(&text).unwrap();
        assert_eq!(rules.allowed_servers.len(), 1);
        assert_eq!(rules.allowed_servers[0].host, host);
        assert_eq!(settings.allowed_servers, rules.allowed_servers);
        assert_eq!(rules.limits.memory_bytes, memory << 20);
        assert_eq!(rules.limits.runtime_limit_secs, minutes * 60);
        assert_eq!(u64::from(rules.limits.cpu_quota_percent), quota * 10);
        assert_eq!(settings.limits.memory_bytes, Some(memory << 20));
        assert_eq!(settings.limits.runtime_limit_secs, Some(minutes * 60));
        assert_eq!(settings.limits.cpu_quota_percent, Some(quota as u32 * 10));

        let path = format!("/tools/{host}");
        let doc = format!("tool_dirs = ['{path}', '/tools//./{host}/']\n{text}");
        let address = format!("192.0.2.{}", inputs.below(256));
        let doc = format!("own_addresses = ['{address}']\n{doc}");
        inputs.case(&doc);
        let config = parse_rules_toml(&doc).unwrap();
        assert_eq!(parse_rules_toml(&rewrite(&doc)).unwrap(), config);
        assert_eq!(config.own_addresses[0].to_string(), address);
        let dirs = config.tool_dirs;
        assert_eq!(dirs.len(), 1);
        assert_eq!(dirs[0].as_os_str(), path.as_str());
        let bad = format!("tool_dirs = ['{path}/../x']\n{text}");
        inputs.case(&bad);
        refused(
            parse_rules_toml(&bad).unwrap_err(),
            InvalidRules,
            "Invalid tool_dirs path",
        );

        let key = format!("unknown_{}", inputs.number());
        let bad = format!("{text}{key} = 1\n");
        inputs.case(&bad);
        refused(
            parse_settings(bad.as_bytes()).unwrap_err(),
            InvalidRules,
            &key,
        );
        refused(parse_rules_toml(&bad).unwrap_err(), InvalidRules, &key);
        for broken in [
            format!("allowed_servers = ['{host}'"),
            format!("[limits]\nmemory='{memory}"),
        ] {
            inputs.case(&broken);
            refused(
                parse_settings(broken.as_bytes()).unwrap_err(),
                InvalidRules,
                "Invalid .sandyard.toml",
            );
            refused(
                parse_rules_toml(&broken).unwrap_err(),
                InvalidRules,
                "Invalid TOML rules",
            );
        }
        let mut bytes = text.into_bytes();
        bytes.insert(inputs.below(bytes.len()), 0xff);
        inputs.case(&bytes);
        refused(
            parse_settings(&bytes).unwrap_err(),
            InvalidRules,
            "not valid UTF-8",
        );
    }
}

#[test]
fn generated_yard_notes_keep_the_generation_and_only_public_names() {
    use crate::guidance::{Inventory, ReadOnlyFolder, SyncedRef, Variable};
    use crate::types::{AllowedServer, DeliveryStatus, YardLimits};

    let mut inputs = Inputs::new();
    let schema = serde_json::from_str(include_str!("../docs/schema/yard.json")).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for i in 0..128 {
        let generation = inputs.number();
        let path = format!("/var/ro/item-{i}");
        let name = format!("ITEM_{i}");
        let value = format!("private-{generation}");
        let repeat = if i % 4 == 0 {
            1024 + inputs.below(128)
        } else {
            0
        };
        let reference = format!("refs/sandyard/yours/work/{i}{}", "a".repeat(repeat));
        let time = inputs.time();
        inputs.case((i, generation, time, repeat));
        let mut inventory = Inventory {
            servers: vec![AllowedServer {
                host: format!("s{i}.example"),
                port: 443,
            }],
            until_stop_servers: vec![],
            live: i % 2 == 0,
            next_start_pending: i % 3 == 0,
            routes: vec![],
            variables: vec![Variable::from_pair(&(name.clone(), value.clone())).unwrap()],
            read_only_folders: vec![ReadOnlyFolder::from_place(Path::new(&path)).unwrap()],
            tool_folders: vec![],
            ports: vec![],
            synced_ref: Some(SyncedRef::new(&reference).unwrap()),
            last_sync_status: Some(DeliveryStatus::Reported),
            last_sync_time: Some(time),
            push: false,
            pull_requests: false,
            model: false,
            socket_files: i % 5 == 0,
            sockets_blocked_by_agent: i % 5 == 1,
            limits: YardLimits::default(),
            disk_reserve_bytes: inputs.number(),
        };
        let (yard, option) = if i % 2 == 0 {
            ("tools", "--yard tools")
        } else {
            ("-tools", "--yard=-tools")
        };
        let guide = crate::printed::in_project_path(Path::new("/private/project"), || {
            crate::printed::set_yard(Some(YardId::new(yard).unwrap()));
            inventory.render(generation).unwrap()
        });
        assert!(!guide.json.contains("/private/project"));
        assert!(
            guide
                .text
                .starts_with(&format!("Generation {generation}\n"))
        );
        assert!(guide.text.len() <= 1024);
        if repeat > 0 {
            assert!(guide.text.contains("the synced_ref of yard.json"));
        } else {
            assert!(guide.text.contains(&reference));
        }
        assert!(!guide.text.contains(&value));
        assert!(!guide.json.contains(&value));
        plain(&guide.json);
        let data: serde_json::Value = serde_json::from_str(&guide.json).unwrap();
        validator.validate(&data).unwrap();
        let allow = format!("`sandyard allow conda.anaconda.org {option}`");
        assert!(
            data["pixi"].as_str().unwrap().contains(&allow),
            "{}",
            data["pixi"]
        );
        assert_eq!(data["generation"], generation);
        assert_eq!(data["variables"][0], name);
        assert_eq!(data["read_only_folders"][0], path);
        assert_eq!(data["synced_ref"], reference);
        assert_eq!(data["last_sync_time"], time.to_rfc3339());

        assert!(ReadOnlyFolder::from_place(Path::new(&format!("{path}/.."))).is_none());
        assert!(SyncedRef::new(&format!("{reference}/..")).is_none());
        inventory.servers[0]
            .host
            .push(inputs.pick(&['\n', '\x1b', '\u{202e}']));
        inputs.case(&inventory.servers[0].host);
        let err = inventory.render(generation).err().unwrap();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(err.to_string(), "invalid server name");
    }
}

#[test]
fn generated_json_refusals_keep_the_original_reason() {
    use crate::generated::checked_json;
    use crate::types::{Refusal, RefusalKind};
    use serde_json::{Value, json};

    let mut inputs = Inputs::new();
    // The summary schema refers to log.json. Resolve it from the same checkout.
    let log: Value = serde_json::from_str(include_str!("../docs/schema/log.json")).unwrap();
    let registry = jsonschema::Registry::new()
        .add("https://example.invalid/log.json", log)
        .unwrap()
        .prepare()
        .unwrap();
    let schemas = [
        include_str!("../docs/schema/check.json"),
        include_str!("../docs/schema/keys.json"),
        include_str!("../docs/schema/preview.json"),
        include_str!("../docs/schema/prove.json"),
        include_str!("../docs/schema/prune.json"),
        include_str!("../docs/schema/result.json"),
        include_str!("../docs/schema/summary.json"),
    ]
    .map(|text| {
        jsonschema::options()
            .with_registry(&registry)
            .with_base_uri("https://example.invalid/summary.json")
            .build(&serde_json::from_str(text).unwrap())
            .unwrap()
    });
    for i in 0..128 {
        let mut reason = Refusal::new(
            InvalidRules,
            format!("Invalid setting in {}.", inputs.text()),
        );
        if i % 2 == 0 {
            reason = reason.with_hint(inputs.text());
        }
        inputs.case(&reason);
        let mut wire = Vec::new();
        let err = crate::json_commands::refused_to(&mut wire, reason.clone()).unwrap_err();
        assert_eq!(err, reason);
        for (index, schema) in schemas.iter().enumerate() {
            inputs.case((index, &reason));
            let data = checked_json(schema, std::str::from_utf8(&wire).unwrap());
            assert!(data["data"].is_null());
            assert_eq!(data["error"]["code"], reason.code);
            assert_eq!(data["error"]["message"], reason.message);
            assert_eq!(data["error"]["hint"], json!(reason.hint));
        }
        let duplicate = json!({"schema_version": inputs.number()});
        inputs.case(&duplicate);
        refused(
            crate::json::to_line(&duplicate).unwrap_err(),
            RefusalKind::InternalError,
            "version is the field of this writer alone",
        );
    }
}

// Build a name from pieces whose exact printed length and byte cost are known in advance.
// No piece ends in a partial UTF-8 letter that could combine with the next one.
#[test]
fn generated_escapes_never_split_a_letter_or_hide_a_control() {
    let mut inputs = Inputs::new();
    for _ in 0..512 {
        let mut raw = Vec::new();
        let mut full = String::new();
        let mut boundaries = vec![(0, 0, 0)];
        for _ in 0..32 {
            let (bytes, shown) = inputs.pick(&[
                (b"a".as_slice(), "a"),
                ("界".as_bytes(), "界"),
                ("🍎".as_bytes(), "🍎"),
                (b"\n", r"\n"),
                (b"\r", r"\r"),
                (b"\t", r"\t"),
                (b"\\", r"\\"),
                (b"\"", "\\\""),
                (b"\x1b", r"\x1b"),
                (b"\xff", r"\xff"),
                ("\u{202e}".as_bytes(), r"\u{202e}"),
                ("\u{9b}".as_bytes(), r"\u{9b}"),
            ]);
            raw.extend_from_slice(bytes);
            full.push_str(shown);
            boundaries.push((full.chars().count(), full.len(), raw.len()));
        }
        for limit in [0, inputs.below(full.chars().count()), full.chars().count()] {
            inputs.case((limit, &raw));
            let &(_, end, used) = boundaries.iter().rev().find(|b| b.0 <= limit).unwrap();
            let mut expected = full[..end].to_owned();
            if used < raw.len() {
                expected += &format!("\\…({} more bytes)", raw.len() - used);
            }
            assert_eq!(escape_untrusted(&raw, limit), expected, "{raw:?}");
        }
        let mut bytes = inputs.bytes();
        bytes.extend_from_slice(inputs.text().as_bytes());
        inputs.case(&bytes);
        let shown = escape_untrusted(&bytes, usize::MAX);
        plain(&shown);
        plain(&shell_name(&bytes));
        assert_eq!(escape_already_escaped(&shown, usize::MAX), shown);

        let sign = inputs.pick(&["$", "`", ";", "|", "&", "*", "#", " ", "[", "="]);
        let n = inputs.number();
        let name = format!("a'{sign}{n}");
        inputs.case(&name);
        assert_eq!(shell_name(name.as_bytes()), format!("'a'\\''{sign}{n}'"));
        let hidden = inputs.pick(&[
            '\u{ad}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{a0}', '\u{3000}', '\u{fe00}',
        ]);
        let name = format!("'{hidden}");
        inputs.case(&name);
        let quoted = shell_name(name.as_bytes());
        assert!(quoted.starts_with("$'\\x27\\x") && quoted.ends_with('\''));
        assert_eq!(
            escape_untrusted(name.as_bytes(), 32),
            format!("'\\u{{{:x}}}", hidden as u32)
        );
    }
}

#[test]
fn generated_terminal_streams_keep_text_but_drop_queries_and_titles() {
    fn filtered(bytes: &[u8], chunk: usize) -> Vec<u8> {
        let mut filter = OutputFilter::new();
        let mut out = Vec::new();
        for part in bytes.chunks(chunk) {
            filter.filter_into(part, &mut out);
        }
        out.extend(filter.finish());
        out
    }

    let mut inputs = Inputs::new();
    for _ in 0..512 {
        let mut pieces = Vec::new();
        for _ in 0..8 {
            let good = format!("界{}\x1b[32m✓\x1b[0m", inputs.number());
            pieces.push((good, true));
            let end = inputs.pick(&["\x07", "\x1b\\", "\u{9c}"]);
            let start = inputs.pick(&["\x1b]0;", "\x1b]2;", "\u{9d}52;c;"]);
            pieces.push((format!("{start}{}{end}", inputs.number()), false));
            pieces.push(("\x1b[6n".to_owned(), false));
            let kind = inputs.pick(&['P', '_', '^', 'X']);
            pieces.push(("\x05".to_owned(), false));
            pieces.push((format!("\x1b{kind}{}\x1b\\", inputs.number()), false));
        }
        for chunk in [1, 2 + inputs.below(32), usize::MAX] {
            inputs.compare(chunk, &pieces, |parts| {
                let mut stream = String::new();
                let mut expected = String::new();
                for (text, keep) in parts {
                    stream += text;
                    if *keep {
                        expected += text;
                    }
                }
                (filtered(stream.as_bytes(), chunk), expected.into_bytes())
            });
        }
        let bytes = inputs.bytes();
        for chunk in [1, 2 + inputs.below(32)] {
            inputs.compare(chunk, &bytes, |b| {
                (filtered(b, chunk), filtered(b, usize::MAX))
            });
        }
        let incomplete = [0xf0, 0x9f, 0x8c];
        let cut = &incomplete[..1 + inputs.below(3)];
        inputs.case(cut);
        assert_eq!(filtered(cut, 1), "�".as_bytes());
    }
}
