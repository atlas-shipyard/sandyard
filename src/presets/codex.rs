//! Codex 0.177.3. Only the yard supplies isolation and limits.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::PresetStartCheck;
use super::Setting;
use super::Setting::{Locked, ResetOnStart};
use crate::folders::{child, error, pinned, refuse};
use crate::tools::{Fault, Owner, Refused};
use crate::types::{
    AllowedServer, CheckedDir, INSIDE_COPY_DIR, PresetKind, PresetSpec, ProtectedEntryKind,
    ProtectedPath, ProtectedRoot, Refusal, RefusalKind, SandyardResult, escape_control_chars,
};
use crate::wall::{system_places, tool_place};

pub const CHECKED_VERSION: &str = "0.177.3";

/// The model API server that a Codex key route binds to (port 443).
pub const KEY_HOST: &str = "api.openai.com";
/// Custom Codex `model_provider` identifier used when a key route is active.
pub const KEY_PROVIDER_ID: &str = "sandyard";
/// Environment variable carrying the per-run stand-in key for Codex with `--model-server`.
pub const MODEL_KEY_VAR: &str = "SANDYARD_MODEL_KEY";

const HINT: &str = "If a download or a connection fails, read /run/sandyard/blocked. It names \
    each blocked server and the command the owner can use to allow it. \
    Read /run/sandyard/yard.txt for this yard's current limits and access.";

/// The wall restores these settings before each start. An empty hook file
/// is invalid JSON. The model list must be valid but already expired.
pub(super) const FILES: [(&str, Setting); 8] = [
    (".codex/config.toml", Locked("")),
    (".codex/hooks.json", Locked("{}")),
    (".codex/AGENTS.md", Locked("")),
    (".codex/AGENTS.override.md", Locked("")),
    (".codex/.env", Locked("")),
    (".codex/environments.toml", Locked("")),
    (
        ".codex/models_cache.json",
        // Codex saves the refreshed list and reuses it during this run.
        ResetOnStart(r#"{"fetched_at":"1970-01-01T00:00:00Z","models":[]}"#),
    ),
    (".codex/cloud-config-bundle-cache.json", Locked("")),
];

/// Keep the settings on the command line so the project cannot override them.
/// Codex needs to write databases and unpack skills beside its locked settings.
pub fn preset() -> SandyardResult<PresetSpec> {
    // This global option also works before exec and login in 0.177.3.
    let mut command = vec!["codex".to_owned(), "--no-daemon".to_owned()];
    for setting in [
        // Keep Sandyard's sign-in advice in the terminal scrollback.
        r#"tui.alternate_screen="never""#,
        "check_for_update_on_startup=false",
        r#"cli_auth_credentials_store="file""#,
        r#"approval_policy="never""#,
        r#"sandbox_mode="danger-full-access""#,
        "features.apps=false",
        "features.plugins=false",
        "analytics.enabled=false",
        "feedback.enabled=false",
        r#"otel.exporter="none""#,
        r#"otel.metrics_exporter="none""#,
        // A quoted dotted key would keep the quotes as part of the project name.
        &format!(r#"projects={{"{INSIDE_COPY_DIR}"={{trust_level="untrusted"}}}}"#),
        &format!("developer_instructions={HINT:?}"),
    ] {
        command.extend(["-c".to_owned(), setting.to_owned()]);
    }
    let entry = |kind| {
        move |path: &str| ProtectedPath {
            root: ProtectedRoot::YardHome,
            relative_path: path.into(),
            kind,
        }
    };
    let files = FILES.map(|(path, _)| entry(ProtectedEntryKind::File)(path));
    let directories = [
        ".codex/rules",
        ".codex/prompts",
        ".codex/agents",
        ".codex/plugins",
        ".agents",
    ]
    .map(entry(ProtectedEntryKind::Directory));
    Ok(PresetSpec {
        kind: PresetKind::Codex,
        display_name: "Codex".into(),
        default_servers: ["chatgpt.com", "auth.openai.com"]
            .map(|host| AllowedServer {
                host: host.into(),
                port: 443,
            })
            .to_vec(),
        command,
        protected_paths: [&files[..], &directories[..]].concat(),
        sign_in_rel_path: ".codex/auth.json".into(),
        blocked_hint_instruction: HINT.into(),
        extra_env: Vec::new(),
    })
}

/// Appends `-c` provider overrides so Codex routes requests through the active key route and reads
/// the run's placeholder from `env_var` instead of any stored `~/.codex/auth.json` token.
///
/// Setting only `openai_base_url` keeps the built-in `openai` provider (`requires_openai_auth =
/// true`), which sends stored `auth.json` tokens through the route. Using a custom provider with
/// `requires_openai_auth = false` and `env_key` (for `Authorization: Bearer`) or `env_http_headers`
/// (for any other bound header) guarantees Codex sends only the route's placeholder over plain
/// HTTP/1.1 (`supports_websockets = false`).
pub(super) fn apply_key_route_args(
    command: &mut Vec<String>,
    url: &str,
    env_var: &str,
    header: &str,
) -> SandyardResult<()> {
    let valid_var = !env_var.is_empty()
        && env_var
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    let valid_url = url.starts_with("http://") && !url.contains('\0');
    let valid_header = !header.is_empty()
        && header
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !valid_var || !valid_url || !valid_header {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Codex key-route settings contain invalid characters.",
        ));
    }
    let toml_str = |s: &str| toml::Value::String(s.to_owned()).to_string();
    let base_url = format!("{}/v1", url.trim_end_matches('/'));
    let auth_setting = if header.eq_ignore_ascii_case("authorization") {
        format!(
            "model_providers.{KEY_PROVIDER_ID}.env_key={}",
            toml_str(env_var)
        )
    } else {
        format!(
            "model_providers.{KEY_PROVIDER_ID}.env_http_headers={{{}={}}}",
            toml_str(header),
            toml_str(env_var)
        )
    };
    for setting in [
        format!("model_provider={}", toml_str(KEY_PROVIDER_ID)),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.name={}",
            toml_str("Sandyard Key Route")
        ),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.base_url={}",
            toml_str(&base_url)
        ),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.wire_api={}",
            toml_str("responses")
        ),
        format!("model_providers.{KEY_PROVIDER_ID}.requires_openai_auth=false"),
        format!("model_providers.{KEY_PROVIDER_ID}.supports_websockets=false"),
        auth_setting,
    ] {
        command.extend(["-c".to_owned(), setting]);
    }
    Ok(())
}

/// Environment variable carrying Codex's stand-in key when `--model-server` is active.
pub(super) fn model_route_env(placeholder: &str) -> Vec<(String, String)> {
    vec![(MODEL_KEY_VAR.to_owned(), placeholder.to_owned())]
}

/// Configures Codex to send requests to the owner's model server through `model.sandyard.internal`
/// with the chosen model ID and without `web_search` or `multi_agent` (both refused by the
/// checked request table).
pub(super) fn apply_model_route_args(
    command: &mut Vec<String>,
    url: &str,
    model: &str,
) -> SandyardResult<()> {
    let valid_url = url.starts_with("http://") && !url.contains('\0');
    let valid_model = !model.is_empty() && escape_control_chars(model, false) == model;
    if !valid_url || !valid_model {
        return Err(Refusal::new(
            RefusalKind::InternalError,
            "Codex model-server settings contain invalid characters.",
        ));
    }
    let toml_str = |s: &str| toml::Value::String(s.to_owned()).to_string();
    let base_url = format!("{}/v1", url.trim_end_matches('/'));
    for setting in [
        format!("model_provider={}", toml_str(KEY_PROVIDER_ID)),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.name={}",
            toml_str("Sandyard Model Server")
        ),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.base_url={}",
            toml_str(&base_url)
        ),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.wire_api={}",
            toml_str("responses")
        ),
        format!("model_providers.{KEY_PROVIDER_ID}.requires_openai_auth=false"),
        format!("model_providers.{KEY_PROVIDER_ID}.supports_websockets=false"),
        format!(
            "model_providers.{KEY_PROVIDER_ID}.env_key={}",
            toml_str(MODEL_KEY_VAR)
        ),
        format!("model={}", toml_str(model)),
        r#"web_search="disabled""#.to_owned(),
        "features.multi_agent=false".to_owned(),
    ] {
        command.extend(["-c".to_owned(), setting]);
    }
    Ok(())
}

/// Pre-start hook for Codex. The custom provider sets `requires_openai_auth = false` and reads the
/// placeholder from `env_key` / `env_http_headers`, so a stored `~/.codex/auth.json` never overrides
/// an active key route.
pub(super) fn check_start(_check: &PresetStartCheck<'_>) -> SandyardResult<()> {
    Ok(())
}

/// npm links bin/codex to a Node launcher. Its own bin directory alone
/// omits package.json and the platform package. Suggest just the native program
/// when the launcher is hidden. Never admit it automatically.
pub(super) fn npm_bin(script: &Path) -> Option<PathBuf> {
    if !script.ends_with("@openai/codex/bin/codex.js") {
        return None;
    }
    let package = script.parent()?.parent()?;
    let (platform, target) = match std::env::consts::ARCH {
        "x86_64" => ("codex-linux-x64", "x86_64-unknown-linux-musl"),
        "aarch64" => ("codex-linux-arm64", "aarch64-unknown-linux-musl"),
        _ => return None,
    };
    [
        package.join("node_modules/@openai").join(platform),
        package.parent()?.join(platform),
        package.to_owned(),
    ]
    .into_iter()
    .map(|root| root.join("vendor").join(target).join("bin"))
    .find(|bin| bin.join("codex").is_file())
}

/// The native Codex comes as a folder with `codex-package.json`. Its program in `bin` runs alone
/// too, but then it finds neither its package nor its own `rg`.
pub(super) fn whole_package(dir: PathBuf) -> PathBuf {
    match dir.parent() {
        Some(package) if dir.ends_with("bin") && package.join("codex-package.json").is_file() => {
            package.to_owned()
        }
        _ => dir,
    }
}

/// Where Codex's own installer puts its releases, below `~/.codex`. The sign-in, the settings and
/// the sessions of the owner lie in the same `~/.codex`, so a yard shows one release and nothing else.
const RELEASES: &str = "packages/standalone/releases";
/// The link of the installer to the release in use.
const CURRENT: &str = "packages/standalone/current";
/// A release has about 50 files.
const MAX_ENTRIES: usize = 10_000;
/// The files in which Codex keeps the sign-in of the owner.
const SIGN_INS: [&str; 2] = ["auth.json", ".credentials.json"];
/// For a link that leads anywhere else.
pub(super) const REPAIR: &str = "Run Codex's own installer again, which sets its link to the \
     release that it installs. Or delete that link, and install Codex with \
     `npm install -g @openai/codex`.";
const IN_SYSTEM: &str = "Install Codex so that `codex` is in /usr/local/bin, /usr/bin or /bin.";

/// For a release with a foreign file. The installer leaves a complete release of its version as it is.
const AFRESH: &str = "Or delete the whole folder of this release, and then run Codex's own \
     installer again. Without that, the installer leaves the folder as it is.";

/// Whether a file of this name holds a sign-in, settings or the state of a person, also as a copy
/// with more behind the name. A release may bring anything else, also with a new version.
fn is_private(name: &str) -> bool {
    let name = name.to_lowercase();
    let known = [
        ".env",
        "config.toml",
        "environments.toml",
        "hooks.json",
        "history.jsonl",
    ];
    // `.db` can also begin another word, such as `org.freedesktop.dbus`.
    let mut behind_db = name.split(".db").skip(1);
    known
        .iter()
        .chain(&SIGN_INS)
        .any(|own| name.starts_with(own))
        || name.contains(".sqlite")
        || behind_db.any(|rest| !rest.starts_with(char::is_alphabetic))
}

/// The next step when a rule of the tool folders refuses a release, which nobody has listed.
fn step(fault: Fault) -> String {
    match fault {
        Fault::Mount => "Unmount it, and start again.".into(),
        Fault::Unfit | Fault::Link => "If Codex has just been updated, start again. If not, the \
             release and each folder above it must belong to you, and nobody else may write to \
             them: chmod go-w takes that right away."
            .into(),
        Fault::Mixed | Fault::Secret => format!(
            "Your ~/.codex leads into a place where other keys and sign-ins can lie. Move it out \
             of there. Or: {IN_SYSTEM}"
        ),
        Fault::Place => format!(
            "A yard has room only for folders below /home, /root, /var or /work, and your home \
             lies elsewhere. {IN_SYSTEM}"
        ),
        Fault::YardsOwn => format!(
            "A yard has its own home at /home/yard and its copy at /work/shop, so yours cannot \
             be shown there. {IN_SYSTEM}"
        ),
        Fault::SandyardsOwn => format!(
            "Your ~/.codex must not lie in a folder of Sandyard. Move it out of there. Or: \
             {IN_SYSTEM}"
        ),
    }
}

/// The real place of `~/.codex`, for the `HOME` of the owner.
fn real_home(home: &Path) -> Option<PathBuf> {
    fs::canonicalize(home.join(".codex")).ok()
}

/// The real place of `~/.codex`, if this folder is one of the releases there.
fn home_of_release(home: &Path, release: &Path) -> Option<PathBuf> {
    real_home(home).filter(|codex| release.parent() == Some(&codex.join(RELEASES)))
}

/// Where the installer's own link leads, for a shell whose `PATH` does not know the new program yet.
pub(super) fn current_places(owner: &Owner) -> Vec<PathBuf> {
    let current = real_home(&owner.home).map(|home| home.join(CURRENT));
    let places = |dir: PathBuf| vec![dir.join("bin"), dir];
    current.map(places).unwrap_or_default()
}

/// The real place of `~/.codex`, if the way to a program passes it.
pub(super) fn home_on_the_way(owner: &Owner, way: &[PathBuf]) -> Option<PathBuf> {
    real_home(&owner.home).filter(|home| way.iter().any(|dir| dir.starts_with(home)))
}

/// Whether this folder lies where the installer puts a release, as far as the path alone can say.
pub(crate) fn is_release(dir: &Path) -> bool {
    dir.parent().is_some_and(|all| all.ends_with(RELEASES))
}

/// The release that holds this program, as far as the path alone can say. Before `bin` there were
/// releases with the program at their top.
pub(super) fn release_of(program: &Path) -> Option<PathBuf> {
    let dir = program.parent().filter(|_| program.ends_with("codex"))?;
    let release = [Some(dir), dir.parent().filter(|_| dir.ends_with("bin"))];
    let release = release.into_iter().flatten().find(|dir| is_release(dir))?;
    Some(release.to_owned())
}

/// The release of the owner that a yard has to show for this program, if none of its other folders
/// shows it. `home` is the `HOME` of the owner. A release of another `CODEX_HOME` is none: it is a
/// folder like any other, and only `tool_dirs` can show it.
pub(crate) fn release_to_show<'a>(
    preset: PresetKind,
    program: &Path,
    mut tool_dirs: impl Iterator<Item = &'a Path>,
    home: &Path,
) -> Option<PathBuf> {
    let release = release_of(program).filter(|_| preset == PresetKind::Codex)?;
    let is_shown = tool_dirs.any(|dir| program.starts_with(dir))
        || system_places().any(|dir| program.starts_with(dir));
    (!is_shown && home_of_release(home, &release).is_some()).then_some(release)
}

/// Opens one release of Codex's own installer: the single exception to the rule that a yard shows
/// nothing of the owner's `~/.codex`. Programs of the owner write there, so the folder must really
/// lie among the releases, and must hold no sign-in, settings or state.
pub(crate) fn open_release(owner: &Owner, release: &Path) -> SandyardResult<CheckedDir> {
    let stop = |reason: &str, step: &str| {
        refuse(format!("The Codex release {release:?} {reason}")).with_hint(step)
    };
    // The name comes from the disk. The list of mounts writes such letters in another way, and
    // nothing that names the folder later could show them.
    let is_plain = |path: &str| escape_control_chars(path, false) == path;
    if !release.to_str().is_some_and(is_plain) {
        return Err(stop("has letters in its path that cannot be shown", REPAIR));
    }
    let refused = |(fault, reason): Refused| stop(&reason, &step(fault));
    tool_place(release, &owner.paths).map_err(refused)?;
    let home = home_of_release(&owner.home, release)
        .ok_or_else(|| stop("is not in the folder of the releases", REPAIR))?;
    let dir = owner
        .open_in(release, Some(&owner.home.join(".codex")))
        .map_err(refused)?;

    let mut sign_ins = Vec::new();
    for name in SIGN_INS {
        // Only its number is read, also behind a link.
        match fs::metadata(home.join(name)) {
            Ok(m) => sign_ins.push((m.dev(), m.ino())),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                let reason = format!("cannot be compared with your {name}: {e}");
                return Err(stop(&reason, "Repair that file, or delete it."));
            }
        }
    }
    let top = dir.as_fd().try_clone_to_owned().map_err(error)?;
    look_through(top.into(), &sign_ins, |_| ()).map_err(|(reason, step)| stop(&reason, &step))?;
    Ok(dir)
}

/// Refuses a release with something of the owner in it. Each folder is opened from the open one
/// around it, without a link and without a mount, so nobody can lead the look elsewhere. `looked`
/// is told of each entry between the look at it and the next step.
fn look_through(
    top: File,
    sign_ins: &[(u64, u64)],
    mut looked: impl FnMut(&Path),
) -> Result<(), (String, String)> {
    let failed = |path: &Path, e: io::Error| {
        const STEP: &str = "If Codex has just been updated, start again. If not, look at this \
             folder: you must be able to read it, and it must be no mount.";
        (
            format!("cannot be looked through at {path:?}: {e}"),
            STEP.to_owned(),
        )
    };
    let top = Rc::new(top);
    let mut todo = vec![(top, PathBuf::new())];
    let mut seen = 0;
    while let Some((above, below)) = todo.pop() {
        // Only the folders with something left to do stay open.
        let dir = match below.file_name() {
            Some(name) => Rc::new(child(&above, Path::new(name)).map_err(|e| failed(&below, e))?),
            None => above,
        };
        for entry in fs::read_dir(pinned(&*dir)).map_err(|e| failed(&below, e))? {
            let name = entry.map_err(|e| failed(&below, e))?.file_name();
            let path = below.join(&name);
            let m =
                fs::symlink_metadata(pinned(&*dir).join(&name)).map_err(|e| failed(&path, e))?;
            looked(&path);
            seen += 1;
            if seen > MAX_ENTRIES {
                let reason = format!("has more than {MAX_ENTRIES} entries");
                return Err((reason, format!("Delete what is not of Codex. {AFRESH}")));
            }
            let step = || format!("Delete this file, or move it away if you need it. {AFRESH}");
            if m.is_dir() {
                todo.push((dir.clone(), path));
            } else if is_private(&name.to_string_lossy()) {
                let reason = format!(
                    "holds {path:?}. Codex keeps a sign-in, settings or its state in a file of \
                     this name, and a release has none"
                );
                return Err((reason, step()));
            } else if sign_ins.contains(&(m.dev(), m.ino())) {
                // Another name of the same file. A link is not followed: the yard does not show
                // where it leads.
                return Err((format!("holds {path:?}, which is your sign-in"), step()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SandyardPaths;
    use std::os::unix::fs::symlink;

    /// The place comes first, so nothing of these homes is looked for on this computer.
    #[test]
    fn a_home_that_no_yard_can_show_gets_its_own_next_step() {
        let base = tempfile::tempdir().unwrap();
        let paths = SandyardPaths::with_base(base.path());
        let home = |name: &str| (name == "HOME").then(|| base.path().into());
        let mut owner = Owner::new(base.path(), home, &paths).unwrap();
        for (home, reason, step) in [
            (
                "/home/yard",
                "a folder of its own",
                "own home at /home/yard",
            ),
            (
                "/srv/me",
                "cannot appear in a yard",
                "your home lies elsewhere",
            ),
        ] {
            owner.home = home.into();
            let release = owner.home.join(".codex").join(RELEASES).join("1");
            let refusal = open_release(&owner, &release).unwrap_err();
            let start = format!("The Codex release {release:?} ");
            assert!(refusal.message.starts_with(&start), "{refusal}");
            assert!(refusal.message.contains(reason), "{refusal}");
            let hint = refusal.hint.unwrap();
            assert!(hint.contains(step) && hint.contains(IN_SYSTEM), "{hint}");
            assert!(
                !hint.contains("chmod") && !hint.contains("installer"),
                "{hint}"
            );
        }
    }

    /// Something else comes to the place of a folder after the look at it.
    #[test]
    fn a_folder_that_is_exchanged_during_the_look_is_not_followed() {
        let base = tempfile::tempdir().unwrap();
        let (release, other) = (base.path().join("release"), base.path().join("other"));
        for dir in [&release.join("a/b"), &other.join("b")] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(other.join("LICENSE"), "").unwrap();
        let open = || crate::folders::anchor(&release).unwrap();
        // The control: without an exchange, it sees each entry.
        let mut seen = Vec::new();
        look_through(open(), &[], |path| seen.push(path.to_owned())).unwrap();
        assert_eq!(seen, [Path::new("a"), Path::new("a/b")]);

        let (inner, away) = (release.join("a"), base.path().join("away"));
        let mut seen = Vec::new();
        let (reason, step) = look_through(open(), &[], |path| {
            seen.push(path.to_owned());
            if path == Path::new("a") {
                fs::rename(&inner, &away).unwrap();
                symlink(&other, &inner).unwrap();
            }
        })
        .unwrap_err();
        assert_eq!(seen, [Path::new("a")]);
        assert!(
            reason.starts_with("cannot be looked through at \"a\""),
            "{reason}"
        );
        assert!(step.contains("start again"), "{step}");

        // An open folder that moves is still the one that is looked through.
        fs::remove_file(&inner).unwrap();
        fs::rename(&away, &inner).unwrap();
        let mut seen = Vec::new();
        look_through(open(), &[], |path| {
            seen.push(path.to_owned());
            if path == Path::new("a/b") {
                fs::rename(&inner, &away).unwrap();
                symlink(&other, &inner).unwrap();
                fs::write(away.join("b/auth.json"), "planted").unwrap();
            }
        })
        .unwrap_err();
        assert_eq!(seen.last().unwrap(), Path::new("a/b/auth.json"));
    }

    #[test]
    fn only_a_release_of_the_owner_that_no_folder_shows_is_shown() {
        let base = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(base.path()).unwrap();
        let show = |codex: &str, kind, dirs: &[&Path]| {
            let release = home.join(codex).join(RELEASES).join("1");
            fs::create_dir_all(release.join("bin")).unwrap();
            let program = release.join("bin/codex");
            let shown = release_to_show(kind, &program, dirs.iter().copied(), &home);
            shown.map(|shown| assert_eq!(shown, release)).is_some()
        };
        let release = home.join(".codex").join(RELEASES).join("1");
        let tools = home.join("tools");
        assert!(show(".codex", PresetKind::Codex, &[]));
        assert!(show(".codex", PresetKind::Codex, &[&tools]));
        for dir in [&release, &release.join("bin"), &home] {
            assert!(!show(".codex", PresetKind::Codex, &[dir]), "{dir:?}");
        }
        assert!(!show(".codex", PresetKind::Claude, &[]));
        // Another `CODEX_HOME`, and one that lies in the right one.
        for codex in ["cx", ".codex/other"] {
            assert!(!show(codex, PresetKind::Codex, &[]), "{codex}");
        }
    }

    #[test]
    fn a_private_name_counts_in_any_case_and_with_more_behind_it() {
        for name in [
            "auth.json",
            "AUTH.JSON",
            "auth.json.bak",
            "auth.json~",
            ".Credentials.json.old",
            ".env",
            ".env.local",
            "Config.toml",
            "config.toml.1",
            "environments.toml",
            "hooks.json",
            "history.jsonl.gz",
            "state_5.sqlite",
            "State.SQLite3-wal",
            "a.sqlite.bak",
            "one.db",
            "one.DB-journal",
            "one.db3",
            "one.db.old",
        ] {
            assert!(is_private(name), "{name}");
        }
        for name in [
            "codex",
            "rg",
            "LICENSE",
            "codex-package.json",
            "libsqlite.so",
            "env",
            "SKILL.md",
            "org.freedesktop.dbus.conf",
            "config.json",
            "auth.md",
            "adb",
        ] {
            assert!(!is_private(name), "{name}");
        }
    }

    #[test]
    fn key_route_args_use_env_key_for_authorization_and_env_headers_otherwise() {
        let mut cmd = preset().unwrap().command;
        apply_key_route_args(
            &mut cmd,
            "http://openai.key.sandyard.internal",
            "SANDYARD_KEY_OPENAI",
            "Authorization",
        )
        .unwrap();
        for expected in [
            r#"model_provider="sandyard""#,
            r#"model_providers.sandyard.name="Sandyard Key Route""#,
            r#"model_providers.sandyard.base_url="http://openai.key.sandyard.internal/v1""#,
            r#"model_providers.sandyard.wire_api="responses""#,
            "model_providers.sandyard.requires_openai_auth=false",
            "model_providers.sandyard.supports_websockets=false",
            r#"model_providers.sandyard.env_key="SANDYARD_KEY_OPENAI""#,
        ] {
            assert!(
                cmd.windows(2).any(|pair| pair == ["-c", expected]),
                "missing {expected} in {cmd:?}"
            );
        }

        let mut custom = preset().unwrap().command;
        apply_key_route_args(
            &mut custom,
            "http://openai.key.sandyard.internal",
            "SANDYARD_KEY_OPENAI",
            "X-API-Key",
        )
        .unwrap();
        assert!(
            custom
                .windows(2)
                .any(|pair| pair == ["-c", r#"model_providers.sandyard.env_http_headers={"X-API-Key"="SANDYARD_KEY_OPENAI"}"#]),
            "{custom:?}"
        );
        assert!(
            !custom.iter().any(|arg| arg.contains(".env_key=")),
            "{custom:?}"
        );
    }
}
