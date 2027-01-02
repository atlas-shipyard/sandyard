//! `sandyard compare`: what two stopped yards of one project have left, side by side.
//!
//! **It is no review**, like `sandyard result`, which asks the same offline service. It records none, and it
//! recommends neither yard.
//!
//! The two looks come one after the other. So a comparison counts only if both yards and the owner's branch are
//! at the end, under both locks, as they were before the first look. Otherwise nothing is shown.
use super::*;
use crate::{
    escape::shell_word,
    printed::{git_here, here_for, output, set_yard, waiting_run},
    report::quoted_name,
    test::report::{end_words, quoted},
    types::count,
};
use std::{fs::File, path::PathBuf};

/// No line with words of an agent is wider. Otherwise a terminal would go on with them at its left edge, where
/// they look like a line of Sandyard.
const WIDE: usize = 80;
/// So many files that both have changed are named.
const NAMES: usize = 5;
const LABEL: usize = 17;

/// One of the two yards, found once and held open: another yard can get its name meanwhile.
struct Side {
    yard: YardId,
    layout: YardLayout,
    folder: File,
}

/// What is known about one yard when the comparison ends.
struct Seen {
    yard: YardId,
    agent: Option<PresetKind>,
    result: YardResult,
    last_test: Option<Last>,
    /// Whether the copy has work that no number here counts, or nothing if nobody knows.
    has_work_elsewhere: Option<bool>,
    /// The last one of other commits than the ones shown here, if `land` would take those now.
    earlier_review: Option<String>,
    /// The files in the commits, and whether these are all of them. Nothing if nobody knows.
    files: Option<(BTreeSet<PathBuf>, bool)>,
}

/// Implements `sandyard compare`.
pub fn run_compare_command(
    paths: &SandyardPaths,
    project: Option<&Path>,
    yards: [&YardId; 2],
) -> SandyardResult<()> {
    let project = yards::identify_project_to_use(paths, project.unwrap_or(Path::new(".")))?;
    let text = compare(paths, &project, yards, |side| {
        crate::offline::result(paths, &side.yard, &project.worktree_root, None)
            .map_err(without_words_of_the_yard)
    })?;
    output(
        io::stdout().lock().write_all(text.as_bytes()),
        "the comparison",
    )
}

fn compare(
    paths: &SandyardPaths,
    project: &ProjectIdentity,
    yards: [&YardId; 2],
    mut look: impl FnMut(&Side) -> SandyardResult<LookedResult>,
) -> SandyardResult<String> {
    let [a, b] = yards.map(|yard| {
        let (layout, folder) = yards::find_open_yard(paths, project, None, Some(yard))?;
        let yard = layout.yard_id.clone();
        Ok(Side {
            yard,
            layout,
            folder,
        })
    });
    let sides = [a?, b?];
    if sides[0].yard == sides[1].yard
        || yards::same_folder(&sides[0].layout.yard_dir, &sides[1].folder)?
    {
        return Err(refused(format!(
            "`sandyard compare` needs two yards, and both names mean {}.",
            sides[0].yard
        ))
        .with_hint("`sandyard ls` lists your yards."));
    }
    for side in &sides {
        yards::check_run_copy(&side.layout, None).map_err(|e| other_folder(&side.yard, e))?;
    }
    // Before the first look, so that a change of one yard during the look into the other one is seen too.
    let before = [&sides[0], &sides[1]].map(|side| Stamp::of(&side.layout));
    for (side, before) in sides.iter().zip(&before) {
        let meta = before.as_ref().map(|before| &before.meta);
        if meta.is_some_and(|m| m.landing_started.is_some() || m.landing_unsure.is_some()) {
            return Err(refused(format!(
                "A landing of the yard {} has begun and may not have ended.",
                side.yard
            ))
            .with_hint(format!(
                "`{}` finishes it.",
                here_for("sandyard land", &side.yard)
            )));
        }
    }
    let mut answer = |side: &Side| {
        set_yard(Some(side.yard.clone()));
        let looked = look(side).and_then(|looked| checked(&side.layout, looked));
        set_yard(None);
        looked.map_err(|e| named(&side.yard, e))
    };
    let looked = [answer(&sides[0])?, answer(&sides[1])?];
    #[cfg(test)]
    tests::meanwhile("compare has looked");

    // Two commands that name the same yards the other way round must not wait for each other.
    let [one, two] = match sides[0].yard.as_str() < sides[1].yard.as_str() {
        true => [&sides[0], &sides[1]],
        false => [&sides[1], &sides[0]],
    };
    let _locks = [
        yards::lock_yard_as_it_is(paths, project, &one.yard)?.1,
        yards::lock_yard_as_it_is(paths, project, &two.yard)?.1,
    ];
    let [now_a, now_b] = [0, 1].map(|n| {
        let side = &sides[n];
        yards::check_same_yard(paths, &side.yard, &side.folder)?;
        is_unchanged(side, before[n].as_ref(), &looked[n])
    });
    let now = [now_a?, now_b?];
    same_beginning(&sides, &now, &looked)?;
    let [a, b] = [0, 1].map(|n| seen(&sides[n], &now[n], &looked[n]));
    let (meta, both) = (&now[0].meta, [a?, b?]);
    Ok(text(&meta.branch, &way_back(meta), project, &both))
}

/// What the owner does first when the project is not on the branch of the two yards. `land` takes no other one,
/// and a start makes a new copy.
fn way_back(meta: &CopyMetadata) -> String {
    let head = SafeGit::owner(&meta.place).args(["symbolic-ref", "-q", "HEAD"]);
    let branch = format!("refs/heads/{}", meta.branch);
    let is_there = |head: SafeGitOutput| head.stdout.trim_ascii() == branch.as_bytes();
    if head.run().is_ok_and(is_there) {
        return String::new();
    }
    // Git reads these two names as the branch before this one and as the present commit.
    if ["-", "@"].contains(&meta.branch.as_str()) {
        return "You are not on the branch of these yards now. Go back to it first.\n".into();
    }
    let first = match land::is_in_another_worktree(&meta.place, &meta.branch) {
        true => format!("{}\n", land::IN_ANOTHER_WORKTREE),
        false => String::new(),
    };
    // A branch can have the name of an option.
    let switch = format!("switch --no-guess -- {}", shell_word(&meta.branch));
    format!(
        "You are not on the branch of these yards now. Go back to it first:\n{first}  {}\n",
        git_here(&switch)
    )
}

fn refused(message: String) -> Refusal {
    Refusal::new(RefusalKind::InvalidCommand, message)
}

/// The refusals about one yard do not all say which one it is.
fn named(yard: &YardId, refusal: Refusal) -> Refusal {
    Refusal {
        message: format!("Yard {yard}: {}", refusal.message),
        ..refusal
    }
}

fn other_folder(yard: &YardId, refusal: Refusal) -> Refusal {
    let hint = "Both yards must have run last from this project folder. Two worktrees cannot be compared yet.";
    match refusal.kind {
        RefusalKind::UnsupportedProject => named(yard, refusal).with_hint(hint),
        _ => named(yard, refusal),
    }
}

/// The state of the yard and the branch now, if it is the one before the first look and the one that the service
/// has seen. The caller holds the lock.
fn is_unchanged(
    side: &Side,
    before: Option<&Stamp>,
    looked: &LookedResult,
) -> SandyardResult<Stamp> {
    let again = "Nothing is shown, because it may be old. Run `sandyard compare` again.";
    // Without a time of birth of the copy, this could be another folder with the same number.
    let now = Stamp::of(&side.layout).filter(|now| now.facts.is_of_same_copy(&now.facts));
    let (Some(before), Some(now)) = (before, now) else {
        return Err(Refusal::new(
            RefusalKind::HandoverInvalid,
            format!(
                "The state of the yard {} could not be read completely.",
                side.yard
            ),
        )
        .with_hint(format!(
            "`{}` shows what can be read.",
            here_for("sandyard result", &side.yard)
        )));
    };
    if before.tip != now.tip || looked.owner_tip != now.tip {
        return Err(branch_changed());
    }
    if *before != now || !now.is_of(&side.layout, looked) {
        let message = format!("The yard {} changed during the look.", side.yard);
        return Err(Refusal::new(RefusalKind::YardBusy, message).with_hint(again));
    }
    Ok(now)
}

fn branch_changed() -> Refusal {
    Refusal::new(
        RefusalKind::BranchMoved,
        "Your branch changed during the look.",
    )
    .with_hint("Nothing is shown, because it may be old. Run `sandyard compare` again.")
}

/// Numbers from two different beginnings say nothing about each other.
fn same_beginning(
    sides: &[Side; 2],
    now: &[Stamp; 2],
    looked: &[LookedResult; 2],
) -> SandyardResult<()> {
    let differ = |what: &str, [a, b]: [String; 2], why: &str| {
        let [one, two] = [&sides[0].yard, &sides[1].yard];
        let message = format!(
            "The two yards do not continue the same {what}: {one} continues {a}, and {two} {b}."
        );
        Err(refused(message).with_hint(format!(
            "{why} `{}` and `{}` show each alone.",
            here_for("sandyard result", one),
            here_for("sandyard result", two)
        )))
    };
    if now[0].meta.branch != now[1].meta.branch {
        let names = [0, 1].map(|n| quoted_name(now[n].meta.branch.as_bytes(), 300));
        return differ(
            "branch",
            names,
            "Only yards that began on one branch can be compared.",
        );
    }
    if now[0].tip != now[1].tip {
        return Err(branch_changed());
    }
    let bases = [0, 1].map(|n| &looked[n].result.base_commit);
    if bases[0] != bases[1] {
        return differ(
            "commit",
            bases.map(|base| short(base).to_owned()),
            "This is so when one of them has landed, or has got newer commits of yours.",
        );
    }
    Ok(())
}

fn seen(side: &Side, now: &Stamp, looked: &LookedResult) -> SandyardResult<Seen> {
    let result = &looked.result;
    let (base, head) = (&result.base_commit, &result.head_commit);
    // The look has saved this list, or sent it when it could not. It counts only for this state and for exactly
    // these commits.
    let note = match (&looked.note, looked.note_too_large) {
        (_, true) => None,
        (Some(note), false) => Some(note.clone()),
        (None, false) => siblings::read_note(&side.layout).ok(),
    };
    let note = note.filter(|note| {
        note.facts == now.facts
            && note.work.from == *base
            && note.work.to == *head
            && note.files.committed.len() <= result.files_changed
    });
    let agent = yards::preset_of(&side.layout).map_err(|e| named(&side.yard, e))?;
    Ok(Seen {
        yard: side.yard.clone(),
        agent,
        last_test: record::last(&side.layout, Some(&now.facts), head, base),
        // The note has only the weightiest reason, so the last two can hide work elsewhere.
        has_work_elsewhere: match note.as_ref().map(|note| note.extent) {
            Some(siblings::Extent::Whole | siblings::Extent::CutShort) => Some(false),
            Some(siblings::Extent::Elsewhere) => Some(true),
            Some(siblings::Extent::Unfinished | siblings::Extent::Unclear) | None => None,
        },
        earlier_review: earlier_review(side, now, head),
        files: note.map(|note| {
            let is_whole = note.files.committed.len() == result.files_changed;
            (note.files.committed, is_whole)
        }),
        result: result.clone(),
    })
}

/// The same question as of `land`, about commits that are not the work of now.
fn earlier_review(side: &Side, now: &Stamp, head: &str) -> Option<String> {
    let (meta, base) = (&now.meta, &now.meta.base_commit);
    let reviewed = meta.reviewed_commit.as_ref().filter(|tip| {
        *tip != head
            && *base == now.tip
            && now.shown.as_deref() == Some(format!("{base}\n{tip}\n").as_bytes())
            && review_matches(meta, tip)
            && review_is_of(meta, &side.yard)
    });
    reviewed.cloned()
}

/// How much room a text can take. Many letters outside ASCII need two columns.
fn columns(text: &str) -> usize {
    text.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

/// A name in quotes that takes no more than `room`. The mark of the cut cannot come from the name.
fn fitting(name: &[u8], room: usize) -> String {
    let all = (1..=room).rev().map(|max| quoted_name(name, max));
    all.take(room)
        .find(|shown| columns(shown) <= room)
        .unwrap_or_else(|| "a name that does not fit here".into())
}

/// Stands before each further line of a long text. Without it, such a line could look like a command of Sandyard.
const GOES_ON: &str = "  goes on: ";

/// A text of several lines, if it is long, of which each has a label.
fn folded(title: &str, text: &str) -> String {
    let mut out = format!("  {title}");
    let mut used = columns(&out);
    for letter in text.chars() {
        let wide = if letter.is_ascii() { 1 } else { 2 };
        if used + wide > WIDE {
            out += &format!("\n{GOES_ON}");
            used = columns(GOES_ON);
        }
        out.push(letter);
        used += wide;
    }
    out + "\n"
}

/// So many letters of the number of a commit as `git log` and `diff` show at most.
fn short(commit: &str) -> &str {
    commit.get(..12).unwrap_or(commit)
}

fn text(branch: &str, way_back: &str, project: &ProjectIdentity, both: &[Seen; 2]) -> String {
    let mut out = format!(
        "Measured from your commit {} on ",
        short(&both[0].result.base_commit)
    );
    out += &format!("{}\n", fitting(branch.as_bytes(), WIDE - out.len()));
    out += &table(both);
    out += &changed_by_both(both);
    both.iter().for_each(|seen| out += &work_elsewhere(seen));
    both.iter().for_each(|seen| out += &last_test(seen));
    out += way_back;
    out + &next_steps(project, both)
}

fn work_elsewhere(seen: &Seen) -> String {
    let has = match seen.has_work_elsewhere {
        Some(false) => return String::new(),
        Some(true) => siblings::Why::WorkElsewhere.says(),
        None => "can have more work that is not counted here",
    };
    if seen.earlier_review.is_some() {
        // `diff` would end that review, and the last lines say so beside it.
        return format!("Yard {} {has}.\n", seen.yard);
    }
    let diff = here_for("sandyard diff", &seen.yard);
    let says = match seen.result.up_to_date {
        true => format!("`{diff}` says more."),
        false => format!("Once it has your present commit, `{diff}` can say more."),
    };
    format!("Yard {} {has}. {says}\n", seen.yard)
}

/// The facts of one yard under their names. A cell can have several lines.
fn cells(seen: &Seen) -> [(&'static str, Vec<String>); 4] {
    let result = &seen.result;
    let agent = seen.agent.map_or("no agent", PresetKind::as_str);
    let commits = match result.commits {
        0 => "none".into(),
        n => format!("{n}, up to {}", short(&result.head_commit)),
    };
    [
        ("Made for", vec![agent.into()]),
        ("Commits", vec![commits]),
        ("Files changed", vec![result.files_changed.to_string()]),
        ("Not committed", not_committed(result)),
    ]
}

fn not_committed(result: &YardResult) -> Vec<String> {
    let Some(found) = &result.not_committed else {
        return vec!["not known".into()];
    };
    let more = ["", "more than "][usize::from(found.files_more)];
    let part = |n: u64, one: &str, many: &str| (n > 0).then(|| count(n, one, many));
    let files = (found.files > 0 || found.files_more)
        .then(|| format!("{more}{}", count(found.files as u64, "file", "files")));
    let parts = [
        files,
        part(found.hidden, "hidden file", "hidden files"),
        part(found.nested, "nested repository", "nested repositories"),
        part(found.ignored, "ignored file", "ignored files"),
        found
            .unfinished
            .then(|| "an unfinished Git operation".into()),
    ];
    let parts: Vec<_> = parts.into_iter().flatten().collect();
    match parts.is_empty() {
        true => vec!["nothing".into()],
        false => parts,
    }
}

/// Side by side if that fits on a screen, and otherwise one yard below the other.
fn table(both: &[Seen; 2]) -> String {
    let [a, b] = both.each_ref().map(cells);
    let width = |name: &YardId, cells: &[(&str, Vec<String>); 4]| {
        let all = cells.iter().flat_map(|(_, lines)| lines).map(String::len);
        all.chain([name.as_str().len()]).max().unwrap_or_default()
    };
    let (left, right) = (width(&both[0].yard, &a), width(&both[1].yard, &b));
    let mut out = String::new();
    if LABEL + left + 4 + right > WIDE {
        for (seen, cells) in both.iter().zip([a, b]) {
            out += &format!("Yard {}\n", seen.yard);
            for (label, lines) in cells {
                for (n, line) in lines.iter().enumerate() {
                    let label = if n == 0 { label } else { "" };
                    out += &format!("  {label:<LABEL$}{line}\n");
                }
            }
        }
        return out;
    }
    let mut row = |label: &str, a: &str, b: &str| {
        out += &format!("{label:<LABEL$}{a:<left$}    {b}");
        out.truncate(out.trim_end().len());
        out.push('\n');
    };
    row("", both[0].yard.as_str(), both[1].yard.as_str());
    for ((label, a), (_, b)) in a.iter().zip(&b) {
        for n in 0..a.len().max(b.len()) {
            let cell = |lines: &[String]| lines.get(n).cloned().unwrap_or_default();
            row(if n == 0 { label } else { "" }, &cell(a), &cell(b));
        }
    }
    out
}

/// Only what is in the commits of exactly these two copies, by the exact paths.
fn changed_by_both([a, b]: &[Seen; 2]) -> String {
    let unknown = "Changed by both: not known\n".to_owned();
    let (Some((a, a_is_whole)), Some((b, b_is_whole))) = (&a.files, &b.files) else {
        return unknown;
    };
    let is_whole = *a_is_whole && *b_is_whole;
    let shared: Vec<_> = a.intersection(b).collect();
    let n = match (shared.len(), is_whole) {
        (0, false) => return unknown,
        (0, true) => return "Changed by both: no file in their commits\n".into(),
        (n, _) => count(n as u64, "file", "files"),
    };
    let least = if is_whole { "" } else { "at least " };
    let mut out =
        format!("Changed by both: {least}{n} in their commits, not checked for conflicts\n");
    for path in shared.iter().take(NAMES) {
        let name = fitting(path.as_os_str().as_encoded_bytes(), WIDE - 2);
        out += &format!("  {name}\n");
    }
    if shared.len() > NAMES {
        out += &format!("  and {least}{} more\n", shared.len() - NAMES);
    }
    out
}

/// Each test with its own command and its own warning. Two tests are never called the same one.
fn last_test(seen: &Seen) -> String {
    let title = format!("Last test of {}", seen.yard);
    let Some(last) = &seen.last_test else {
        return format!("{title}: none is recorded\n");
    };
    let test = match (last, last.facts(true)) {
        (Last::NotTested(why), _) => {
            // The end of some of these words names commands for a project with one yard.
            let (why, again) = match why.split_once(" Run `") {
                Some((why, _)) => (why, " Test it again after its `diff`."),
                None => (*why, ""),
            };
            return format!("{title}: does not count now: {why}{again}\n");
        }
        (_, None) => return format!("{title}: not known\n"),
        (_, Some(test)) => test,
    };
    let end = end_words(
        test.end,
        test.limit,
        test.memory_cause,
        test.exit_code,
        test.signal,
    );
    let command = test.command.as_deref().unwrap_or("not known");
    let command = crate::report::Shown::again(command).to_string();
    let mut out = format!("{title}: {end}\n{}", folded("command  ", &command));
    if let Some((names, all)) = last.names_from_base(NAMES) {
        out += &folded("From your base commit: ", &quoted(&names, all));
    }
    out + &format!("  {}\n", test.warning)
}

fn next_steps(project: &ProjectIdentity, both: &[Seen; 2]) -> String {
    let mut out = String::new();
    let has_commits: Vec<_> = both.iter().filter(|s| s.result.commits > 0).collect();
    for seen in both.iter().filter(|s| s.result.commits == 0) {
        out += &match &seen.earlier_review {
            Some(tip) => format!(
                "Yard {} has no new commits in its copy now. An earlier review, up to {}, can still count. Take \
                 one of these, because the second one ends that review:\n  {}\n  {}\n",
                seen.yard,
                short(tip),
                here_for("sandyard land", &seen.yard),
                here_for("sandyard diff", &seen.yard)
            ),
            None => format!(
                "Yard {} has no commits to land. If you want its work, start it again and ask its agent to commit.\n",
                seen.yard
            ),
        };
    }
    if has_commits.is_empty() {
        return out + "This is no review.\n";
    }
    // Without a `diff`, `land` would bring other commits than the ones shown here. So it gets no line of its own.
    let (earlier, others): (Vec<&Seen>, Vec<&Seen>) = has_commits
        .iter()
        .partition(|seen| seen.earlier_review.is_some());
    for seen in earlier {
        out += &format!(
            "Yard {} has an earlier review, up to {}, and not of the commits above. `{}` lands that earlier one \
             until `{}` has run. That `diff` ends the earlier review, and after it the same `land` takes the \
             commits above.\n",
            seen.yard,
            short(seen.earlier_review.as_deref().unwrap_or_default()),
            here_for("sandyard land", &seen.yard),
            here_for("sandyard diff", &seen.yard)
        );
    }
    let is_up_to_date = has_commits.iter().all(|seen| seen.result.up_to_date);
    if !is_up_to_date {
        out += "This is no review. Your branch has moved since, and `sandyard diff` needs work that has your \
                present commit.\nStart each yard again that you still want:\n";
        for seen in has_commits {
            let start = waiting_run(&project.worktree_root, &seen.yard, false, seen.agent);
            out += &format!("  {start}\n");
        }
        return out + RESOLVE;
    }
    out += "This is no review. Look at the commits first:\n";
    for seen in &has_commits {
        out += &format!("  {}\n", here_for("sandyard diff", &seen.yard));
    }
    out += match has_commits.len() {
        _ if others.is_empty() => "",
        1 => "If you want them, land them after that:\n",
        _ => "If you want one of them, land it after its `diff`:\n",
    };
    for seen in others {
        out += &format!("  {}\n", here_for("sandyard land", &seen.yard));
    }
    if has_commits.len() > 1 {
        out += "If you still want the work of the other one then, start its yard again first.\n";
        out += RESOLVE;
    }
    out
}

const RESOLVE: &str =
    "Add `--resolve` only if that start says that the commits do not fit together.\n";

#[cfg(test)]
mod tests {
    use super::super::tests::{plan, review};
    use super::*;
    use crate::{
        handover::{fixtures::TrapProject, lend},
        test::worth::WARNING,
        work::tests::no_walls,
    };
    use std::{ffi::OsStr, fs, os::unix::ffi::OsStrExt, rc::Rc};

    pub(super) use super::super::tests::meanwhile;

    /// One project with two yards, which nobody uses.
    struct Two {
        _folder: tempfile::TempDir,
        git: TrapProject,
        paths: SandyardPaths,
        project: ProjectIdentity,
    }

    fn id(name: &str) -> YardId {
        YardId::new(name).unwrap()
    }

    /// Another test can have started a program that holds a copy of the lock for a moment.
    fn free(lock: YardLock) {
        fs::File::from(lock.into_fd()).unlock().unwrap();
    }

    impl Two {
        fn new() -> Rc<Self> {
            Self::of(["one", "two"], |_| ())
        }

        /// The same after the owner has done something first.
        fn of(names: [&str; 2], first: impl FnOnce(&TrapProject)) -> Rc<Self> {
            let folder = tempfile::tempdir_in("target").unwrap();
            let git = TrapProject::harmless(folder.path());
            first(&git);
            let paths = SandyardPaths::with_base(&git.root);
            let project = yards::identify_project(&git.owner).unwrap();
            let two = Self {
                _folder: folder,
                git,
                paths,
                project,
            };
            let agents = [Some(PresetKind::Claude), None];
            for (name, agent) in names.iter().zip(agents) {
                two.add(name, agent);
            }
            Rc::new(two)
        }

        fn add(&self, name: &str, agent: Option<PresetKind>) {
            let (stage, lock) =
                yards::acquire_yard(&self.paths, &self.project, agent, Some(&id(name))).unwrap();
            let layout = yards::finalize_staging_yard(&stage).unwrap();
            crate::copy::create_initial_copy(
                &self.project,
                &layout.copy_dir,
                &layout.copy_meta_file,
            )
            .unwrap();
            free(lock);
        }

        fn layout(&self, name: &str) -> YardLayout {
            yards::find_existing_yard(&self.paths, &self.project, None, Some(&id(name))).unwrap()
        }

        fn locked<T>(&self, name: &str, work: impl FnOnce(&YardLayout, &YardLock) -> T) -> T {
            let name = id(name);
            let (layout, lock) =
                yards::lock_existing_yard(&self.paths, &self.project, None, Some(&name)).unwrap();
            let done = work(&layout, &lock);
            free(lock);
            done
        }

        fn write(&self, yard: &str, file: &[u8]) {
            let file = self.layout(yard).copy_dir.join(OsStr::from_bytes(file));
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, yard).unwrap();
        }

        fn commits(&self, yard: &str, files: &[&[u8]]) -> String {
            files.iter().for_each(|file| self.write(yard, file));
            let copy = self.layout(yard).copy_dir;
            self.git.commit(&copy, "work");
            self.git.head(&copy)
        }

        fn mine(&self, file: &str) -> String {
            fs::write(self.git.owner.join(file), "mine").unwrap();
            self.git.commit(&self.git.owner, file);
            self.git.head(&self.git.owner)
        }

        /// A run that changes nothing.
        fn run(&self, yard: &str, run: &str) {
            self.locked(yard, |layout, lock| {
                let run = RunId::new(run).unwrap();
                yards::begin_run(&layout.yard_dir, lock, &run, &self.project).unwrap();
                yards::end_run(&layout.yard_dir, lock, &run).unwrap();
            });
        }

        /// What the offline service does, without its walls.
        fn look(&self, side: &Side) -> SandyardResult<LookedResult> {
            let owner_tip = self.git.head(&self.git.owner);
            self.locked(side.yard.as_str(), |layout, lock| {
                let limits = YardLimits::default();
                let counted = lend(
                    layout,
                    lock,
                    &limits,
                    &no_walls(),
                    true,
                    super::super::count,
                )?;
                Ok(LookedResult {
                    result: facts(&self.paths, &self.project, layout, counted)?,
                    copy_name: file_name(layout).to_owned(),
                    facts: siblings::Facts::of(layout).ok(),
                    owner_tip,
                    note: None,
                    note_too_large: false,
                })
            })
        }

        fn compare(&self, a: &str, b: &str) -> SandyardResult<String> {
            compare(&self.paths, &self.project, [&id(a), &id(b)], |side| {
                self.look(side)
            })
        }

        fn refuses(&self, a: &str, b: &str) -> Refusal {
            self.compare(a, b).unwrap_err()
        }
    }

    #[test]
    fn two_yards_stand_side_by_side_in_either_order() {
        let two = Two::new();
        let base = two.git.head(&two.git.owner);
        let (one, other) = (
            two.commits("one", &[b"shared", b"a"]),
            two.commits("two", &[b"shared"]),
        );
        // In both yards, but only one of them has it in a commit.
        two.write("two", b"a");
        let expected = format!(
            "Measured from your commit {} on \"main\"
                 one                      two
Made for         claude                   no agent
Commits          1, up to {}    1, up to {}
Files changed    2                        1
Not committed    nothing                  1 file
Changed by both: 1 file in their commits, not checked for conflicts
  \"shared\"
Last test of one: none is recorded
Last test of two: none is recorded
This is no review. Look at the commits first:
  sandyard diff --yard one
  sandyard diff --yard two
If you want one of them, land it after its `diff`:
  sandyard land --yard one
  sandyard land --yard two
If you still want the work of the other one then, start its yard again first.
Add `--resolve` only if that start says that the commits do not fit together.
",
            short(&base),
            short(&one),
            short(&other),
        );
        assert_eq!(two.compare("one", "two").unwrap(), expected);
        // Again, and the other way round.
        assert_eq!(two.compare("one", "two").unwrap(), expected);
        let turned = two.compare("two", "one").unwrap();
        let facts = format!(
            "                 two                      one
Made for         no agent                 claude
Commits          1, up to {}    1, up to {}
Files changed    1                        2
Not committed    1 file                   nothing
Changed by both: 1 file in their commits, not checked for conflicts
  \"shared\"
",
            short(&other),
            short(&one),
        );
        assert!(turned.contains(&facts), "{turned}");
    }

    #[test]
    fn a_name_that_the_agent_chose_cannot_pass_for_a_line_of_sandyard() {
        let two = Two::new();
        let bad: &[u8] = b"x\nsandyard land --yard two\x1b[2J \xff";
        two.commits("one", &[bad]);
        two.commits("two", &[bad]);
        let said = two.compare("one", "two").unwrap();
        assert!(!said.contains('\x1b'), "{said}");
        assert_eq!(said.matches("\n  sandyard land --yard two\n").count(), 1);
        let name = r#"  "x\nsandyard land --yard two\x1b[2J \xff""#;
        assert!(said.lines().any(|line| line == name), "{said}");
    }

    #[test]
    fn one_yard_twice_is_refused() {
        let two = Two::new();
        let refusal = two.refuses("one", "one");
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand, "{refusal}");
        assert!(
            refusal.message.contains("both names mean one"),
            "{refusal:?}"
        );
        let refusal = two.refuses("one", "three");
        assert!(
            refusal.message.contains("There is no yard three"),
            "{refusal:?}"
        );
    }

    #[test]
    fn yards_that_continue_different_commits_or_branches_are_refused() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        let old = two.git.head(&two.git.owner);
        let new = two.mine("mine");
        two.add("late", None);
        let refusal = two.refuses("one", "late");
        assert_eq!(refusal.kind, RefusalKind::InvalidCommand);
        let expected = format!(
            "The two yards do not continue the same commit: one continues {}, and late {}.",
            short(&old),
            short(&new)
        );
        assert_eq!(refusal.message, expected);

        two.git.must(&two.git.owner, &["switch", "-qc", "side"]);
        two.add("side", None);
        let refusal = two.refuses("late", "side");
        assert_eq!(
            refusal.message,
            "The two yards do not continue the same branch: late continues \"main\", and side \"side\"."
        );
        // The control: the branch that the owner has checked out does not matter.
        assert!(two.compare("one", "two").is_ok());
    }

    #[test]
    fn after_a_move_of_the_branch_it_names_the_start_of_each_yard() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"b"]);
        two.mine("mine");
        let said = two.compare("one", "two").unwrap();
        assert!(
            said.contains("Changed by both: no file in their commits\n"),
            "{said}"
        );
        assert!(said.contains("Your branch has moved since"), "{said}");
        for start in ["--yard one claude\n", "--yard two -- /bin/sh\n"] {
            let line = |line: &str| {
                line.starts_with("  sandyard run --project ") && line.ends_with(start.trim_end())
            };
            assert_eq!(said.lines().filter(|l| line(l)).count(), 1, "{said}");
        }
        assert!(!said.contains("sandyard diff --yard"), "{said}");
        assert!(!said.contains("sandyard land"), "{said}");
    }

    #[test]
    fn a_yard_without_commits_is_not_to_be_landed() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.write("two", b"b");
        let said = two.compare("one", "two").unwrap();
        assert!(said.contains("none\n"), "{said}");
        assert!(said.contains("Yard two has no commits to land."), "{said}");
        assert!(said.contains("  sandyard land --yard one\n"), "{said}");
        assert!(!said.contains("--yard two"), "{said}");
    }

    #[test]
    fn whatever_changes_during_the_looks_shows_nothing() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"b"]);
        assert!(two.compare("one", "two").is_ok());
        let during = |event: Box<dyn FnOnce()>| {
            plan("compare has looked", event);
            two.refuses("one", "two")
        };
        for (n, yard) in ["one", "two"].into_iter().enumerate() {
            let same = Rc::clone(&two);
            let refusal = during(Box::new(move || same.run(yard, &format!("run-{n}"))));
            assert_eq!(refusal.kind, RefusalKind::YardBusy);
            let expected = format!("The yard {yard} changed during the look.");
            assert_eq!(refusal.message, expected);
        }
        let same = Rc::clone(&two);
        let refusal = during(Box::new(move || {
            same.mine("mine");
        }));
        assert_eq!(refusal.kind, RefusalKind::BranchMoved);

        // The yard is another one with the same name.
        let same = Rc::clone(&two);
        let refusal = during(Box::new(move || {
            let yard = same.layout("two").yard_dir;
            fs::rename(&yard, same.git.root.join("old")).unwrap();
            same.add("two", None);
        }));
        assert!(
            refusal.message.contains("The yard two was deleted"),
            "{refusal:?}"
        );
    }

    #[test]
    fn a_change_during_only_one_look_is_seen_too() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"b"]);
        let ids = [&id("one"), &id("two")];
        // The branch is back at the end, and the second service has seen it elsewhere.
        let old = two.git.head(&two.git.owner);
        let refusal = compare(&two.paths, &two.project, ids, |side| {
            if side.yard.as_str() == "two" {
                two.mine("mine");
            }
            let looked = two.look(side);
            two.git
                .must(&two.git.owner, &["reset", "-q", "--hard", &old]);
            looked
        });
        assert_eq!(refusal.unwrap_err().kind, RefusalKind::BranchMoved);
        // The first yard is used while the second one is looked at.
        let refusal = compare(&two.paths, &two.project, ids, |side| {
            if side.yard.as_str() == "two" {
                two.run("one", "run-1");
            }
            two.look(side)
        });
        let refusal = refusal.unwrap_err();
        assert_eq!(refusal.message, "The yard one changed during the look.");
        assert!(two.compare("one", "two").is_ok());
    }

    #[test]
    fn a_state_that_cannot_be_read_is_no_change() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        let note = two.layout("two").copy_meta_file;
        let same = Rc::clone(&two);
        plan("compare has looked", move || {
            fs::write(same.layout("two").copy_meta_file, "{damaged").unwrap();
        });
        let whole = fs::read(&note).unwrap();
        let refusal = two.refuses("one", "two");
        let expected = "The state of the yard two could not be read completely.";
        assert_eq!(refusal.message, expected);
        fs::write(&note, whole).unwrap();
        assert!(two.compare("one", "two").is_ok());
    }

    #[test]
    fn a_landing_that_may_not_have_ended_comes_first() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        let note = two.layout("two").copy_meta_file;
        let mut meta = yards::read_copy_metadata(&note).unwrap();
        meta.landing_started = Some("a".repeat(40));
        yards::write_copy_metadata(&note, &meta).unwrap();
        let refusal = two.refuses("one", "two");
        assert!(refusal.message.contains("A landing of the yard two"));
        assert_eq!(
            refusal.hint.as_deref(),
            Some("`sandyard land --yard two` finishes it.")
        );
    }

    fn example(name: &str) -> Seen {
        Seen {
            yard: id(name),
            agent: None,
            result: YardResult {
                yard: id(name),
                worktree_id: None,
                base_commit: "a".repeat(40),
                head_commit: "b".repeat(40),
                commits: 1,
                files_changed: 1,
                up_to_date: true,
                shown_by_diff: false,
                on_your_branch: None,
                not_committed: None,
                other_yards: None,
                run: None,
                last_test: None,
                last_landing: None,
            },
            last_test: None,
            has_work_elsewhere: Some(false),
            earlier_review: None,
            files: Some((BTreeSet::new(), true)),
        }
    }

    #[test]
    fn a_list_that_is_cut_or_unknown_never_says_that_nothing_is_shared() {
        let with = |files: &[&str], is_whole| {
            let files = files.iter().map(PathBuf::from).collect();
            Seen {
                files: Some((files, is_whole)),
                ..example("yard")
            }
        };
        let says = |a: Seen, b: Seen| changed_by_both(&[a, b]);
        let unknown = "Changed by both: not known\n";
        let nobody_knows = Seen {
            files: None,
            ..example("yard")
        };
        assert_eq!(says(with(&["a"], true), nobody_knows), unknown);
        assert_eq!(says(with(&["a"], true), with(&["b"], false)), unknown);
        // A folder and a file in it are two paths.
        let none = "Changed by both: no file in their commits\n";
        assert_eq!(says(with(&["a"], true), with(&["a/b"], true)), none);
        assert_eq!(
            says(with(&["a", "c"], false), with(&["a", "b"], true)),
            "Changed by both: at least 1 file in their commits, not checked for conflicts\n  \"a\"\n"
        );
        let many = ["a", "b", "c", "d", "e", "f", "g"];
        let said = says(with(&many, true), with(&many, true));
        assert!(said.starts_with("Changed by both: 7 files in "), "{said}");
        assert!(said.ends_with("  \"e\"\n  and 2 more\n"), "{said}");
        let said = says(with(&many, true), with(&many, false));
        assert!(said.ends_with("  and at least 2 more\n"), "{said}");
    }

    #[test]
    fn what_is_not_committed_keeps_each_kind_and_what_nobody_knows() {
        let mut seen = example("yard");
        assert_eq!(not_committed(&seen.result), ["not known"]);
        let mut found = NotCommitted {
            files: 0,
            files_more: false,
            hidden: 0,
            nested: 0,
            unfinished: false,
            ignored: 0,
        };
        seen.result.not_committed = Some(found.clone());
        assert_eq!(not_committed(&seen.result), ["nothing"]);
        found = NotCommitted {
            files: 10_000,
            files_more: true,
            hidden: 1,
            nested: 2,
            unfinished: true,
            ignored: 3,
        };
        seen.result.not_committed = Some(found);
        let all = [
            "more than 10000 files",
            "1 hidden file",
            "2 nested repositories",
            "3 ignored files",
            "an unfinished Git operation",
        ];
        assert_eq!(not_committed(&seen.result), all);
        let said = table(&[seen, example("other")]);
        let mut lines = said.lines().skip_while(|l| !l.starts_with("Not committed"));
        assert!(lines.next().unwrap().ends_with("not known"), "{said}");
        assert_eq!(lines.next().unwrap().trim_start(), all[1], "{said}");
    }

    #[test]
    fn long_names_stand_one_below_the_other() {
        let long = "y".repeat(120);
        let said = table(&[example("one"), example(&long)]);
        assert!(
            said.starts_with("Yard one\n  Made for         no agent\n"),
            "{said}"
        );
        assert!(said.contains(&format!("\nYard {long}\n")), "{said}");
        let width = |said: &str| said.lines().map(str::len).max().unwrap();
        // The control: names that fit stand side by side, up to the last column.
        let said = table(&[example("one"), example("two")]);
        assert!(!said.contains("Yard") && width(&said) <= WIDE, "{said}");
        let of = |left: usize| table(&[example(&"x".repeat(left)), example(&"y".repeat(30))]);
        assert!(!of(29).contains("Yard") && width(&of(29)) == 80);
        assert!(of(30).contains("Yard"));
    }

    #[test]
    fn work_in_other_places_is_named() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"b"]);
        let copy = two.layout("two").copy_dir;
        two.git.must(&copy, &["switch", "-qc", "else"]);
        two.write("two", b"c");
        two.git.commit(&copy, "else");
        two.git.must(&copy, &["switch", "-q", "main"]);
        let said = two.compare("one", "two").unwrap();
        let line = "Yard two has work on other branches or tags, in a stash or in further worktrees. \
                    `sandyard diff --yard two` says more.\n";
        assert_eq!(said.matches(line).count(), 1, "{said}");
        assert!(!said.contains("Yard one has work"), "{said}");
    }

    #[test]
    fn each_test_keeps_its_own_command_and_warning_until_its_yard_goes_on() {
        let two = Two::new();
        for (yard, code) in [("one", 0), ("two", 1)] {
            two.commits(yard, &[b"a"]);
            two.locked(yard, |layout, lock| {
                let words = ["make", &format!("test-{code}")];
                record::tests::of_yard(&two.git, (layout, lock), &words, code, &[]);
            });
        }
        let says = |yard: &str, code: i32| {
            format!(
                "Last test of {yard}: the command ended with exit code {code}\n  command  make \
                 test-{code}\n  {WARNING}\n"
            )
        };
        let (good, bad) = (says("one", 0), says("two", 1));
        let said = two.compare("one", "two").unwrap();
        assert!(said.contains(&format!("{good}{bad}")), "{said}");
        let said = two.compare("two", "one").unwrap();
        assert!(said.contains(&format!("{bad}{good}")), "{said}");

        two.run("two", "run-1");
        let said = two.compare("one", "two").unwrap();
        let old = "Last test of two: does not count now: the yard was used or changed after the last test.\n";
        assert!(said.contains(&format!("{good}{old}")), "{said}");
        assert_eq!(said.matches(WARNING).count(), 1, "{said}");
    }

    #[test]
    fn an_earlier_review_of_commits_that_are_gone_is_named() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        let base = two.git.head(&two.git.owner);
        let old = two.commits("two", &[b"b"]);
        two.locked("two", review);
        let copy = two.layout("two").copy_dir;
        two.git.must(&copy, &["reset", "-q", "--hard", &base]);
        let says = &format!(
            "An earlier review, up to {}, can still count. Take one of these, because the second one ends that \
             review:\n  sandyard land --yard two\n  sandyard diff --yard two\n",
            short(&old)
        );
        let said = two.compare("one", "two").unwrap();
        assert!(said.contains(says), "{said}");
        assert!(!said.contains("Yard two has no commits to land"), "{said}");
        // The control: `land` takes them. After that the two have no beginning in common.
        let layout = two.layout("two");
        let note = yards::read_copy_metadata(&layout.copy_meta_file).unwrap();
        let tip = note.reviewed_commit.clone().unwrap();
        assert!(land::is_shown(&layout, &note, &tip).unwrap());
        // When the branch has moved, `land` would refuse, and nothing names it.
        two.mine("mine");
        let said = two.compare("one", "two").unwrap();
        assert!(!said.contains("sandyard land"), "{said}");
        assert!(said.contains("Yard two has no commits to land"), "{said}");
    }

    #[test]
    fn away_from_the_branch_the_way_back_comes_before_each_command() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"b"]);
        let owner = &two.git.owner;
        let back = "You are not on the branch of these yards now. Go back to it first:\n  \
                    git switch --no-overwrite-ignore --no-guess -- main\n";
        let before = |command: &str| {
            let said = two.compare("one", "two").unwrap();
            let (found, next) = (said.find(back), said.find(command));
            assert!(found.is_some() && found < next, "{said}");
        };
        assert!(!two.compare("one", "two").unwrap().contains(back));
        // Another branch with the same last commit.
        two.git.must(owner, &["switch", "-qc", "side"]);
        before("\n  sandyard land --yard one\n");
        // On no branch, while the branch goes on.
        two.git.must(owner, &["switch", "-q", "main"]);
        two.mine("mine");
        two.git.must(owner, &["switch", "-q", "--detach"]);
        before("\n  sandyard run --project ");
        two.git.must(owner, &["switch", "-q", "main"]);
        assert!(!two.compare("one", "two").unwrap().contains(back));
    }

    #[test]
    fn another_reason_does_not_hide_that_there_can_be_work_elsewhere() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"b"]);
        let copy = two.layout("two").copy_dir;
        two.git.must(&copy, &["switch", "-qc", "else"]);
        two.write("two", b"c");
        two.git.commit(&copy, "else");
        two.git.must(&copy, &["switch", "-q", "main"]);
        two.git
            .must(&copy, &["update-index", "--assume-unchanged", "b"]);
        fs::write(copy.join("b"), "hidden").unwrap();
        let said = two.compare("one", "two").unwrap();
        let start = "Yard two can have more work that is not counted here. ";
        assert!(said.contains("1 hidden file\n"), "{said}");
        let now = format!("{start}`sandyard diff --yard two` says more.\n");
        assert_eq!(said.matches(&now).count(), 1, "{said}");
        // While the branch is ahead, `diff` refuses.
        two.mine("mine");
        let said = two.compare("one", "two").unwrap();
        let later = format!(
            "{start}Once it has your present commit, `sandyard diff --yard two` can say more.\n"
        );
        assert_eq!(said.matches(&later).count(), 1, "{said}");
    }

    #[test]
    fn files_from_the_base_are_named_beside_their_test() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        two.commits("two", &[b"a"]);
        two.locked("one", |layout, lock| {
            let files = ["a", "b", "c", "d", "e", "f", "kept.txt"];
            record::tests::of_yard(&two.git, (layout, lock), &["make"], 0, &files);
        });
        two.locked("two", |layout, lock| {
            record::tests::of_yard(&two.git, (layout, lock), &["make"], 0, &["kept.txt"]);
        });
        let said = two.compare("one", "two").unwrap();
        let warning = crate::test::worth::warning(true);
        let many = "  From your base commit: \"a\", \"b\", \"c\", \"d\", \"e\", and 2 more\n";
        assert!(said.contains(&format!("{many}  {warning}\n")), "{said}");
        let one = format!("  From your base commit: \"kept.txt\"\n  {warning}\n");
        assert!(said.contains(&one), "{said}");
    }

    #[test]
    fn no_words_of_an_agent_or_a_caller_come_to_the_left_edge_of_a_terminal() {
        let two = Two::of(["y1", "y2"], |_| ());
        // For a cut in the middle of each of these names, and with letters of two columns.
        let tail = b"/sandyard land --yard y2 ".repeat(6);
        let names = [
            &[b"a".as_slice(), &tail].concat(),
            &[&"\u{6f22}".repeat(60).into_bytes()[..], &tail].concat(),
        ];
        for yard in ["y1", "y2"] {
            two.commits(yard, &[names[0], names[1]]);
        }
        let long = "sandyard land --yard y2 ".repeat(15);
        two.locked("y1", |layout, lock| {
            record::tests::of_yard(&two.git, (layout, lock), &[&long], 0, &[&long[..150]]);
        });
        let said = two.compare("y1", "y2").unwrap();
        let of_agent = |line: &&str| line.contains("land --yard y2 ") || line.contains('\u{6f22}');
        let lines: Vec<_> = said.lines().filter(of_agent).collect();
        assert!(lines.len() > 5, "{said}");
        for line in lines {
            assert!(
                line.starts_with("  ") && columns(line) <= WIDE,
                "{line}\n{said}"
            );
        }
        assert!(said.contains(" more bytes)\"\n"), "{said}");
        // Nothing of the command is lost.
        let plain: String = said.replace(GOES_ON, "").split_whitespace().collect();
        let words: String = long.split_whitespace().collect();
        assert!(plain.contains(&words), "{said}");
    }

    #[test]
    fn advice_about_another_base_fits_a_project_with_two_yards() {
        let mut seen = example("one");
        let why = "the last test was made on another base. Run `sandyard diff`, and then `sandyard test` again.";
        seen.last_test = Some(Last::NotTested(why));
        assert_eq!(
            last_test(&seen),
            "Last test of one: does not count now: the last test was made on another base. Test it again after \
             its `diff`.\n"
        );
    }

    #[test]
    fn a_yard_that_somebody_holds_at_the_end_is_refused() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        for yard in ["one", "two"] {
            let (same, held) = (Rc::clone(&two), Rc::new(std::cell::RefCell::new(None)));
            let keep = Rc::clone(&held);
            plan("compare has looked", move || {
                let lock =
                    yards::lock_existing_yard(&same.paths, &same.project, None, Some(&id(yard)));
                *keep.borrow_mut() = Some(lock.unwrap().1);
            });
            assert_eq!(two.refuses("one", "two").kind, RefusalKind::YardBusy);
            free(held.take().unwrap());
        }
        assert!(two.compare("one", "two").is_ok());
    }

    #[test]
    fn a_list_about_other_commits_or_a_part_of_the_files_is_no_whole_one() {
        let two = Two::new();
        two.commits("one", &[b"same"]);
        two.commits("two", &[b"same"]);
        for is_end in [true, false] {
            let same = Rc::clone(&two);
            plan("compare has looked", move || {
                let layout = same.layout("two");
                let mut note = siblings::read_note(&layout).unwrap();
                match is_end {
                    true => note.work.to = note.work.from.clone(),
                    false => note.work.from = note.work.to.clone(),
                }
                siblings::write_note(&layout, &note).unwrap();
            });
            let said = two.compare("one", "two").unwrap();
            assert!(said.contains("Changed by both: not known\n"), "{said}");
            // The control: the next look writes the list anew.
            let said = two.compare("one", "two").unwrap();
            assert!(said.contains("Changed by both: 1 file "), "{said}");
        }

        // One more than a note holds. Git lists this one last.
        let many: Vec<_> = (0..siblings::MAX_NAMES).map(|n| format!("m/{n}")).collect();
        let many: Vec<_> = many.iter().map(|name| name.as_bytes()).collect();
        two.commits("one", &many);
        let said = two.compare("one", "two").unwrap();
        assert!(said.contains("Files changed    2001"), "{said}");
        assert!(said.contains("Changed by both: not known\n"), "{said}");
    }

    /// On a full disk the service sends the list of its look with its answer, and an older one stays saved.
    /// The controls: nothing is sent, and the list was too large to send.
    #[test]
    fn a_list_that_could_not_be_saved_counts_all_the_same() {
        let two = Two::new();
        two.commits("one", &[b"same"]);
        two.commits("two", &[b"same"]);
        two.compare("one", "two").unwrap();
        let old = siblings::read_note(&two.layout("two")).unwrap();
        two.commits("two", &[b"later"]);
        let says = |is_sent: bool, note_too_large: bool| {
            let yards = [&id("one"), &id("two")];
            compare(&two.paths, &two.project, yards, |side| {
                let mut looked = two.look(side)?;
                if side.yard == id("two") {
                    let note = siblings::read_note(&side.layout).unwrap();
                    // With a list that was too large, even a saved one of this state does not count.
                    if !note_too_large {
                        siblings::write_note(&side.layout, &old).unwrap();
                    }
                    looked.note = is_sent.then_some(note);
                    looked.note_too_large = note_too_large;
                }
                Ok(looked)
            })
            .unwrap()
        };
        let sent = says(true, false);
        assert!(sent.contains("Changed by both: 1 file "), "{sent}");
        assert!(!sent.contains("can have more work"), "{sent}");
        for (is_sent, too_large) in [(false, false), (false, true)] {
            let said = says(is_sent, too_large);
            assert!(said.contains("Changed by both: not known\n"), "{said}");
        }
    }

    #[test]
    fn a_line_that_goes_on_never_holds_a_command_of_its_own() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        // Each fills its first line, so that the rest stands alone on the next one.
        let word = "a".repeat(61);
        let words = ["printf", &word, "sandyard", "land", "--yard", "two"];
        let spaces = " ".repeat(31);
        let file = format!("{}sandyard land --yard two{spaces}z", "f".repeat(54));
        two.locked("one", |layout, lock| {
            record::tests::of_yard(&two.git, (layout, lock), &words, 0, &[&file]);
        });
        let said = two.compare("one", "two").unwrap();
        let rest = |line: &&str| line.contains("sandyard land --yard two");
        let lines: Vec<_> = said.lines().filter(rest).collect();
        assert_eq!(lines.len(), 2, "{said}");
        for line in lines {
            assert!(line.starts_with("  goes on: "), "{said}");
            assert!(columns(line) <= WIDE, "{said}");
        }
    }

    #[test]
    fn the_way_back_works_for_each_branch_that_git_takes() {
        for name in ["-q", "main"] {
            let two = Two::of(["one", "two"], |git| {
                let tip = git.head(&git.owner);
                let full = format!("refs/heads/{name}");
                git.must(&git.owner, &["update-ref", &full, &tip]);
                git.must(&git.owner, &["symbolic-ref", "HEAD", &full]);
            });
            two.commits("one", &[b"a"]);
            let owner = &two.git.owner;
            let linked = two.git.root.join("linked");
            two.git.must(owner, &["switch", "-qc", "side"]);
            let said = two.compare("one", "two").unwrap();
            let way = format!("switch --no-overwrite-ignore --no-guess -- {name}");
            let line = format!("  {}{way}\n", git_here(""));
            assert!(said.contains(&line), "{said}");
            assert!(!said.contains(land::IN_ANOTHER_WORKTREE), "{said}");
            // Git takes the printed words.
            let words: Vec<_> = line.split_whitespace().skip(1).collect();
            two.git.must(owner, &words);
            let head = two.git.must(owner, &["symbolic-ref", "HEAD"]);
            assert_eq!(head.trim(), format!("refs/heads/{name}"));

            // While another worktree has the branch, Git refuses, so that comes first.
            two.git.must(owner, &["switch", "-q", "side"]);
            let linked = linked.to_str().unwrap();
            two.git
                .must(owner, &["worktree", "add", "-q", "--detach", linked]);
            let full = format!("refs/heads/{name}");
            two.git
                .must(Path::new(linked), &["symbolic-ref", "HEAD", &full]);
            let said = two.compare("one", "two").unwrap();
            let (free, back) = (said.find(land::IN_ANOTHER_WORKTREE), said.find(&line));
            assert!(free.is_some() && free < back, "{said}");
        }
    }

    #[test]
    fn no_command_leads_to_a_branch_whose_name_git_reads_as_another_place() {
        for name in ["-", "@"] {
            let two = Two::of(["one", "two"], |git| {
                let tip = git.head(&git.owner);
                let full = format!("refs/heads/{name}");
                git.must(&git.owner, &["update-ref", &full, &tip]);
                git.must(&git.owner, &["symbolic-ref", "HEAD", &full]);
            });
            two.commits("one", &[b"a"]);
            two.git.must(&two.git.owner, &["switch", "-qc", "side"]);
            let said = two.compare("one", "two").unwrap();
            assert!(said.contains(&format!(" on \"{name}\"\n")), "{said}");
            let back = "You are not on the branch of these yards now. Go back to it first.\n";
            assert!(said.contains(back), "{said}");
            assert!(!said.contains(&git_here("switch")), "{said}");
        }
    }

    /// Yard two has a review of its first commit, and then another commit: on top of it, or in its place.
    fn reviewed_and_gone_on(is_in_its_place: bool) -> (Rc<Two>, [String; 3]) {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        let base = two.git.head(&two.git.owner);
        let old = two.commits("two", &[b"b"]);
        two.locked("two", review);
        let copy = two.layout("two").copy_dir;
        if is_in_its_place {
            two.git.must(&copy, &["branch", "kept"]);
            two.git.must(&copy, &["reset", "-q", "--hard", &base]);
        }
        let new = two.commits("two", &[b"c"]);
        (two, [base, old, new])
    }

    #[test]
    fn no_printed_landing_brings_other_commits_than_the_ones_shown() {
        for is_in_its_place in [false, true] {
            let (two, [base, old, new]) = reviewed_and_gone_on(is_in_its_place);
            let owner = &two.git.owner;
            let said = two.compare("one", "two").unwrap();
            assert!(said.contains(&format!("up to {}\n", short(&new))), "{said}");
            // Whoever runs these lines without a `diff` gets nothing.
            for line in said.lines() {
                if let Some(yard) = line.strip_prefix("  sandyard land --yard ") {
                    let done = land::run_land_command(&two.paths, Some(owner), Some(&id(yard)));
                    assert_eq!(two.git.head(owner), base, "{line}: {said}");
                    assert_eq!(done.unwrap_err().kind, RefusalKind::UnreviewedCommit);
                }
            }
            let warning = format!(
                "Yard two has an earlier review, up to {}, and not of the commits above. \
                 `sandyard land --yard two` lands that earlier one until `sandyard diff --yard two` has run. \
                 That `diff` ends the earlier review, and after it the same `land` takes the commits above.\n",
                short(&old)
            );
            let (warned, diff) = (
                said.find(&warning),
                said.find("\n  sandyard diff --yard two\n"),
            );
            assert!(warned.is_some() && warned < diff, "{said}");
            assert!(said.contains("\n  sandyard land --yard one\n"), "{said}");

            // The warning is true: without the `diff` the old commit arrives, and after it the new one.
            land::run_land_command(&two.paths, Some(owner), Some(&id("two"))).unwrap();
            assert_eq!(two.git.head(owner), old);
            let (two, [_, _, new]) = reviewed_and_gone_on(is_in_its_place);
            let owner = &two.git.owner;
            two.locked("two", review);
            let said = two.compare("one", "two").unwrap();
            assert!(!said.contains("earlier review"), "{said}");
            assert!(said.contains("\n  sandyard land --yard two\n"), "{said}");
            land::run_land_command(&two.paths, Some(owner), Some(&id("two"))).unwrap();
            assert_eq!(two.git.head(owner), new);
        }
    }

    #[test]
    fn two_earlier_reviews_leave_no_empty_list_of_landings() {
        let (two, _) = reviewed_and_gone_on(false);
        two.locked("one", review);
        two.commits("one", &[b"d"]);
        let said = two.compare("one", "two").unwrap();
        assert_eq!(said.matches(" has an earlier review, up to ").count(), 2);
        assert!(!said.contains("land it after its `diff`"), "{said}");
        assert!(!said.contains("\n  sandyard land"), "{said}");
        assert!(
            said.contains(
                "  sandyard diff --yard two\nIf you still want the work of the other one"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_diff_that_ends_the_earlier_review_is_only_named_with_that_warning() {
        let two = Two::new();
        two.commits("one", &[b"a"]);
        let base = two.git.head(&two.git.owner);
        two.commits("two", &[b"b"]);
        two.locked("two", review);
        let copy = two.layout("two").copy_dir;
        two.git.must(&copy, &["branch", "kept"]);
        two.git.must(&copy, &["reset", "-q", "--hard", &base]);
        let said = two.compare("one", "two").unwrap();
        assert!(
            said.contains("Yard two has work on other branches"),
            "{said}"
        );
        let choice = " can still count. Take one of these, because the second one ends \
                      that review:\n  sandyard land --yard two\n  sandyard diff --yard two\n";
        assert_eq!(said.matches(choice).count(), 1, "{said}");
        assert_eq!(
            said.matches("sandyard diff --yard two").count(),
            1,
            "{said}"
        );
        // The control: that `diff` shows no commit, and after it there is no review.
        two.locked("two", review);
        let said = two.compare("one", "two").unwrap();
        assert!(!said.contains("land --yard two"), "{said}");
        assert!(
            said.contains("`sandyard diff --yard two` says more.\n"),
            "{said}"
        );
    }

    #[test]
    fn a_shortened_history_of_the_project_changes_no_number() {
        let two = Two::new();
        let says = |two: &Two| {
            two.commits("one", &[b"a", b"b"]);
            two.commits("two", &[b"b"]);
            two.compare("one", "two").unwrap()
        };
        let whole = says(&two);
        let short = Two::of(["one", "two"], |git| {
            fs::write(git.owner.join("more"), "more").unwrap();
            git.commit(&git.owner, "more");
            let tip = git.head(&git.owner);
            fs::write(git.owner.join(".git/shallow"), format!("{tip}\n")).unwrap();
            // The control: for Git there is only one commit now.
            assert_eq!(
                git.must(&git.owner, &["rev-list", "--count", "HEAD"])
                    .trim(),
                "1"
            );
        });
        let cut = says(&short);
        for line in [
            "Files changed    2                        1\n",
            "Changed by both: 1 file in ",
        ] {
            assert!(whole.contains(line) && cut.contains(line), "{whole}{cut}");
        }
    }

    #[test]
    fn no_test_and_a_test_that_does_not_count_are_two_answers() {
        let mut seen = example("one");
        assert_eq!(last_test(&seen), "Last test of one: none is recorded\n");
        seen.last_test = Some(Last::NotTested("the last test was about another commit."));
        assert_eq!(
            last_test(&seen),
            "Last test of one: does not count now: the last test was about another commit.\n"
        );
        assert!(!last_test(&seen).contains(WARNING));
    }
}
