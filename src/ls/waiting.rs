//! A look does not grant a review. Only the existing offline role ever reads Git in a copy.
use super::*;
use crate::folders::anchor;
use crate::report::Shown;
use crate::siblings::{self, Facts, Looked, Mine, Note, Standing, Why};
use crate::types::YardLayout;
use crate::{offline, terminal, yards};
use std::sync::Mutex;

const TOTAL: Duration = Duration::from_secs(20);
// Leave part of the list's time for checking the tips of already counted rows.
const CONFIRM_TIPS: Duration = Duration::from_millis(500);
const TIME: &str = "the list ran out of time";
const UNREADABLE: &str = "could not read the yard or its record";
const NO_PROJECT: &str = "cannot read the project";
const MOVED: &str = "project folder missing. If it moved, run this in the new folder";
const NO_WORKTREE: &str = "linked worktree missing. Check its copy with this preview";
const NO_END: &str = "the last run has no reliable end";
const CHANGED: &str = "the yard changed during the look";
const BRANCH_MOVED: &str = "cannot confirm the target branch stayed at the same commit";
const FAILED: &str = "the offline look failed";
const CUT: &str = "your project has only a part of the history; fetch all of it with `git fetch --unshallow` \
                   and look again";
/// Only after a new look: the work and the branch have merged parts of each other.
const CROSSED: &str = "your branch has only some of its commits, and its agent has to merge your branch before \
                       they can be compared";
const WENT_ON: &str = "a branch in your project moved during the look";
type Answer<T> = Result<T, &'static str>;

#[derive(Default, Serialize)]
struct List {
    with_commits: Vec<Work>,
    uncommitted_only: Vec<Work>,
    not_checked: Vec<Unknown>,
}

#[derive(Serialize)]
struct Unknown {
    yard: YardId,
    ended_at: Option<Timestamp>,
    worktree: Option<String>,
    reason: String,
    next: String,
    #[serde(skip)]
    output: Option<String>,
}

#[derive(Serialize)]
struct Work {
    yard: YardId,
    ended_at: Option<Timestamp>,
    worktree: String,
    branch: String,
    branch_moved: bool,
    commits: usize,
    uncommitted: usize,
    shared: Vec<Overlap>,
    comparison_error: Option<&'static str>,
    next: String,
    #[serde(skip)]
    output: Option<String>,
}

#[derive(Serialize)]
struct Overlap {
    yard: YardId,
    files: Vec<String>,
    more: usize,
    reason: Option<&'static str>,
}

struct Look {
    layout: YardLayout,
    meta: CopyMetadata,
    facts: Facts,
    files: Looked,
    from: String,
    owner_tip: String,
    branch_moved: bool,
    commits: usize,
}

struct Yard {
    id: YardId,
    stop: yards::Stop,
    preset: Option<PresetKind>,
    copies: Vec<CopyRecord>,
    copy_runs: Vec<(Option<RunId>, Option<Timestamp>)>,
    answers: Vec<Answer<Option<Look>>>,
}

impl Yard {
    fn earliest_end(&self) -> Option<Timestamp> {
        self.copy_runs.iter().filter_map(|(_, end)| *end).min()
    }
}

/// Returns the verified run ID and end timestamp belonging to `copy` only when its record names
/// this copy unambiguously, never guessing because there is only one copy.
fn copy_run_info(
    paths: &SandyardPaths,
    yard_id: &YardId,
    history: &yards::History,
    stop: &yards::Stop,
    copies: &[CopyRecord],
    copy: &CopyRecord,
    deadline: Instant,
) -> (Option<RunId>, Option<Timestamp>) {
    let Some(run) = &copy.meta.last_run else {
        return (None, None);
    };
    let matches = copies
        .iter()
        .filter(|c| c.meta.last_run.as_ref() == Some(run))
        .count();
    if matches != 1 {
        return (None, None);
    }
    let last_copy = yards::last_run_copy(history);
    if *run == stop.run {
        if last_copy == Some(copy.name.as_str()) {
            return (Some(run.clone()), Some(stop.ended()));
        }
        return (None, None);
    }
    let copy_worktree = copy
        .name
        .strip_prefix("copy-")
        .and_then(|s| crate::types::WorktreeId::new(s).ok());
    let logged_end = |id: &RunId| {
        if Instant::now() >= deadline {
            return None;
        }
        let log = crate::log::read_run_log(&paths.run_log_path(id)).ok()?;
        if id != run && !log.problems.is_empty() {
            return None;
        }
        let start = match log.events.first()? {
            LogEvent::Start {
                run_id,
                yard,
                worktree_id,
                time,
                ..
            } if run_id == id
                && yard == yard_id
                && (id != run
                    || worktree_id
                        .as_ref()
                        .is_none_or(|w| copy_worktree.as_ref() == Some(w))) =>
            {
                *time
            }
            _ => return None,
        };
        log.events.iter().rev().find_map(|event| match event {
            LogEvent::End { time, reason, .. } => Some((start, *time, *reason)),
            _ => None,
        })
    };
    let refused = |id: &RunId| {
        matches!(
            logged_end(id),
            Some((_, _, crate::types::EndReason::StartRefused))
        )
    };
    if last_copy.is_none_or(|name| name == copy.name) && !refused(&stop.run) {
        return (None, None);
    }
    let Some((start, end_time, _)) = logged_end(run) else {
        return (None, None);
    };
    // The yard keeps just the latest stop. A refusal can have replaced
    // the stop of a run that failed to write this copy's note. Only read
    // full logs when the header leaves such a run in question.
    let check_between = || {
        let logs = anchor(&paths.logs_dir).ok()?;
        for entry in fs::read_dir(pinned(&logs)).ok()? {
            if Instant::now() >= deadline {
                return None;
            }
            let name = entry.ok()?.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_suffix(".jsonl")) else {
                continue;
            };
            let id = RunId::new(id).ok()?;
            if id == stop.run || copies.iter().any(|c| c.meta.last_run.as_ref() == Some(&id)) {
                continue;
            }
            // The first line can list many servers. Read through its
            // newline, up to the same bound as the full log reader.
            let (yard, started, worktree_id, is_test) =
                logged_start(paths, &id, crate::types::DEFAULT_LOG_MAX_BYTES)?;
            if is_test || yard != *yard_id || started < start {
                continue;
            }
            // A run whose start log proves it belonged to a different copy cannot have
            // updated this copy. Older logs without `worktree_id` stay conservative.
            if let (Some(mine), Some(other)) = (copy_worktree.as_ref(), worktree_id.as_ref())
                && other != mine
            {
                continue;
            }
            if !refused(&id) {
                return None;
            }
        }
        Some(())
    };
    if check_between().is_none() {
        return (None, None);
    }
    (Some(run.clone()), Some(end_time))
}

fn shown(path: &Path) -> String {
    Shown::new(path.as_os_str().as_bytes(), 512).as_str().into()
}

fn saved_output(paths: &SandyardPaths, run: &RunId) -> Option<String> {
    let file = paths.run_log_path(run).with_extension("output");
    file.symlink_metadata()
        .is_ok_and(|m| m.is_file())
        .then(|| shown(&file))
}

fn advice(yard: &YardId, copy: Option<&CopyRecord>, reason: &'static str) -> (String, String) {
    let Some(copy) = copy else {
        return (reason.into(), "sandyard ls".into());
    };
    let place = &copy.meta.place;
    let step = |path: &Path, command| {
        crate::printed::in_project_path(path, || crate::printed::here_for(command, yard))
    };
    let missing = |path: &Path| {
        path.symlink_metadata()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    };
    if matches!(reason, NO_PROJECT | NO_END) && missing(&place.worktree) {
        if missing(&place.common_dir) {
            return (MOVED.into(), "sandyard diff".into());
        }
        if place.git_dir != place.common_dir
            && place
                .common_dir
                .symlink_metadata()
                .is_ok_and(|m| m.is_dir())
            && let Some(main) = place.common_dir.parent()
        {
            // A diff in the main worktree would show a different copy.
            return (NO_WORKTREE.into(), step(main, "sandyard delete --dry-run"));
        }
    }
    let next = if reason == NO_END {
        step(&place.worktree, "sandyard result")
    } else {
        crate::printed::waiting_diff(&place.worktree, yard)
    };
    let shown = if reason == CUT {
        let fetch = crate::printed::in_project_path(&place.worktree, || {
            crate::printed::git_here("fetch --unshallow")
        });
        format!(
            "your project has only a part of the history; fetch all of it with `{fetch}` and look \
             again"
        )
    } else {
        reason.into()
    };
    (shown, next)
}

fn unchecked(
    yard: &YardId,
    end: Option<Timestamp>,
    copy: Option<&CopyRecord>,
    reason: &'static str,
) -> Unknown {
    let (reason, next) = advice(yard, copy, reason);
    Unknown {
        yard: yard.clone(),
        ended_at: end,
        worktree: copy.map(|copy| shown(&copy.meta.place.worktree)),
        output: None,
        reason,
        next,
    }
}

/// Only a yard whose directory is absent (`NotFound`) counts as gone. Symlinks, files, and
/// unreadable directories return `false` so they stay in `not_checked`.
fn yard_gone(path: &Path) -> bool {
    matches!(optional_anchor(path), Ok(None))
}

fn stopped(
    paths: &SandyardPaths,
    id: &YardId,
    services: &SandyardResult<HashMap<String, ServiceInfo>>,
    deadline: Instant,
    not_checked: &mut Vec<Unknown>,
) -> Answer<Option<Yard>> {
    let path = paths.yard_dir(id);
    let Some(dir) = optional_anchor(&path).map_err(|_| UNREADABLE)? else {
        return Ok(None);
    };
    private(&dir).map_err(|_| UNREADABLE)?;
    // Ask systemd once for the whole list. A start after that snapshot
    // holds the lock and invalidates the facts before it can change the copy.
    let history = yards::history(&dir).map_err(|_| UNREADABLE)?;
    let services = services
        .as_ref()
        .map_err(|_| "cannot check the running services")?;
    // The list is from before the first yard, and this one may have ended since. As `ls`, ask
    // systemd again. Without its answer nobody knows, and the yard is not checked.
    if let Some(unit) = history.last_run().map(unit_name_for_run)
        && services.get(&unit).is_some_and(ServiceInfo::is_active)
    {
        match query_one_service(&unit) {
            Ok(Some(now)) if now.is_active() => return Ok(None),
            Ok(_) => (),
            Err(_) => return Err("cannot check the running services"),
        }
    }
    let in_use = match yards::is_in_use(&path) {
        Ok(in_use) => in_use,
        Err(_) if yard_gone(&path) => return Ok(None),
        Err(_) => return Err(UNREADABLE),
    };
    if in_use {
        if Instant::now() < deadline
            && match crate::supervisor::running(&path) {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(_) if yard_gone(&path) => return Ok(None),
                Err(_) => return Err(UNREADABLE),
            }
        {
            return Ok(None);
        }
        if yard_gone(&path) {
            return Ok(None);
        }
        return Err("the yard is busy");
    }
    let record = history.record.as_ref().ok_or("no recorded end of a run")?;
    if record.running.is_some() || history.uncertain.is_some() {
        // The start can still name the copy to inspect. Never infer counts or an end.
        let copies = read_copies(&dir, &path);
        let copy = copy_of_run(&copies.records, &history, None);
        not_checked.push(unchecked(id, None, copy, NO_END));
        return Ok(None);
    }
    let stop = record.stopped.clone().ok_or("no recorded end of a run")?;
    let info = read_identity(&dir)
        .map_err(|_| UNREADABLE)?
        .ok_or(UNREADABLE)?;
    let copies = read_copies(&dir, &path);
    if !copies.is_whole
        || copies.records.is_empty()
        || record
            .copies
            .iter()
            .any(|name| !copies.records.iter().any(|c| &c.name == name))
    {
        return Err("the list of copies is incomplete");
    }
    let copy_runs = copies
        .records
        .iter()
        .map(|copy| copy_run_info(paths, id, &history, &stop, &copies.records, copy, deadline))
        .collect();
    let answers = copies.records.iter().map(|_| Err(TIME)).collect();
    Ok(Some(Yard {
        id: id.clone(),
        stop,
        preset: info.preset,
        copies: copies.records,
        copy_runs,
        answers,
    }))
}

fn current(layout: &YardLayout, facts: &Facts, stop: &yards::Stop) -> Answer<()> {
    let dir = anchor(&layout.yard_dir).map_err(|_| UNREADABLE)?;
    let history = yards::history(&dir).map_err(|_| UNREADABLE)?;
    if history.record.as_ref().and_then(|r| r.stopped.as_ref()) != Some(stop)
        || history.last_run() != Some(&stop.run)
        || Facts::of(layout).as_ref().ok() != Some(facts)
        || yards::is_in_use(&layout.yard_dir).map_err(|_| UNREADABLE)?
    {
        return Err(CHANGED);
    }
    Ok(())
}

fn look(
    paths: &SandyardPaths,
    yard: &Yard,
    copy: &CopyRecord,
    deadline: Instant,
) -> Answer<Option<Look>> {
    let yard_path = paths.yard_dir(&yard.id);
    if yard_gone(&yard_path) {
        return Ok(None);
    }
    let meta = &copy.meta;
    let path = &meta.place.worktree;
    let project = yards::identify_project_to_use(paths, path).map_err(|_| NO_PROJECT)?;
    let (layout, folder) = match yards::find_open_yard(paths, &project, None, Some(&yard.id)) {
        Ok(found) => found,
        Err(_) if yard_gone(&yard_path) => return Ok(None),
        Err(_) => return Err(UNREADABLE),
    };
    if layout.copy_dir.file_name() != Some(OsStr::new(&copy.name))
        || read_copy_metadata(&layout.copy_meta_file).as_ref().ok() != Some(meta)
        || project.git_common_dir != meta.place.common_dir
    {
        return Err(CHANGED);
    }
    let facts = match Facts::of(&layout) {
        Ok(facts) => facts,
        Err(_) if yard_gone(&yard_path) => return Ok(None),
        Err(_) => return Err(UNREADABLE),
    };
    if let Err(why) = current(&layout, &facts, &yard.stop) {
        return if yard_gone(&yard_path) {
            Ok(None)
        } else {
            Err(why)
        };
    }
    yards::check_same_yard(paths, &yard.id, &folder).map_err(|_| CHANGED)?;
    drop(folder);
    let cached = siblings::read_note(&layout)
        .ok()
        .filter(|note| note.commit_count.is_some() && note.facts == facts);
    let look_again = || {
        offline::waiting(paths, &yard.id, path, deadline - CONFIRM_TIPS).map_err(|e| {
            if e.code == offline::OUT_OF_TIME {
                "the offline look ran out of time"
            } else if e.kind == RefusalKind::YardBusy {
                "the yard is busy"
            } else {
                FAILED
            }
        })
    };
    // The owner can have moved the branch since the last look. If its range is not proven any more, neither is
    // its count nor its list of files.
    let mut is_cut = false;
    if let Some(note) = cached {
        match checked(&layout, meta, &facts, note, deadline)? {
            Ok(look) => return Ok(Some(look)),
            Err(why) => is_cut = why == CUT,
        }
    }
    // In such a history a new look may not find what the yard continues.
    let again = look_again().map_err(|why| if is_cut && why == FAILED { CUT } else { why });
    let found = checked(&layout, meta, &facts, again?, deadline)?;
    found
        .map(Some)
        .map_err(|why| match why == Why::PartlyOnBranch.says() {
            true => CROSSED,
            false => why,
        })
}

/// The outer error is one that no new look changes. An inner error on a
/// cached note asks for one fresh look within the same deadline.
fn checked(
    layout: &YardLayout,
    meta: &CopyMetadata,
    facts: &Facts,
    note: Note,
    deadline: Instant,
) -> Answer<Answer<Look>> {
    let noted = note.commit_count.ok_or("no commit count")?;
    let from = note.work.from.clone();
    let to = note.work.to.clone();
    if !is_oid(&from) || !is_oid(&to) || (noted != 0 && from == to) {
        return Err("inconsistent commit count");
    }
    if noted == 0 && from != to {
        return Ok(Err("inconsistent commit count"));
    }
    let git = Questions {
        received: &layout.review_repo_dir,
        deadline,
        meanwhile: &|_| (),
    };
    let tip = git
        .end_of_owner(meta, &meta.branch)
        .ok_or("cannot read the target branch")?;
    // A note describes the copy. The owner can reset or pull without changing any of its facts. So the
    // count, the files and the next step count together, and only for the branch as it is now.
    let standing = siblings::standing(&meta.place, &note, &tip, deadline);
    let extent = note.extent;
    let mut files = note.looked(facts);
    if let Looked::NotKnown { why, .. } = &files {
        // Git may answer this time. A previously oversized list can also
        // shrink when the owner has taken some or all of the commits.
        if (*why == Why::CannotBeRead && extent == siblings::Extent::Unclear)
            || (*why == Why::CutShort
                && noted > 0
                && matches!(standing, Ok(Standing::Inside | Standing::Partly)))
        {
            return Ok(Err(why.says()));
        }
        return Err(why.says());
    }
    let commits = match standing {
        Ok(Standing::Ahead) => noted,
        Ok(Standing::Inside) => {
            if let Looked::Known(files) = &mut files {
                files.committed.clear();
            }
            0
        }
        Ok(Standing::Partly) => return Ok(Err(Why::PartlyOnBranch.says())),
        Ok(Standing::Gone) => return Ok(Err(Why::CommitGone.says())),
        Err(Why::HistoryCut) => return Ok(Err(CUT)),
        Err(_) => return Ok(Err("cannot count commits missing from the target branch")),
    };
    // With commits, the branch is where they begin, or it has gone on without the agent.
    let branch_moved = tip != if commits > 0 { &*from } else { &*to };
    Ok(Ok(Look {
        layout: layout.clone(),
        meta: meta.clone(),
        facts: facts.clone(),
        files,
        from,
        owner_tip: tip,
        branch_moved,
        commits,
    }))
}

/// Take one yard at a time per worker. The queue lock never covers a look. Entries
/// left in the queue retain their explicit time-limit answer.
fn two_at_a_time<T: Send>(
    jobs: &mut [T],
    open: impl Fn() -> bool + Sync,
    do_one: impl Fn(&mut T) + Sync,
) {
    let queue = Mutex::new(jobs.iter_mut());
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                loop {
                    let job = {
                        let mut next = queue.lock().unwrap();
                        if !open() {
                            break;
                        }
                        next.next()
                    };
                    let Some(job) = job else { break };
                    do_one(job);
                }
            });
        }
    });
}

/// Fails only if a branch has moved since the look, because then the look says nothing about it. Whatever is not
/// compared at the deadline is an error in the row, and never an empty list.
fn overlap(paths: &SandyardPaths, look: &Look, deadline: Instant) -> Answer<Answer<Vec<Overlap>>> {
    let mine = Mine {
        layout: &look.layout,
        lock: None,
        place: &look.meta.place,
        branch: &look.meta.branch,
        from: &look.from,
        files: &look.files,
    };
    let left = deadline.saturating_duration_since(Instant::now());
    let Some(comparison) = siblings::compare_within(paths, &mine, left) else {
        return Ok(Err(TIME));
    };
    match &comparison.tip {
        Ok(tip) if *tip == look.owner_tip => (),
        Err(Why::ChangedDuring) => return Err(WENT_ON),
        _ => return Err(BRANCH_MOVED),
    }
    let others = match comparison.mine.and(comparison.others) {
        Ok(others) => others,
        Err(why) => return Ok(Err(why.says())),
    };
    Ok(Ok(others
        .into_iter()
        .map(|other| {
            // An unknown copy still names files from its last look. Only
            // landings missing from this branch are proven independently.
            let files: BTreeSet<_> = if other.is_known.is_ok() {
                other.shared.all().collect()
            } else {
                other.shared.landed.iter().collect()
            };
            Overlap {
                yard: other.yard,
                files: files.iter().take(20).map(|p| shown(p)).collect(),
                more: files.len().saturating_sub(20),
                reason: other.is_known.err().map(Why::says),
            }
        })
        .collect()))
}

/// A different checkout can have exactly the target tip. Even a resolving
/// start needs the worktree back on the copy's branch before it can run.
fn restart(
    paths: &SandyardPaths,
    meta: &CopyMetadata,
    yard: &Yard,
    resolve: bool,
    deadline: Instant,
) -> String {
    let path = &meta.place.worktree;
    let run = crate::printed::waiting_run(path, &yard.id, resolve, yard.preset);
    let git = Questions {
        received: &paths.review_repo_dir(&yard.id),
        deadline,
        meanwhile: &|_| (),
    };
    let head = SafeGit::owner(&meta.place).args(["symbolic-ref", "-q", "HEAD"]);
    if git.reply(head).is_some_and(|answer| {
        answer.status_code == 0
            && answer.stdout.trim_ascii_end() == format!("refs/heads/{}", meta.branch).as_bytes()
    }) {
        return run;
    }
    let branch = crate::escape::shell_word(&meta.branch);
    let switch = crate::printed::in_project_path(path, || {
        crate::printed::git_here(&format!("switch --no-guess -- {branch}"))
    });
    format!("{switch} && {run}")
}

fn work(
    paths: &SandyardPaths,
    yard: &Yard,
    copy_run: &(Option<RunId>, Option<Timestamp>),
    look: &Look,
    deadline: Instant,
) -> Answer<Option<Work>> {
    let Looked::Known(files) = &look.files else {
        return Err(UNREADABLE);
    };
    let uncommitted = files.uncommitted.len();
    let branch_moved = look.branch_moved;
    current(&look.layout, &look.facts, &yard.stop)?;
    let confirm_tip = || {
        // Other looks might have taken seconds since the count above.
        let git = Questions {
            received: &look.layout.review_repo_dir,
            deadline,
            meanwhile: &|_| (),
        };
        if git.end_of_owner(&look.meta, &look.meta.branch).as_ref() != Some(&look.owner_tip) {
            return Err(BRANCH_MOVED);
        }
        Ok(())
    };
    if look.commits == 0 && uncommitted == 0 {
        confirm_tip()?;
        return Ok(None);
    }
    let overlap = overlap(paths, look, deadline - CONFIRM_TIPS)?;
    let comparison_error = overlap.as_ref().err().copied();
    if comparison_error == Some(TIME) {
        // No comparison returned a tip to check against the one we counted.
        confirm_tip()?;
    }
    current(&look.layout, &look.facts, &yard.stop)?;
    let path = &look.meta.place.worktree;
    let next = if look.commits > 0 && !branch_moved {
        crate::printed::waiting_diff(path, &yard.id)
    } else {
        restart(paths, &look.meta, yard, branch_moved, deadline)
    };
    Ok(Some(Work {
        yard: yard.id.clone(),
        ended_at: copy_run.1,
        worktree: shown(path),
        branch: Shown::new(look.meta.branch.as_bytes(), 512).as_str().into(),
        branch_moved,
        commits: look.commits,
        uncommitted,
        shared: overlap.unwrap_or_default(),
        comparison_error,
        next,
        output: copy_run.0.as_ref().and_then(|run| saved_output(paths, run)),
    }))
}

fn tmp_entry_reason(root: &File, name: &str) -> Option<&'static str> {
    let dir = match child(root, Path::new(name)) {
        Ok(dir) => dir,
        Err(e) if e.kind() == ErrorKind::NotFound => return None,
        Err(_) => return Some(UNREADABLE),
    };
    if private(&dir).is_err() {
        return Some(UNREADABLE);
    }
    match unnamed(&dir) {
        Ok(Unnamed::FirstStart | Unnamed::Removal) => None,
        Ok(Unnamed::Rest) => match optional(&dir, crate::yards::ENTERED) {
            Ok(Some(_)) => Some(INTERRUPTED_MAY_HAVE_RUN),
            Ok(None) => Some(INTERRUPTED_BEFORE_OR_DELETE),
            Err(_) => Some(UNREADABLE),
        },
        Err(_) => Some(UNREADABLE),
    }
}

fn collect(paths: &SandyardPaths) -> SandyardResult<List> {
    let deadline = Instant::now() + TOTAL;
    let paths = &resolved(paths)?;
    let _ = offline::cleanup_waiting(paths);
    let mut list = List::default();
    let Some(root) = optional_anchor(&paths.yards_dir)? else {
        return Ok(list);
    };
    private(&root).map_err(at(&paths.yards_dir))?;
    let services = query_all_services();
    let mut yards = Vec::new();
    let all = names(&root)?;
    for name in &all {
        if let Some(id) = name.strip_prefix(".tmp-") {
            if !all.iter().any(|n| n == id)
                && let Ok(yard) = YardId::new(id)
                && let Some(reason) = tmp_entry_reason(&root, name)
            {
                list.not_checked.push(unchecked(&yard, None, None, reason));
            }
            continue;
        }
        let Ok(id) = YardId::new(name) else { continue };
        let found = if Instant::now() >= deadline {
            Err(TIME)
        } else {
            stopped(paths, &id, &services, deadline, &mut list.not_checked)
        };
        match found {
            Ok(Some(yard)) => yards.push(yard),
            Ok(None) => (),
            Err(reason) => list.not_checked.push(unchecked(&id, None, None, reason)),
        }
    }
    yards.sort_by_key(|y| {
        let end = y.earliest_end();
        (end.is_none(), end, y.id.as_str().to_owned())
    });
    two_at_a_time(
        &mut yards,
        || {
            #[cfg(debug_assertions)]
            if super::WAITING_STEP.get().is_some_and(|step| !step("next")) {
                return false;
            }
            Instant::now() < deadline && terminal::asked_to_end().is_ok()
        },
        |yard| {
            for (i, copy) in yard.copies.iter().enumerate() {
                if Instant::now() >= deadline || terminal::asked_to_end().is_err() {
                    break;
                }
                let result = look(paths, yard, copy, deadline);
                yard.answers[i] = result;
            }
        },
    );
    // Compare only after both workers have had a chance to leave their notes.
    finish_yards(paths, &yards, deadline, &mut list)?;
    list.with_commits.sort_by_key(|r| {
        (
            r.ended_at.is_none(),
            r.ended_at,
            r.yard.as_str().to_owned(),
            r.worktree.clone(),
        )
    });
    list.uncommitted_only.sort_by_key(|r| {
        (
            r.ended_at.is_none(),
            r.ended_at,
            r.yard.as_str().to_owned(),
            r.worktree.clone(),
        )
    });
    list.not_checked.sort_by_key(|r| {
        (
            r.ended_at.is_none(),
            r.ended_at,
            r.yard.as_str().to_owned(),
            r.worktree.clone(),
        )
    });
    Ok(list)
}

fn finish_yards(
    paths: &SandyardPaths,
    yards: &[Yard],
    deadline: Instant,
    list: &mut List,
) -> SandyardResult<()> {
    for yard in yards {
        terminal::asked_to_end()?;
        let path = paths.yard_dir(&yard.id);
        if yard_gone(&path) {
            continue;
        }
        if yards::is_in_use(&path).unwrap_or(true)
            && Instant::now() < deadline
            && matches!(crate::supervisor::running(&path), Ok(Some(_)))
        {
            continue;
        }
        for ((copy, copy_run), result) in yard.copies.iter().zip(&yard.copy_runs).zip(&yard.answers)
        {
            let outcome = match result {
                Ok(None) => break,
                Ok(Some(seen)) => work(paths, yard, copy_run, seen, deadline),
                Err(reason) => Err(*reason),
            };
            match outcome {
                Ok(Some(row)) if row.commits > 0 => list.with_commits.push(row),
                Ok(Some(row)) => list.uncommitted_only.push(row),
                Ok(None) => (),
                Err(_) if yard_gone(&path) => break,
                Err(reason) => {
                    let mut row = unchecked(&yard.id, copy_run.1, Some(copy), reason);
                    if reason == CROSSED {
                        row.next = restart(paths, &copy.meta, yard, true, deadline);
                    }
                    row.output = copy_run.0.as_ref().and_then(|run| saved_output(paths, run));
                    list.not_checked.push(row);
                }
            }
        }
    }
    Ok(())
}

fn text(list: &List) -> String {
    use std::fmt::Write;
    // In quotes and with each run of spaces cut, as in `diff`, so that no name can pass for a word of ours.
    let quoted = |name: &str| format!("\"{}\"", Shown::again(name));
    let mut out = String::new();
    for (title, group) in [
        ("With commits", &list.with_commits),
        ("Uncommitted work only", &list.uncommitted_only),
    ] {
        if group.is_empty() {
            continue;
        }
        writeln!(out, "{title}").unwrap();
        // After an amend, a rebase or a reset, an old commit of the owner counts like new work.
        if group.iter().any(|row| row.commits > 0) {
            out.push_str(
                "  Your branch does not have these commits now. \
                 Some may be commits that it had before.\n",
            );
        }
        for row in group {
            let ended = row
                .ended_at
                .map_or_else(|| "unknown".to_owned(), |t| t.to_rfc3339());
            write!(
                out,
                "  {}  {}  {} commit{}, {} uncommitted file{}",
                row.yard,
                ended,
                row.commits,
                if row.commits == 1 { "" } else { "s" },
                row.uncommitted,
                if row.uncommitted == 1 { "" } else { "s" }
            )
            .unwrap();
            if row.branch_moved {
                let branch = quoted(&row.branch);
                write!(out, "  branch {branch} moved, bring in its changes").unwrap();
            }
            if row.commits == 0 {
                out.push_str("  commit the work in the yard");
            }
            for other in &row.shared {
                if !other.files.is_empty() {
                    let files: Vec<_> = other.files.iter().map(|name| quoted(name)).collect();
                    write!(out, "  also in {}: {}", other.yard, files.join(", ")).unwrap();
                    if other.more > 0 {
                        write!(out, " and {} more", other.more).unwrap();
                    }
                }
                if let Some(reason) = other.reason {
                    write!(out, "  overlap not checked ({} {reason})", other.yard).unwrap();
                }
            }
            if let Some(reason) = row.comparison_error {
                write!(out, "  overlap not checked ({reason})").unwrap();
            }
            if let Some(path) = &row.output {
                write!(out, "  output {path}").unwrap();
            }
            writeln!(out, "  {}", row.next).unwrap();
        }
    }
    if !list.not_checked.is_empty() {
        out.push_str("Not checked\n");
        for row in &list.not_checked {
            write!(out, "  {}  ", row.yard).unwrap();
            if matches!(row.reason.as_str(), MOVED | NO_WORKTREE)
                && let Some(path) = &row.worktree
            {
                write!(out, "{path}  ").unwrap();
            }
            out.push_str(&row.reason);
            if let Some(path) = &row.output {
                write!(out, "  output {path}").unwrap();
            }
            writeln!(out, "  {}", row.next).unwrap();
        }
    }
    if out.is_empty() {
        out.push_str("Nothing waits.\n");
    }
    out
}

pub(crate) fn run(paths: &SandyardPaths, json: bool) -> SandyardResult<()> {
    let late = terminal::LateEnd::hold();
    let list = collect(paths);
    drop(late);
    terminal::end_if_asked();
    let list = list?;
    let mut out = io::stdout().lock();
    if json {
        return crate::json::write_line(&mut out, &list);
    }
    match out
        .write_all(text(&list).as_bytes())
        .and_then(|()| out.flush())
    {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result.map_err(|e| Refusal::new(RefusalKind::OutputFailed, e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::tests::Case;
    use std::fs;

    /// The look at one yard with a change that nobody else has.
    fn one(case: &Case) -> Look {
        let layout = case.layout.clone();
        let meta = read_copy_metadata(&layout.copy_meta_file).unwrap();
        let tip = case.git.head(&case.git.owner);
        Look {
            facts: Facts::of(&layout).unwrap(),
            files: Looked::Known(siblings::Files {
                committed: BTreeSet::from(["first".into()]),
                uncommitted: BTreeSet::new(),
            }),
            from: tip.clone(),
            owner_tip: tip,
            branch_moved: false,
            commits: 1,
            layout,
            meta,
        }
    }

    #[test]
    fn an_incomplete_look_can_be_retried_without_a_new_run() {
        let case = Case::new();
        let layout = &case.layout;
        fs::write(layout.copy_dir.join("file"), "change").unwrap();
        case.git.commit(&layout.copy_dir, "work");
        crate::handover::lend(
            layout,
            &case.lock,
            &crate::types::YardLimits::default(),
            &crate::work::tests::no_walls(),
            true,
            |_| Ok(()),
        )
        .unwrap();
        let note = siblings::read_note(layout).unwrap();
        let meta = read_copy_metadata(&layout.copy_meta_file).unwrap();
        let check = |extent| {
            let mut saved = note.clone();
            saved.extent = extent;
            checked(layout, &meta, &note.facts, saved, Instant::now() + TOTAL)
        };
        use siblings::Extent;
        assert_eq!(check(Extent::Whole).unwrap().unwrap().commits, 1);
        assert_eq!(
            check(Extent::Elsewhere).err(),
            Some(Why::WorkElsewhere.says())
        );
        assert_eq!(check(Extent::CutShort).err(), Some(Why::CutShort.says()));
        // An inner error asks for one new look. A failed Git read may recover.
        assert_eq!(
            check(Extent::Unclear).unwrap().err(),
            Some(Why::CannotBeRead.says())
        );
        // A previously oversized range can disappear after a manual pull.
        case.git.must(
            &case.git.owner,
            &[
                "pull",
                "-q",
                "--ff-only",
                layout.copy_dir.to_str().unwrap(),
                "main",
            ],
        );
        assert_eq!(
            check(Extent::CutShort).unwrap().err(),
            Some(Why::CutShort.says())
        );
        assert_eq!(check(Extent::Whole).unwrap().unwrap().commits, 0);
    }

    #[test]
    fn a_stale_copy_note_cannot_supply_the_last_runs_time_or_output() {
        use crate::types::EndReason;

        let case = Case::new();
        let layout = &case.layout;
        let yard = &layout.yard_dir;
        let first = RunId::new("first").unwrap();
        let write_log = |run: &RunId,
                         reason,
                         time: Timestamp,
                         yard,
                         worktree_id: Option<&str>,
                         allowed_servers| {
            let mut log = crate::log::open_run_log(&case.paths, run).unwrap();
            crate::log::record_event(
                &mut log,
                LogEvent::Start {
                    time: Timestamp::from_unix_ms(time.unix_ms() - 500),
                    run_id: run.clone(),
                    yard,
                    worktree_id: worktree_id.map(|id| crate::types::WorktreeId::new(id).unwrap()),
                    preset: None,
                    version: "1".into(),
                    allowed_servers,
                    limits: crate::types::YardLimits::default(),
                    shared_cpu_quota_percent: None,
                    rules_checksum: String::new(),
                },
            )
            .unwrap();
            crate::log::record_event(
                &mut log,
                LogEvent::End {
                    time,
                    reason,
                    memory_cause: None,
                    memory_unwritten: None,
                    exit_code: None,
                    nono_audit: crate::types::NonoAuditStatus::Intact,
                },
            )
            .unwrap();
        };
        let record = |run: &RunId, reason, time| {
            write_log(
                run,
                reason,
                time,
                layout.yard_id.clone(),
                Some(case.project.worktree_id.as_str()),
                vec![],
            );
        };
        record(
            &RunId::new("older").unwrap(),
            EndReason::CommandExited,
            Timestamp::from_unix_ms(1_000),
        );
        let end = Timestamp::from_unix_ms(2_000);
        record(&first, EndReason::LogLimitExceeded, end);
        let dir = anchor(yard).unwrap();
        let run = |run: &RunId, project: &crate::types::ProjectIdentity| {
            yards::begin_run(yard, &case.lock, run, project).unwrap();
            if run == &first {
                let name = layout.copy_dir.file_name().unwrap().to_str().unwrap();
                yards::note_copy(yard, &case.lock, name).unwrap();
            }
            yards::end_run(yard, &case.lock, run).unwrap();
            let history = yards::history(&dir).unwrap();
            let stop = history.record.as_ref().unwrap().stopped.as_ref().unwrap();
            let copies = read_copies(&dir, yard).records;
            copy_run_info(
                &case.paths,
                &layout.yard_id,
                &history,
                stop,
                &copies,
                &copies[0],
                Instant::now() + TOTAL,
            )
        };
        assert_eq!(run(&first, &case.project).0, Some(first.clone()));
        // Two successful runs in another worktree B: B's first run becomes unassigned once B's
        // second run replaces stop.run, yet worktree A keeps its verified end time and run ID
        // because B's start log names worktree B's full 64-hex worktree ID.
        let mut other = case.project.clone();
        other.worktree_id = "b".repeat(64);
        let b_one = RunId::new("second-b-1").unwrap();
        write_log(
            &b_one,
            EndReason::CommandExited,
            Timestamp::from_unix_ms(2_500),
            layout.yard_id.clone(),
            Some(other.worktree_id.as_str()),
            vec![],
        );
        assert_eq!(run(&b_one, &other), (Some(first.clone()), Some(end)));
        let b_two = RunId::new("second-b-2").unwrap();
        write_log(
            &b_two,
            EndReason::CommandExited,
            Timestamp::from_unix_ms(2_600),
            layout.yard_id.clone(),
            Some(other.worktree_id.as_str()),
            vec![],
        );
        assert_eq!(run(&b_two, &other), (Some(first.clone()), Some(end)));
        // A `sandyard test` run on worktree A writes a start log marked `"test":true` and never
        // touches worktree A's copy, so it must not withhold A's verified end time and output.
        let test_run = RunId::new("test-on-a").unwrap();
        crate::folders::ensure_private_dir(&case.paths.test_dir(&test_run)).unwrap();
        write_log(
            &test_run,
            EndReason::CommandExited,
            Timestamp::from_unix_ms(2_625),
            layout.yard_id.clone(),
            Some(case.project.worktree_id.as_str()),
            vec![],
        );
        fs::remove_dir_all(case.paths.test_dir(&test_run)).unwrap();
        assert_eq!(run(&b_two, &other), (Some(first.clone()), Some(end)));
        // A shortened worktree ID (63 hex digits, e.g. one digit dropped from A's real ID) must
        // count as unknown and withhold A's end time and output instead of proving another copy.
        let shortened_wt = &case.project.worktree_id[..63];
        let short_run = RunId::new("short-wt").unwrap();
        write_log(
            &short_run,
            EndReason::CommandExited,
            Timestamp::from_unix_ms(2_650),
            layout.yard_id.clone(),
            Some(case.project.worktree_id.as_str()),
            vec![],
        );
        let short_path = case.paths.run_log_path(&short_run);
        let raw_short = fs::read_to_string(&short_path).unwrap().replace(
            &format!("\"worktree_id\":\"{}\"", case.project.worktree_id),
            &format!("\"worktree_id\":\"{shortened_wt}\""),
        );
        assert!(raw_short.contains(shortened_wt), "{raw_short}");
        fs::write(&short_path, raw_short).unwrap();
        assert_eq!(run(&b_two, &other), (None, None));
        fs::remove_file(&short_path).unwrap();
        // An old ambiguous log (no worktree_id) for the same yard after `first` stays
        // conservative and withholds A's end time and output.
        let legacy = RunId::new("legacy-no-wt").unwrap();
        write_log(
            &legacy,
            EndReason::CommandExited,
            Timestamp::from_unix_ms(2_700),
            layout.yard_id.clone(),
            None,
            vec![],
        );
        assert_eq!(run(&b_two, &other), (None, None));
        fs::remove_file(case.paths.run_log_path(&legacy)).unwrap();
        // An unrelated yard's complete start can exceed the short read in plain ls.
        let big = RunId::new("unrelated").unwrap();
        let servers = (0..2_000)
            .map(|i| crate::types::AllowedServer {
                host: format!("s{i:04}.example"),
                port: 443,
            })
            .collect();
        write_log(
            &big,
            EndReason::CommandExited,
            Timestamp::from_unix_ms(3_000),
            YardId::new("other").unwrap(),
            Some(&"c".repeat(64)),
            servers,
        );
        let path = case.paths.run_log_path(&big);
        let bytes = fs::read(&path).unwrap();
        let short = &bytes[..MAX_LOG_HEADER_BYTES as usize];
        assert!(!short.contains(&b'\n'));
        assert!(crate::log::read_run_log(&path).unwrap().problems.is_empty());
        // Neither refusal reached the copy, so the same task still supplied the work.
        for name in ["busy", "switched"] {
            let refused = RunId::new(name).unwrap();
            record(
                &refused,
                EndReason::StartRefused,
                Timestamp::from_unix_ms(3_000),
            );
            assert_eq!(
                run(&refused, &case.project),
                (Some(first.clone()), Some(end))
            );
        }
        // With the line cut short, we cannot even tell whose log it is.
        fs::write(&path, short).unwrap();
        let refused = RunId::new("again").unwrap();
        record(
            &refused,
            EndReason::StartRefused,
            Timestamp::from_unix_ms(3_000),
        );
        assert_eq!(run(&refused, &case.project), (None, None));
        fs::remove_file(&path).unwrap();
        // This start used the original copy but failed to replace its note.
        let ran = RunId::new("ran").unwrap();
        record(
            &ran,
            EndReason::LogLimitExceeded,
            Timestamp::from_unix_ms(4_000),
        );
        assert_eq!(run(&ran, &case.project), (None, None));
        // Each refusal overwrites the yard's stop. Neither can bring back
        // the time or saved output from before the unrecorded work.
        for name in ["refused-again", "also-refused"] {
            let refused = RunId::new(name).unwrap();
            record(
                &refused,
                EndReason::StartRefused,
                Timestamp::from_unix_ms(5_000),
            );
            assert_eq!(run(&refused, &case.project), (None, None));
        }
        // Without a readable end we cannot assume the last start was refused.
        assert_eq!(
            run(&RunId::new("third").unwrap(), &case.project),
            (None, None)
        );
    }

    #[test]
    fn a_busy_copy_keeps_only_its_proven_landing_in_the_overlap() {
        let case = Case::new();
        let mut mine = one(&case);
        let base = mine.owner_tip.clone();
        let owner = &case.git.owner;
        case.git.must(owner, &["switch", "-q", "-c", "side"]);
        case.git.write("landed", "on side");
        case.git.commit(owner, "landed");
        let side = case.git.head(owner);
        let id = YardId::new("peer").unwrap();
        let (stage, lock) =
            yards::acquire_yard(&case.paths, &case.project, None, Some(&id)).unwrap();
        let peer = yards::finalize_staging_yard(&stage).unwrap();
        crate::copy::create_initial_copy(&case.project, &peer.copy_dir, &peer.copy_meta_file)
            .unwrap();
        let draft = peer.copy_dir.join("draft");
        fs::write(&draft, "old").unwrap();
        crate::handover::lend(
            &peer,
            &lock,
            &crate::types::YardLimits::default(),
            &crate::work::tests::no_walls(),
            true,
            |_| Ok(()),
        )
        .unwrap();
        let mut note = siblings::read_note(&peer).unwrap();
        note.landings.push(siblings::Commits {
            from: base,
            to: side,
        });
        siblings::write_note(&peer, &note).unwrap();
        yards::tests::release(lock);
        case.git.must(owner, &["switch", "-q", "main"]);
        mine.files = Looked::Known(siblings::Files {
            committed: BTreeSet::from(["draft".into(), "landed".into()]),
            uncommitted: BTreeSet::new(),
        });
        let row = || {
            let mut rows = overlap(&case.paths, &mine, Instant::now() + TOTAL)
                .unwrap()
                .unwrap();
            assert_eq!(rows.len(), 1);
            rows.pop().unwrap()
        };
        let known = row();
        assert_eq!(known.reason, None);
        assert_eq!(known.files, ["draft", "landed"]);
        let _running = yards::tests::once_free(|| yards::try_lock_yard(&peer.yard_dir));
        fs::remove_file(draft).unwrap();
        let busy = row();
        assert_eq!(busy.reason, Some(Why::RunsNow.says()));
        assert_eq!(busy.files, ["landed"]);
        assert_eq!(busy.more, 0);
    }

    #[test]
    fn a_branch_that_moves_at_the_last_moment_makes_no_row() {
        let case = Case::new();
        let owner = &case.git.owner;
        let look = one(&case);
        let base = look.owner_tip.clone();
        case.git.write("own", "");
        case.git.commit(owner, "own");
        let next = case.git.head(owner);
        let main = owner.join(".git/refs/heads/main");
        let deadline = Instant::now() + TOTAL;
        let compared = |commit: &str| {
            fs::write(&main, format!("{base}\n")).unwrap();
            let (main, commit) = (main.clone(), format!("{commit}\n"));
            let step = move |at: &str| {
                if at == "the end" {
                    fs::write(&main, &commit).unwrap();
                }
            };
            siblings::while_it(step, || overlap(&case.paths, &look, deadline))
        };
        assert!(matches!(compared(&base), Ok(Ok(rows)) if rows.is_empty()));
        assert_eq!(compared(&next).err(), Some(WENT_ON));
    }

    fn stopped_yard(case: &Case) -> Yard {
        let folder = &case.layout.yard_dir;
        let run = RunId::new("first").unwrap();
        yards::begin_run(folder, &case.lock, &run, &case.project).unwrap();
        yards::end_run(folder, &case.lock, &run).unwrap();
        let history = yards::history(&anchor(folder).unwrap()).unwrap();
        Yard {
            id: case.layout.yard_id.clone(),
            stop: history.record.unwrap().stopped.unwrap(),
            preset: None,
            copies: vec![],
            copy_runs: vec![],
            answers: vec![],
        }
    }

    #[test]
    fn a_restart_after_a_switch_first_returns_to_the_copys_branch() {
        let case = Case::new();
        let yard = stopped_yard(&case);
        let mut look = one(&case);
        look.commits = 0;
        look.files = Looked::Known(siblings::Files {
            committed: BTreeSet::new(),
            uncommitted: BTreeSet::from(["draft".into()]),
        });
        yards::tests::release(case.lock);
        let row = || {
            work(
                &case.paths,
                &yard,
                &(None, None),
                &look,
                Instant::now() + TOTAL,
            )
            .unwrap()
            .unwrap()
        };
        let restart = row().next;
        assert!(restart.starts_with("sandyard run --project "));
        let owner = &case.git.owner;
        case.git.must(owner, &["switch", "-q", "-c", "feature"]);
        let switched = row();
        assert_eq!(switched.uncommitted, 1);
        assert!(!switched.branch_moved);
        assert_eq!(switched.branch, "main");
        let project = crate::escape::shell_name(owner.as_os_str().as_bytes());
        assert_eq!(
            format!("`{}`", switched.next),
            format!(
                "`git -C {project} switch --no-overwrite-ignore --no-guess -- main && {restart}`"
            )
        );
        assert_eq!(case.git.head(owner), look.owner_tip);
    }

    #[test]
    fn the_suggested_switch_stops_before_replacing_an_ignored_draft() {
        let case = Case::new();
        let yard = stopped_yard(&case);
        let meta = read_copy_metadata(&case.layout.copy_meta_file).unwrap();
        let git = &case.git;
        let owner = &git.owner;
        git.write("notes.private", "tracked");
        git.must(owner, &["add", "-f", "notes.private"]);
        git.commit(owner, "track the notes on main");
        git.must(owner, &["switch", "-qc", "feature", "HEAD~"]);
        git.write("notes.private", "local draft");
        assert!(git.must(owner, &["status", "--porcelain"]).is_empty());

        let next = restart(&case.paths, &meta, &yard, false, Instant::now() + TOTAL);
        let replay = || {
            std::process::Command::new("/bin/bash")
                .env_clear()
                .env("HOME", git.root.join("home"))
                .env("PATH", "/usr/bin")
                .current_dir(&git.root)
                .arg("-c")
                .arg(format!("sandyard() {{ : >restarted; }}\n{next}"))
                .output()
                .unwrap()
        };
        let result = replay();
        let error = String::from_utf8(result.stderr).unwrap();
        let notes = owner.join("notes.private");
        let restarted = git.root.join("restarted");
        assert_eq!(fs::read(&notes).unwrap(), b"local draft");
        assert!(
            error.contains("would be overwritten") && error.contains("notes.private"),
            "{error}"
        );
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(git.must(owner, &["branch", "--show-current"]), "feature");
        assert!(!restarted.exists());

        fs::rename(&notes, git.root.join("saved")).unwrap();
        let result = replay();
        assert!(result.status.success(), "{result:?}");
        assert!(restarted.exists());
        assert_eq!(git.must(owner, &["branch", "--show-current"]), "main");
        assert_eq!(fs::read(notes).unwrap(), b"tracked");
    }

    #[test]
    fn a_comparison_timeout_cannot_hide_a_branch_move() {
        let case = Case::new();
        let yard = stopped_yard(&case);
        let look = one(&case);
        yards::tests::release(case.lock);
        let row = |until| work(&case.paths, &yard, &(None, None), &look, until);
        let ready = row(Instant::now() + TOTAL).unwrap().unwrap();
        assert_eq!(ready.commits, 1);
        assert_eq!(ready.comparison_error, None);
        let late = row(Instant::now() + CONFIRM_TIPS).unwrap().unwrap();
        assert_eq!(late.commits, 1);
        assert_eq!(late.comparison_error, Some(TIME));
        // The owner goes on while the list looks at other yards. None of
        // the cached copy facts or the yard's stop change in the meantime.
        case.git.write("owner", "new");
        case.git.commit(&case.git.owner, "owner");
        assert_eq!(row(Instant::now() + CONFIRM_TIPS).err(), Some(BRANCH_MOVED));
        assert_eq!(row(Instant::now()).err(), Some(BRANCH_MOVED));
    }

    /// The comparison has only the time that is left, wherever it is when that ends.
    #[test]
    fn a_comparison_that_takes_too_long_is_an_error_in_the_row() {
        let case = Case::new();
        let look = one(&case);
        for slow in ["the beginning", "the end"] {
            let compared = |deadline: Instant| {
                let step = move |at: &str| {
                    if at == slow {
                        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    }
                };
                siblings::while_it(step, || overlap(&case.paths, &look, deadline))
            };
            let end = Instant::now() + Duration::from_secs(2);
            assert!(matches!(compared(end), Ok(Err(TIME))), "{slow}");
        }
        let end = Instant::now() + TOTAL;
        let found = overlap(&case.paths, &look, end);
        assert!(
            matches!(found, Ok(Ok(rows)) if rows.is_empty()),
            "the control"
        );
    }

    /// A name fills the line of a terminal with spaces, and what follows looks like a row of its own.
    #[test]
    fn a_name_of_an_agent_cannot_pass_for_a_row_or_a_command() {
        let row = "yard-b  2026-01-01T00:00:00.000Z  1 commit, 0 uncommitted files  sandyard diff";
        let file = shown(Path::new(&format!("src/a{}\"{row}", " ".repeat(300))));
        let branch = Shown::new(format!("main{}{row}", " ".repeat(300)).as_bytes(), 512);
        let list = List {
            with_commits: vec![Work {
                yard: YardId::new("yard-a").unwrap(),
                ended_at: None,
                worktree: "/p".into(),
                branch: branch.as_str().into(),
                branch_moved: true,
                commits: 1,
                uncommitted: 0,
                shared: vec![Overlap {
                    yard: YardId::new("yard-b").unwrap(),
                    files: vec![file.clone(), "plain name".into()],
                    more: 0,
                    reason: None,
                }],
                comparison_error: None,
                next: "sandyard diff --yard=yard-a".into(),
                output: None,
            }],
            ..List::default()
        };
        let shown = text(&list);
        let line = shown.lines().nth(2).unwrap();
        let cut = "\\…(299 more spaces)";
        let row = row.replace("  ", " \\…(1 more spaces)");
        assert_eq!(
            line,
            format!(
                "  yard-a  unknown  1 commit, 0 uncommitted files  branch \"main {cut}{row}\" moved, \
                 bring in its changes  also in yard-b: \"src/a {cut}\\\"{row}\", \"plain name\"  \
                 sandyard diff --yard=yard-a"
            )
        );
        assert!(!shown.contains("   "), "{shown}");
        // A program gets the exact name.
        let json = serde_json::to_value(&list).unwrap();
        assert_eq!(json["with_commits"][0]["shared"][0]["files"][0], file);
        assert_eq!(json["with_commits"][0]["branch"], branch.as_str());
    }

    /// The list of the services is taken once, before the first yard, as for `ls`. A yard whose service has
    /// ended since is waiting work, not a running yard, and systemd is asked again about it. Without an
    /// answer it is not checked, and it is never left out of both lists. The control: a service that no
    /// list names, and one that is still active.
    #[test]
    fn a_yard_that_ended_after_the_list_of_services_is_still_shown() {
        use crate::ls::tests::LIVE_SERVICE;
        let case = Case::new();
        let yard = &case.layout.yard_dir;
        let copy = case.layout.copy_dir.file_name().unwrap().to_str().unwrap();
        let run = RunId::new("run-1").unwrap();
        yards::begin_run(yard, &case.lock, &run, &case.project).unwrap();
        yards::note_copy(yard, &case.lock, copy).unwrap();
        yards::end_run(yard, &case.lock, &run).unwrap();
        crate::yards::tests::release(case.lock);
        let unit = unit_name_for_run(&run);
        let active = ServiceInfo {
            id: unit.clone(),
            slice: crate::budget::SLICE.to_owned(),
            load_state: "loaded".to_owned(),
            active_state: "active".to_owned(),
            job: String::new(),
            main_pid: 999_999,
            control_group: String::new(),
            started_at: None,
            memory_guaranteed_bytes: None,
            memory_limit_bytes: None,
        };
        let ended = ServiceInfo {
            active_state: "inactive".to_owned(),
            main_pid: 0,
            ..active.clone()
        };
        let look = |services: HashMap<String, ServiceInfo>, now| {
            LIVE_SERVICE.set(now);
            let mut not_checked = Vec::new();
            let deadline = Instant::now() + TOTAL;
            let found = stopped(
                &case.paths,
                &case.layout.yard_id,
                &Ok(services),
                deadline,
                &mut not_checked,
            );
            LIVE_SERVICE.set(None);
            found.map(|yard| yard.is_some())
        };
        let listed = HashMap::from([(unit, active.clone())]);
        assert_eq!(look(HashMap::new(), None), Ok(true), "the control");
        assert_eq!(
            look(listed.clone(), Some(Ok(Some(active)))),
            Ok(false),
            "still running"
        );
        assert_eq!(look(listed.clone(), Some(Ok(Some(ended)))), Ok(true));
        assert_eq!(look(listed.clone(), Some(Ok(None))), Ok(true));
        let silent = Some(Err(crate::folders::refuse("systemd does not answer")));
        assert_eq!(
            look(listed, silent),
            Err("cannot check the running services")
        );
    }

    /// After the clock of the computer has gone back, a run whose start was refused still leaves the end and
    /// the output of the earlier run that noted the copy, as before the clock went back. What a later run that
    /// did not note the copy leaves is said on the page of `ls --waiting`: nothing stored orders the runs.
    #[test]
    fn after_the_clock_went_back_a_refused_start_keeps_the_end_of_the_earlier_run() {
        use crate::types::EndReason;

        let case = Case::new();
        let layout = &case.layout;
        let yard = &layout.yard_dir;
        let dir = anchor(yard).unwrap();
        let copy_name = layout.copy_dir.file_name().unwrap().to_str().unwrap();

        let write_log = |run: &RunId, reason: EndReason, start_ms: u64, end_ms: u64| {
            let mut log = crate::log::open_run_log(&case.paths, run).unwrap();
            crate::log::record_event(
                &mut log,
                LogEvent::Start {
                    time: Timestamp::from_unix_ms(start_ms),
                    run_id: run.clone(),
                    yard: layout.yard_id.clone(),
                    worktree_id: Some(
                        crate::types::WorktreeId::new(&case.project.worktree_id).unwrap(),
                    ),
                    preset: None,
                    version: "1".into(),
                    allowed_servers: Vec::new(),
                    limits: crate::types::YardLimits::default(),
                    shared_cpu_quota_percent: None,
                    rules_checksum: String::new(),
                },
            )
            .unwrap();
            crate::log::record_event(
                &mut log,
                LogEvent::End {
                    time: Timestamp::from_unix_ms(end_ms),
                    reason,
                    memory_cause: None,
                    memory_unwritten: None,
                    exit_code: Some(0),
                    nono_audit: crate::types::NonoAuditStatus::Intact,
                },
            )
            .unwrap();
        };

        let now = Timestamp::now().unix_ms();
        let hour = 3_600_000;
        // Run 1 began an hour from now, by the clock of today: the clock has gone back since. It notes the copy.
        let run_1 = RunId::new("run-1").unwrap();
        write_log(
            &run_1,
            EndReason::CommandExited,
            now + hour,
            now + hour + 1_000,
        );
        yards::begin_run(yard, &case.lock, &run_1, &case.project).unwrap();
        yards::note_copy(yard, &case.lock, copy_name).unwrap();
        yards::end_run(yard, &case.lock, &run_1).unwrap();

        // After the step only a refused start comes, which replaces the stop.
        let run_3 = RunId::new("run-3").unwrap();
        write_log(&run_3, EndReason::StartRefused, now - 10_000, now - 9_000);
        yards::begin_run(yard, &case.lock, &run_3, &case.project).unwrap();
        yards::end_run(yard, &case.lock, &run_3).unwrap();

        let history = yards::history(&dir).unwrap();
        let stop = history.record.as_ref().unwrap().stopped.as_ref().unwrap();
        let copies = read_copies(&dir, yard).records;
        let deadline = Instant::now() + TOTAL;
        let found = copy_run_info(
            &case.paths,
            &layout.yard_id,
            &history,
            stop,
            &copies,
            &copies[0],
            deadline,
        );
        let end = Timestamp::from_unix_ms(now + hour + 1_000);
        assert_eq!(found, (Some(run_1), Some(end)));
    }

    #[test]
    fn waiting_skips_deleted_yards_and_keeps_unreadable_ones() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let case = Case::new();
        let dir = anchor(&case.layout.yard_dir).unwrap();
        let copies = read_copies(&dir, &case.layout.yard_dir);
        drop(dir);
        assert_eq!(copies.records.len(), 1);
        let yard = Yard {
            id: case.layout.yard_id.clone(),
            stop: serde_json::from_str(
                r#"{"run":"run-vanished","ended_unix_ms":1000,"lock_changed":null}"#,
            )
            .unwrap(),
            preset: None,
            copies: copies.records,
            copy_runs: vec![(None, Some(Timestamp::from_unix_ms(1_000)))],
            answers: vec![Err(TIME)],
        };

        // Positive controls: entries that still exist but cannot be read stay UNREADABLE.
        let wrong_mode = case.paths.yards_dir.join("yard-mode");
        fs::create_dir(&wrong_mode).unwrap();
        fs::set_permissions(&wrong_mode, fs::Permissions::from_mode(0o755)).unwrap();
        let no_read = case.paths.yards_dir.join("yard-noread");
        fs::create_dir(&no_read).unwrap();
        fs::set_permissions(&no_read, fs::Permissions::from_mode(0o000)).unwrap();
        let plain_file = case.paths.yards_dir.join("yard-file");
        fs::write(&plain_file, "not a dir").unwrap();
        let link = case.paths.yards_dir.join("yard-link");
        symlink(&wrong_mode, &link).unwrap();
        for name in ["yard-mode", "yard-noread", "yard-file", "yard-link"] {
            let mut not_checked = Vec::new();
            let res = stopped(
                &case.paths,
                &YardId::new(name).unwrap(),
                &Ok(HashMap::new()),
                Instant::now() + TOTAL,
                &mut not_checked,
            );
            assert_eq!(res.err(), Some(UNREADABLE), "{name} must stay unreadable");
            assert!(not_checked.is_empty());
        }
        fs::set_permissions(&no_read, fs::Permissions::from_mode(0o700)).unwrap();

        // Phase 2 positive control: an existing yard whose look fails stays in `not_checked`
        // with a working `sandyard diff` command targeting that existing yard.
        let mut yard_existing = Yard {
            id: yard.id.clone(),
            stop: yard.stop.clone(),
            preset: None,
            copies: read_copies(
                &anchor(&case.layout.yard_dir).unwrap(),
                &case.layout.yard_dir,
            )
            .records,
            copy_runs: vec![(None, Some(Timestamp::from_unix_ms(1_000)))],
            answers: vec![Err(UNREADABLE)],
        };
        let mut list = List::default();
        finish_yards(
            &case.paths,
            std::slice::from_ref(&yard_existing),
            Instant::now() + TOTAL,
            &mut list,
        )
        .unwrap();
        assert_eq!(list.not_checked.len(), 1);
        assert_eq!(list.not_checked[0].yard, yard.id);
        assert_eq!(list.not_checked[0].reason, UNREADABLE);
        assert!(
            list.not_checked[0]
                .next
                .contains("sandyard diff --project ")
                && list.not_checked[0].next.contains("--yard yard-1"),
            "{}",
            list.not_checked[0].next
        );

        // Delete yard-1 concurrently: phase 1 (`stopped`), phase 2 (`look`), and `finish_yards`
        // must all skip it cleanly, leaving nothing in `not_checked` and no broken `diff` command.
        fs::remove_dir_all(&case.layout.yard_dir).unwrap();
        let mut not_checked = Vec::new();
        let phase1 = stopped(
            &case.paths,
            &yard.id,
            &Ok(HashMap::new()),
            Instant::now() + TOTAL,
            &mut not_checked,
        );
        let phase1_err = phase1.as_ref().err().copied();
        assert!(
            matches!(phase1, Ok(None)) && not_checked.is_empty(),
            "deleted yard must be skipped in phase 1, got err={phase1_err:?}"
        );

        let phase2 = look(&case.paths, &yard, &yard.copies[0], Instant::now() + TOTAL);
        assert!(
            matches!(phase2, Ok(None)),
            "deleted yard must be skipped in phase 2 look"
        );
        yard_existing.answers = vec![phase2];
        let mut after_delete = List::default();
        finish_yards(
            &case.paths,
            &[yard_existing],
            Instant::now() + TOTAL,
            &mut after_delete,
        )
        .unwrap();
        assert!(
            after_delete.not_checked.is_empty(),
            "deleted yard must not appear in not_checked with a broken diff command"
        );
    }
}
