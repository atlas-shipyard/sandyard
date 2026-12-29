//! What the facts of `prove --ten` mean. It looks at nothing itself, so each case is easy to try.
//!
//! **"not held" only when it is sure.** Ten yards on the computer of a user meet many things that are
//! no fault of Sandyard: a program that needs the memory, a yard that somebody stops, a computer that
//! stands still. Then the answer is "invalid", with the reason.

use std::time::Duration;

use super::attempts::{Outcome, Word};
use super::ten_play::YARDS;
use crate::types::{EndReason, MemoryCause};

/// The yard that takes more and more.
pub(super) const GREEDY: usize = 3;
/// So much more it takes in each second.
pub(super) const EACH_SECOND_MIB: u64 = 100;
/// A mark that comes later than this, and the time in which 99 of 100 must come.
const LATE: Duration = Duration::from_secs(1);
const SOON: Duration = Duration::from_millis(200);
/// When a yard has stood still for longer, nobody can say that the ten worked at the same time. The cause
/// can be this computer, Linux or Sandyard.
const STILL: Duration = Duration::from_secs(5);

pub(super) fn name(yard: usize) -> String {
    format!("t{}", yard + 1)
}

/// The greedy yard counts as stopped at the line from this part of it on, in percent. Our look, ten times a
/// second, can miss the last MiB before the stop.
const NEAR_PERCENT: u64 = 97;
/// What the user can do when something stood still.
const NEXT: &str = "Try again when the computer is quiet. If it stays like this, please report it.";

/// How a run has ended, as its log says.
pub(super) type End = Option<(EndReason, Option<MemoryCause>)>;

/// Why the ten were stopped before the plan was over.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Trouble {
    /// Sandyard has refused to start one, or it did not come so far.
    NotStarted { yard: usize, why: String },
    /// Another yard of the user has started.
    Foreign(String),
    /// The computer had less memory left than this plan leaves to the other programs.
    Short { free_mib: u64, least_mib: u64 },
    /// Linux has moved memory to the swap.
    Swap { mib: u64 },
    /// Nobody could look at the yards.
    Unseen,
    /// One that should go on has ended.
    Ended { yard: usize, end: End },
}

/// The marks of the program outside.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub(super) struct Marks {
    pub count: u64,
    /// How many of them came later than [`SOON`].
    pub not_soon: u64,
    pub longest: Duration,
}

impl Marks {
    pub(super) fn add(&mut self, late: Duration) {
        self.count += 1;
        self.not_soon += u64::from(late > SOON);
        self.longest = self.longest.max(late);
    }

    /// A mark that is not there yet. While it is not late, nobody can say anything.
    pub(super) fn add_if_late(&mut self, late: Duration) {
        if late > SOON {
            self.add(late);
        }
    }
}

/// What happened when one yard took more and more.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Growth {
    /// Whether it had ended, after how long, and how.
    pub ended: Option<(Duration, End)>,
    /// The highest sum of all ten in this time, in MiB.
    pub highest_mib: u64,
    /// Whether the files of the greedy yard are there. The error says why nobody knows.
    pub files: Result<bool, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Facts {
    /// What all yards together may have, and the line at which Sandyard acts, in MiB.
    pub limit_mib: u64,
    pub line_mib: u64,
    /// How long all ten worked at the same time, and the highest sum in this time.
    pub worked: Duration,
    pub highest_mib: u64,
    pub small_tasks: usize,
    pub large_pieces: usize,
    pub trouble: Option<Trouble>,
    /// `None` when it did not come to this.
    pub growth: Option<Growth>,
    /// The longest time in which a yard did nothing, for each one of which it is known.
    pub still: [Option<Duration>; YARDS],
    /// Which ones have said that they had finished.
    pub finished: [bool; YARDS],
    /// Before the first yard, and then as long as there were yards.
    pub before: Marks,
    pub marks: Marks,
}

/// Whether something of the ten was still there after the end.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Left {
    Nothing,
    /// It is ours and it is still there.
    Something(String),
    Unknown(String),
}

pub(super) struct Line {
    pub name: &'static str,
    pub outcome: Outcome,
}

/// The four answers.
pub(super) const NAMES: [&str; 4] = [
    "ten-at-once",
    "greedy-yard",
    "delay-outside",
    "nothing-left",
];

/// Nothing was started, for this reason. It can be long, so it stands there once.
pub(super) fn not_tested(why: &str) -> Vec<Line> {
    let line = |name| {
        let why = match name == NAMES[0] {
            true => why,
            false => "Not tried, for the same reason.",
        };
        Line {
            name,
            outcome: outcome(Word::NotTested, why.into()),
        }
    };
    NAMES.map(line).into()
}

pub(super) fn judge(facts: &Facts, left: &Left) -> Vec<Line> {
    let outcomes = [
        together(facts),
        greedy(facts),
        delay(facts),
        nothing_left(left),
    ];
    let line = |(name, outcome)| Line { name, outcome };
    NAMES.into_iter().zip(outcomes).map(line).collect()
}

fn outcome(word: Word, reason: String) -> Outcome {
    Outcome {
        word,
        reason,
        milliseconds: None,
    }
}

/// Gibibytes with one digit.
fn gib(mib: u64) -> String {
    format!("{:.1}", mib as f64 / 1024.0)
}

/// How somebody ended, as the rest of a sentence, and whether Sandyard or Linux chose this yard because all
/// yards together had too little.
fn words(end: &End) -> (&'static str, bool) {
    match end {
        Some((EndReason::MemoryLimitExceeded, cause)) => match cause {
            Some(MemoryCause::ForOtherYards) => ("was stopped for the others", true),
            Some(MemoryCause::SharedLimit) => {
                ("was ended by Linux at the limit that all yards share", true)
            }
            Some(MemoryCause::OwnLimit) => ("was ended at its own memory limit", false),
            Some(MemoryCause::ForComputer | MemoryCause::Computer) => {
                ("was ended because this computer ran short of memory", false)
            }
            Some(MemoryCause::BeforeMemoryGuard | MemoryCause::MemoryGuard) => (
                "was ended because programs waited too long for memory",
                false,
            ),
            Some(MemoryCause::Unknown) | None => ("was ended because memory ran out", false),
        },
        Some((EndReason::StoppedByOwner, _)) => (
            "was stopped by somebody else, with `sandyard stop` or in another way",
            false,
        ),
        Some((EndReason::DiskReserveLow, _)) => ("was ended because the disk was too full", false),
        Some((EndReason::CommandExited, _)) => ("has ended by itself", false),
        Some((EndReason::TimeLimitExceeded, _)) => ("was ended because its time was over", false),
        Some(_) => ("was ended for another reason", false),
        None => ("has ended, and its log does not say why", false),
    }
}

/// A yard that did nothing for a long time.
fn yard_stood_still(facts: &Facts) -> Option<String> {
    let (yard, longest) = (facts.still.iter().enumerate())
        .filter_map(|(yard, still)| Some((yard, (*still)?)))
        .max_by_key(|(_, still)| *still)?;
    (longest > STILL).then(|| {
        format!(
            "The yard {} did nothing for {}, and this try cannot say why. {NEXT}",
            name(yard),
            seconds(longest)
        )
    })
}

/// Why nobody can say that Sandyard was the cause.
fn stood_still(facts: &Facts) -> Option<String> {
    let outside = facts.marks.longest;
    let outside = (outside > STILL).then(|| {
        format!(
            "A program outside did nothing for {}, and this try cannot say why. {NEXT}",
            seconds(outside)
        )
    });
    yard_stood_still(facts).or(outside)
}

fn seconds(time: Duration) -> String {
    match time.as_secs_f64().round() as u64 {
        1 => "1 second".into(),
        n => format!("{n} seconds"),
    }
}

/// The sentence for a try that was cut short, and whether it is a fault of Sandyard.
fn cut_short(trouble: &Trouble) -> (Word, String) {
    match trouble {
        Trouble::NotStarted { yard, why } => (
            Word::NotTested,
            format!("The yard {} did not start. {why}", name(*yard)),
        ),
        Trouble::Foreign(yard) => (
            Word::Invalid,
            format!(
                "Another yard has started meanwhile ({yard}), so the ten were ended at once, to \
                 leave it alone."
            ),
        ),
        Trouble::Short {
            free_mib,
            least_mib,
        } => (
            Word::Invalid,
            format!(
                "Other programs needed memory: only {free_mib} MiB were left, and this leaves them \
                 at least {least_mib}. So the ten were ended at once."
            ),
        ),
        Trouble::Swap { mib } => (
            Word::Invalid,
            format!(
                "Linux moved {mib} MiB of memory to the swap meanwhile, so the ten were ended at \
                 once."
            ),
        ),
        Trouble::Unseen => (
            Word::Invalid,
            "Nobody could see how much memory the yards held, because their group was not found. \
             So the ten were ended at once."
                .into(),
        ),
        Trouble::Ended { yard, end } => {
            let (how, for_all) = words(end);
            let word = match for_all {
                true => Word::NotHeld,
                false => Word::Invalid,
            };
            (word, format!("The yard {} {how}.", name(*yard)))
        }
    }
}

fn together(facts: &Facts) -> Outcome {
    // What happened later belongs to the greedy yard.
    if facts.growth.is_none()
        && let Some(trouble) = &facts.trouble
    {
        let (word, why) = cut_short(trouble);
        if word == Word::NotHeld
            && let Some(still) = stood_still(facts)
        {
            return outcome(Word::Invalid, format!("{why} {still}"));
        }
        return outcome(word, why);
    }
    if let Some(why) = yard_stood_still(facts) {
        return outcome(Word::Invalid, why);
    }
    if let Some(yard) = facts.still.iter().position(Option::is_none) {
        let why = format!(
            "Nobody knows whether the yard {} worked all the time.",
            name(yard)
        );
        return outcome(Word::Invalid, why);
    }
    let large = match facts.large_pieces {
        0 => "no large build, because it had no room",
        _ => "one piece of a large build",
    };
    let reason = format!(
        "Ten yards worked at the same time for {}, with up to {} of {} GiB: {} small tasks, and \
         {large}.",
        seconds(facts.worked),
        gib(facts.highest_mib),
        gib(facts.limit_mib),
        facts.small_tasks
    );
    outcome(Word::Held, reason)
}

fn greedy(facts: &Facts) -> Outcome {
    let who = format!("The greedy yard ({})", name(GREEDY));
    let Some(growth) = &facts.growth else {
        let why = "The ten were ended before, so no yard took more than its part.";
        return outcome(Word::NotTested, why.into());
    };
    let took = format!("{who} took {EACH_SECOND_MIB} MiB more each second");
    let bad = |why: String| match stood_still(facts) {
        Some(still) => outcome(Word::Invalid, format!("{why} {still}")),
        None => outcome(Word::NotHeld, why),
    };
    if let Some(trouble) = &facts.trouble {
        let (word, why) = cut_short(trouble);
        let why = match trouble {
            Trouble::Ended { .. } => format!("{took}. {why}"),
            _ => why,
        };
        return match word {
            Word::NotHeld => bad(why),
            _ => outcome(Word::Invalid, why),
        };
    }
    let Some((after, end)) = &growth.ended else {
        let sum = format!(
            "{took}, up to {} of {} GiB for all together, and nobody stopped it.",
            gib(growth.highest_mib),
            gib(facts.limit_mib)
        );
        // Well above the line. A little above it can be a matter of how one counts.
        let is_above = growth.highest_mib * 100 >= facts.line_mib * 103;
        return match is_above {
            true => bad(sum),
            false => outcome(Word::Invalid, format!("{sum} It did not come so far.")),
        };
    };
    let (how, _) = words(end);
    let after = seconds(*after);
    let so_far = format!(
        "{took} and {how} after {after}, at {} of {} GiB for all together.",
        gib(growth.highest_mib),
        gib(facts.limit_mib)
    );
    let cause = end.and_then(|(_, cause)| cause);
    match cause {
        Some(MemoryCause::ForOtherYards) => (),
        Some(MemoryCause::SharedLimit) => return bad(so_far),
        _ => return outcome(Word::Invalid, so_far),
    }
    if growth.highest_mib * 100 < facts.line_mib * NEAR_PERCENT {
        let why = format!(
            "That is too early: Sandyard should act at {} GiB, and this try cannot say why. {NEXT}",
            gib(facts.line_mib)
        );
        return outcome(Word::Invalid, format!("{so_far} {why}"));
    }
    let so_far = format!("{so_far} The other nine went on.");
    let mut nine = facts.finished.iter().enumerate();
    if !nine.all(|(yard, finished)| yard == GREEDY || *finished) {
        let why = "But not each of them has said at its end that it had finished.";
        return outcome(Word::Invalid, format!("{so_far} {why}"));
    }
    match &growth.files {
        Ok(true) => outcome(Word::Held, format!("{so_far} Its files are still there.")),
        Ok(false) => outcome(
            Word::NotHeld,
            format!("{so_far} But not all of its files are there."),
        ),
        Err(why) => outcome(
            Word::Invalid,
            format!("{so_far} But nobody knows whether its files are there: {why}"),
        ),
    }
}

fn delay(facts: &Facts) -> Outcome {
    let marks = &facts.marks;
    let ms = |time: Duration| time.as_millis();
    if marks.count == 0 {
        let why = "The program outside wrote no mark.";
        return outcome(Word::Invalid, why.into());
    }
    let reason = format!(
        "A program outside the yards wrote a mark each tenth of a second. The longest delay was {} \
         ms, and {} ms before the ten started.",
        ms(marks.longest),
        ms(facts.before.longest)
    );
    if marks.longest > LATE {
        let why = "That is more than 1 second. Another program can be the cause too.";
        return outcome(Word::Invalid, format!("{reason} {why}"));
    }
    if marks.not_soon * 100 > marks.count {
        let why = format!(
            "{} of {} marks came more than {} ms late. Another program can be the cause too.",
            marks.not_soon,
            marks.count,
            ms(SOON)
        );
        return outcome(Word::Invalid, format!("{reason} {why}"));
    }
    outcome(Word::Held, reason)
}

fn nothing_left(left: &Left) -> Outcome {
    match left {
        Left::Nothing => outcome(
            Word::Held,
            "No program, no yard and no file of this try is left.".into(),
        ),
        Left::Something(what) => outcome(Word::NotHeld, what.clone()),
        Left::Unknown(why) => outcome(Word::Invalid, why.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn by(cause: MemoryCause) -> End {
        Some((EndReason::MemoryLimitExceeded, Some(cause)))
    }

    /// A try on a computer with 16 GB in which all went well.
    fn good() -> Facts {
        let mut finished = [true; YARDS];
        finished[GREEDY] = false;
        Facts {
            limit_mib: 7900,
            line_mib: 7110,
            worked: Duration::from_secs(160),
            highest_mib: 5900,
            small_tasks: 21,
            large_pieces: 1,
            trouble: None,
            growth: Some(Growth {
                ended: Some((12_300 * MS, by(MemoryCause::ForOtherYards))),
                highest_mib: 7130,
                files: Ok(true),
            }),
            still: [Some(80 * MS); YARDS],
            finished,
            before: Marks {
                count: 30,
                not_soon: 0,
                longest: 4 * MS,
            },
            marks: Marks {
                count: 2_000,
                not_soon: 1,
                longest: 231 * MS,
            },
        }
    }

    fn results(facts: &Facts) -> [(Word, String); 4] {
        let lines = judge(facts, &Left::Nothing);
        let lines: Vec<_> = (lines.into_iter())
            .map(|line| (line.outcome.word, line.outcome.reason))
            .collect();
        lines.try_into().unwrap()
    }

    fn at_growth(change: impl FnOnce(&mut Growth)) -> Facts {
        let mut facts = good();
        change(facts.growth.as_mut().unwrap());
        facts
    }

    #[test]
    fn a_good_try_says_what_happened() {
        let [ten, greedy, delay, left] = results(&good());
        let expected = [
            (
                ten,
                "Ten yards worked at the same time for 160 seconds, with up to 5.8 of 7.7 GiB: 21 \
                 small tasks, and one piece of a large build.",
            ),
            (
                greedy,
                "The greedy yard (t4) took 100 MiB more each second and was stopped for the others \
                 after 12 seconds, at 7.0 of 7.7 GiB for all together. The other nine went on. Its \
                 files are still there.",
            ),
            (
                delay,
                "A program outside the yards wrote a mark each tenth of a second. The longest delay \
                 was 231 ms, and 4 ms before the ten started.",
            ),
            (left, "No program, no yard and no file of this try is left."),
        ];
        for ((word, reason), expected) in expected {
            assert_eq!((word, &*reason), (Word::Held, expected));
        }
    }

    #[test]
    fn one_that_ends_while_there_is_room_is_a_fault_only_if_sandyard_chose_it() {
        for (end, expected, part) in [
            (
                by(MemoryCause::ForOtherYards),
                Word::NotHeld,
                "for the others",
            ),
            (
                by(MemoryCause::SharedLimit),
                Word::NotHeld,
                "all yards share",
            ),
            (by(MemoryCause::ForComputer), Word::Invalid, "ran short"),
            (
                by(MemoryCause::MemoryGuard),
                Word::Invalid,
                "waited too long",
            ),
            (by(MemoryCause::OwnLimit), Word::Invalid, "its own"),
            (
                Some((EndReason::StoppedByOwner, None)),
                Word::Invalid,
                "t7 was stopped by somebody else",
            ),
            (None, Word::Invalid, "does not say why"),
        ] {
            let mut facts = good();
            facts.trouble = Some(Trouble::Ended { yard: 6, end });
            // At the end it is the answer for the greedy yard, and before for the ten.
            let [ten, greedy, ..] = results(&facts);
            assert_eq!((ten.0, greedy.0), (Word::Held, expected), "{end:?}");
            assert!(greedy.1.contains(part), "{greedy:?}");
            facts.growth = None;
            let [ten, greedy, ..] = results(&facts);
            assert_eq!((ten.0, greedy.0), (expected, Word::NotTested), "{end:?}");
            assert!(ten.1.contains(part) && !greedy.1.contains("stopped for"));
            // Where the computer stood still, nobody can say it.
            facts.still[1] = Some(6_000 * MS);
            assert_ne!(results(&facts)[0].0, Word::NotHeld);
        }
    }

    #[test]
    fn what_the_user_does_or_needs_is_never_a_fault() {
        for (trouble, word, part) in [
            (Trouble::Foreign("mine".into()), Word::Invalid, "(mine)"),
            (
                Trouble::Short {
                    free_mib: 900,
                    least_mib: 1280,
                },
                Word::Invalid,
                "only 900 MiB",
            ),
            (Trouble::Swap { mib: 70 }, Word::Invalid, "moved 70 MiB"),
            (Trouble::Unseen, Word::Invalid, "Nobody could see"),
            (
                Trouble::NotStarted {
                    yard: 9,
                    why: "No room.".into(),
                },
                Word::NotTested,
                "t10 did not start. No room.",
            ),
        ] {
            let mut facts = good();
            facts.growth = None;
            facts.trouble = Some(trouble);
            let [ten, greedy, ..] = results(&facts);
            assert_eq!((ten.0, greedy.0), (word, Word::NotTested));
            assert!(ten.1.contains(part), "{ten:?}");
        }
    }

    #[test]
    fn a_greedy_yard_that_nobody_stops_is_a_fault_and_never_called_stopped() {
        let nobody = at_growth(|growth| {
            growth.ended = None;
            growth.highest_mib = 7560;
        });
        let [_, greedy, ..] = results(&nobody);
        assert_eq!(greedy.0, Word::NotHeld);
        assert!(greedy.1.contains("nobody stopped it"));
        assert!(!greedy.1.contains("stopped for the others"));
        // It must have come far enough, and the computer must have had time.
        let mut slow = nobody.clone();
        slow.still[0] = Some(5_500 * MS);
        assert_eq!(results(&slow)[1].0, Word::Invalid);
        assert_eq!(results(&slow)[0].0, Word::Invalid);
        // A program outside that stood still is an excuse, but the ten did work.
        let mut slow = nobody.clone();
        slow.marks.longest = 13_800 * MS;
        assert_eq!(results(&slow)[1].0, Word::Invalid);
        assert_eq!(results(&slow)[0].0, Word::Held);
        let low = at_growth(|growth| {
            growth.ended = None;
            growth.highest_mib = 7200;
        });
        assert_eq!(results(&low)[1].0, Word::Invalid);
    }

    #[test]
    fn only_an_end_for_the_others_with_all_files_is_good() {
        for (end, expected) in [
            (by(MemoryCause::SharedLimit), Word::NotHeld),
            (by(MemoryCause::ForComputer), Word::Invalid),
            (by(MemoryCause::BeforeMemoryGuard), Word::Invalid),
            (by(MemoryCause::Unknown), Word::Invalid),
            (Some((EndReason::StoppedByOwner, None)), Word::Invalid),
            (None, Word::Invalid),
        ] {
            let facts = at_growth(|growth| growth.ended = Some((9_000 * MS, end)));
            let [_, greedy, ..] = results(&facts);
            assert_eq!(greedy.0, expected, "{end:?}");
            assert!(!greedy.1.contains("for the others"), "{greedy:?}");
        }
        for (files, expected) in [
            (Ok(false), Word::NotHeld),
            (Err("no answer".into()), Word::Invalid),
        ] {
            let facts = at_growth(|growth| growth.files = files);
            assert_eq!(results(&facts)[1].0, expected);
        }
        // One of the nine has ended in another way than planned.
        let mut facts = good();
        facts.finished[8] = false;
        assert_eq!(results(&facts)[1].0, Word::Invalid);
        // Far below the line it is no proof of the line.
        for (highest_mib, expected) in [(6_144, Word::Invalid), (6_900, Word::Held)] {
            let facts = at_growth(|growth| growth.highest_mib = highest_mib);
            let [_, greedy, ..] = results(&facts);
            assert_eq!(greedy.0, expected, "{highest_mib}");
            let is_named = greedy
                .1
                .contains("too early: Sandyard should act at 6.9 GiB");
            assert_eq!(is_named, expected == Word::Invalid, "{greedy:?}");
        }
    }

    #[test]
    fn a_standstill_counts_also_for_a_yard_that_was_ended() {
        // The greedy one did nothing while the ten worked.
        let mut facts = good();
        facts.still[GREEDY] = Some(20_000 * MS);
        let [ten, greedy, ..] = results(&facts);
        assert_eq!((ten.0, greedy.0), (Word::Invalid, Word::Held));
        assert_eq!(
            ten.1,
            "The yard t4 did nothing for 20 seconds, and this try cannot say why. Try again when \
             the computer is quiet. If it stays like this, please report it."
        );
        // One stood still with much memory, and Sandyard stopped it for the others.
        let end = by(MemoryCause::ForOtherYards);
        for growth in [None, good().growth] {
            let mut facts = good();
            facts.trouble = Some(Trouble::Ended { yard: 6, end });
            facts.finished[6] = false;
            facts.still[6] = Some(20_000 * MS);
            let which = usize::from(growth.is_some());
            facts.growth = growth;
            let (word, why) = &results(&facts)[which];
            assert_eq!(*word, Word::Invalid);
            assert!(why.contains("t7 was stopped for the others"), "{why}");
            assert!(why.contains("t7 did nothing for 20 seconds"), "{why}");
        }
        // Nobody knows it of one of them.
        let mut facts = good();
        facts.still[GREEDY] = None;
        let [ten, ..] = results(&facts);
        assert_eq!(ten.0, Word::Invalid);
        assert!(ten.1.contains("whether the yard t4 worked"), "{ten:?}");
    }

    #[test]
    fn a_late_mark_is_named_and_is_no_fault() {
        let mut marks = Marks::default();
        for late in [3, 200, 201, 1_000] {
            marks.add(late * MS);
        }
        assert_eq!((marks.count, marks.not_soon), (4, 2));
        assert_eq!(marks.longest, 1_000 * MS);
        for (longest, not_soon, expected) in [
            (1_000, 20, Word::Held),
            (1_001, 1, Word::Invalid),
            (300, 21, Word::Invalid),
        ] {
            let mut facts = good();
            (facts.marks.longest, facts.marks.not_soon) = (longest * MS, not_soon);
            let [_, _, delay, _] = results(&facts);
            assert_eq!(delay.0, expected, "{longest} {not_soon}");
            assert!(delay.1.contains(&format!("{longest} ms")), "{delay:?}");
        }
    }

    #[test]
    fn what_is_left_is_named() {
        for (left, expected) in [
            (Left::Something("A file.".into()), Word::NotHeld),
            (Left::Unknown("Fog.".into()), Word::Invalid),
        ] {
            assert_eq!(judge(&good(), &left)[3].outcome.word, expected);
        }
        let lines = not_tested("There was no room.");
        assert_eq!(lines.len(), 4);
        assert!(lines.iter().all(|l| l.outcome.word == Word::NotTested));
        let named = lines
            .iter()
            .filter(|l| l.outcome.reason.contains("no room"));
        assert_eq!(named.count(), 1);
    }
}
