//! How much memory the check of the largest requests takes, measured and not guessed.
//!
//! It is the only test of this program, so nothing else moves its memory.

#[path = "model_request/made.rs"]
mod made;

use std::fs;
use std::io;
use std::os::linux::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::thread;
use std::time::{Duration, Instant};

use made::*;
use sandyard::model::request::{Allowed, Code, Source, steady_memory};

const MIB: usize = 1024 * 1024;

/// The good request with one more input, made while it is read, so that it takes no memory here.
struct Made {
    start: Vec<u8>,
    unit: &'static [u8],
    middle: usize,
    end: Vec<u8>,
    at: usize,
}

impl Made {
    /// `size` bytes in all, with `open`, as many `unit` as fit, and `close`.
    fn new(open: &str, unit: &'static str, close: &str, size: usize) -> Self {
        let good = full(claude()).0;
        let (start, end) = good.split_once(r#""path":"a.txt""#).unwrap();
        let start = format!("{start}{open}");
        let end = format!("{close},\"path\":\"a.txt\"{end}");
        let middle = (size - start.len() - end.len()) / unit.len() * unit.len();
        let length = start.len() + middle + end.len();
        let head = with_head(&format!("Content-Length: {length}"), claude());
        Self {
            start: [head, start.into()].concat(),
            unit: unit.as_bytes(),
            middle,
            end: end.into(),
            at: 0,
        }
    }
}

impl Source for Made {
    fn read(&mut self, into: &mut [u8], _: Instant) -> io::Result<usize> {
        let (start, middle) = (self.start.len(), self.middle);
        let all = start + middle + self.end.len();
        let size = into.len().min(all - self.at);
        for byte in &mut into[..size] {
            *byte = match self.at {
                at if at < start => self.start[at],
                at if at < start + middle => self.unit[(at - start) % self.unit.len()],
                at => self.end[at - start - middle],
            };
            self.at += 1;
        }
        Ok(size)
    }

    fn more(&mut self) -> io::Result<bool> {
        Ok(self.at < self.start.len() + self.middle + self.end.len())
    }
}

/// What this process holds now, and what lies in the files in memory of the check, in bytes.
fn held() -> usize {
    let own = fs::read_to_string("/proc/self/statm").unwrap();
    let own = own.split_whitespace().nth(1).unwrap().parse::<usize>();
    let files = fs::read_dir("/proc/self/fd").unwrap().flatten();
    let texts = files.map(|file| file.path()).filter(|path| {
        fs::read_link(path).is_ok_and(|to| to.to_string_lossy().contains("sandyard-model"))
    });
    // One can be closed while we look.
    let blocks = texts.filter_map(|path| Some(fs::metadata(path).ok()?.st_blocks()));
    // SAFETY: it only reads a number.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    own.unwrap() * page + blocks.sum::<u64>() as usize * 512
}

/// The most that is held while `f` runs, more than before it.
fn most<T>(f: impl FnOnce() -> T) -> (usize, T) {
    // SAFETY: it only gives free memory back.
    unsafe { libc::malloc_trim(0) };
    let before = held();
    let (ended, most) = (AtomicBool::new(false), AtomicUsize::new(0));
    let result = thread::scope(|scope| {
        scope.spawn(|| {
            while !ended.load(Relaxed) {
                most.fetch_max(held(), Relaxed);
                thread::sleep(Duration::from_micros(200));
            }
        });
        let result = f();
        ended.store(true, Relaxed);
        result
    });
    (most.into_inner().saturating_sub(before), result)
}

/// The most memory that the check of this request takes. It has to be less than what is set aside.
fn peak(from: &mut dyn Source, allowed: &Allowed) -> (usize, Option<Code>) {
    let (peak, (room, code)) = most(|| {
        let request = head(from, claude(), allowed).unwrap();
        (
            request.room(),
            request.check().err().map(|refused| refused.code),
        )
    });
    println!("{} KiB of {} KiB, {code:?}", peak / 1024, room / 1024);
    assert!(peak <= room, "{peak} {room}");
    (peak, code)
}

#[test]
fn the_largest_requests_stay_within_what_is_set_aside() {
    steady_memory().unwrap();
    let mut allowed = allowed();
    // Without optimization the largest ones take a while.
    allowed.limits.time = Duration::from_secs(600);
    let size = allowed.limits.bytes;
    // The control: this way to measure sees 32 MiB that are held for a moment.
    let (seen, _) = most(|| {
        let held = vec![1u8; size];
        thread::sleep(Duration::from_millis(100));
        held.len()
    });
    assert!(seen >= size * 9 / 10, "{seen}");

    // These end at the limit of parts. Without it, memory would still not grow with them.
    for parts in [allowed.limits.parts, usize::MAX] {
        let mut allowed = allowed.clone();
        allowed.limits.parts = parts;
        for (what, unit) in [("tiny objects", "{},"), ("empty lists", "[],")] {
            print!("{what}, at most {parts} parts: ");
            let mut from = Made::new(r#""a":["#, unit, "0]", size);
            let (peak, code) = peak(&mut from, &allowed);
            let refused = parts != usize::MAX;
            assert_eq!(code, refused.then_some(Code::TooManyParts));
            assert!(peak < size + 8 * MIB);
        }
    }
    let half = size / 2 + 1;
    for (what, open, unit, close, size) in [
        ("a text", r#""a":""#, "a", "\"", size),
        // One byte more than the reader of a text has room for doubles that room.
        ("a text of half the size", r#""a":""#, "a", "\"", half),
        ("a text of escapes", r#""a":""#, "\\n", "\"", size),
        ("a text of long escapes", r#""a":""#, "\\u00e9", "\"", size),
        ("a name", "\"", "a", "\":1", size),
    ] {
        print!("{what}: ");
        let (peak, code) = peak(&mut Made::new(open, unit, close, size), &allowed);
        assert_eq!(code, None);
        // What was read is given back. Without that it would be three times the length.
        assert!((size * 9 / 10..size * 2 + 4 * MIB).contains(&peak));
    }

    // As many names as may be open at a time: 58 objects one inside another, each with 1,000.
    let names: String = (1..1000).map(|i| format!("\"n{i:x}\":0,")).collect();
    let names = format!("{{{names}\"a\":").repeat(58);
    let long = format!("\"{}\"", "a".repeat(size / 2 + 1));
    let good = full(claude()).0;
    let with = |from: &str, to: &str| with_length(good.replacen(from, to, 1).as_bytes(), claude());
    let input = |inner: &str| {
        let input = format!(r#""more":{names}{inner}{},"path":"a.txt""#, "}".repeat(58));
        with(r#""path":"a.txt""#, &input)
    };
    let tool = r#"{"type":"tool_reference","tool_name":"Write"}"#;
    // What says whose picture it is stands behind it, so it is looked at twice.
    let picture = format!(
        r#"{{"content":[{{"source":{{"data":"{}","media_type":"image/png","type":"base64"}},"type":"image"}}],"role":"user"}}"#,
        ["iVBORw0KGgoAAAAN", &"AAAA".repeat((size - 8192) / 4)].concat()
    );
    let system = r#"{"role":"system","content":"Be short."}"#;
    for (what, request) in [
        ("many names", input("0")),
        ("many names and a long text", input(&long)),
        (
            "many tools named",
            with(tool, &vec![tool; 19_000].join(",")),
        ),
        ("a picture before its type", with(system, &picture)),
    ] {
        print!("{what}: ");
        let mut from = Given {
            rest: &request,
            first: usize::MAX,
            then: usize::MAX,
        };
        assert_eq!(peak(&mut from, &allowed).1, None);
    }
}
