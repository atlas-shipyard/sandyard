//! Checks one whole request of an agent to a model server, and writes it anew.
//!
//! It opens no connection: bytes in, a sealed file in memory out, or a [`Refused`]. Only the
//! caller sends that file, so of a refused request nothing leaves.
//!
//! The body is taken in whole. Then `serde_json` reads it one field at a time. Each place has its
//! row in [`tables`](super::tables), and what has none is refused. Nothing is ever held as a tree,
//! which would silently take the last of two equal fields. What passes is written anew, so two
//! readers cannot see two things in it.
//!
//! The fields of an object may come in any order. If the one that says what the object is has not
//! come when it is needed, `look_ahead` finds it further on, and nothing is read in two ways.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};

use super::tables::{Becomes, CUT_OFF, Field, Pair, Rule, Shape};

/// The longest head. The agents sent less than 2 KiB.
const MAX_HEAD: usize = 64 * 1024;
/// What is read and written at a time.
const PIECE: usize = 64 * 1024;
/// No number of an agent is longer. A longer one is refused and not kept.
const MAX_NUMBER: usize = 1024;
/// How much is read at a time when we look ahead, since that is often only a little.
const PIECE_AHEAD: usize = 4 * 1024;
/// The longest text that can tell what an object is, as it is written. Those of the tables have
/// 20 letters at most, and each can be written as `\u0061`.
const MAX_WORD: usize = 256;
/// What is kept at most for each part of a request: a digest of a name, with the room that a set
/// of them has left.
const KEPT: usize = 80;
/// How much longer the new text may get. Only a number can grow: `1e15` becomes
/// `1000000000000000.0`.
pub(crate) const GROWTH: usize = 64 * 1024;

/// With less for a body no agent can work: their first request alone has 100 to 200 KiB.
const MIN_BYTES: usize = 1024 * 1024;
const DEFAULT_PARTS: usize = 100_000;

/// Minimum request-memory store (excluding the model process's fixed memory) for which
/// [`Limits::for_store`] returns `Some`.
pub(crate) const fn min_store_bytes() -> usize {
    KEPT * DEFAULT_PARTS + 6 * PIECE + 2 * MIN_BYTES
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Of the body, in bytes.
    pub bytes: usize,
    /// Objects, lists, and everything in them, in the whole request.
    pub parts: usize,
    pub levels: usize,
    /// In one object.
    pub names: usize,
    /// For the head, and once more for the body with all that is done with it.
    pub time: Duration,
}

impl Limits {
    /// The limits when all requests together may take `store` bytes: one of the largest fits into
    /// it. `None` if nothing useful does.
    pub fn for_store(store: usize) -> Option<Self> {
        let most = Self::default();
        let rest = store.checked_sub(KEPT * most.parts + 6 * PIECE)?;
        let bytes = most.bytes.min(rest / 2);
        (bytes >= MIN_BYTES).then_some(Self { bytes, ..most })
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes: 32 * 1024 * 1024,
            parts: DEFAULT_PARTS,
            levels: 64,
            names: 1_000,
            time: Duration::from_secs(20),
        }
    }
}

/// What the owner has named for this run.
#[derive(Clone, Debug)]
pub struct Allowed {
    pub models: Vec<String>,
    pub max_tokens: u64,
    pub limits: Limits,
}

/// Where a request comes from.
pub trait Source: Send {
    /// As [`Read::read`], but it gives up with [`io::ErrorKind::TimedOut`] at `until`.
    fn read(&mut self, into: &mut [u8], until: Instant) -> io::Result<usize>;
    /// Whether another byte is there already. It does not wait for one.
    fn more(&mut self) -> io::Result<bool>;
}

/// Why a request does not pass. The names are fixed, for the log and for the answer to the agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Code {
    Line,
    Head,
    Packed,
    Length,
    Pieces,
    Connection,
    TooSlow,
    TooLarge,
    /// The new text got more than [`GROWTH`] longer than what was parsed so far.
    Longer,
    TooManyParts,
    TooDeep,
    TooManyNames,
    NotJson,
    Number,
    FieldTwice,
    UnknownField,
    MissingField,
    WrongType,
    WrongValue,
    /// The call of a tool that the server ended in the middle. No later request can go without it.
    CutOff,
    OtherModel,
    Picture,
    Pointer,
    UnknownTool,
    NoMemory,
}

impl Code {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Line => "other-method-or-path",
            Self::Head => "broken-head",
            Self::Packed => "packed-body",
            Self::Length => "wrong-length",
            Self::Pieces => "broken-pieces",
            Self::Connection => "connection-lost",
            Self::TooSlow => "too-slow",
            Self::TooLarge => "too-large",
            Self::Longer => "too-much-longer",
            Self::TooManyParts => "too-many-parts",
            Self::TooDeep => "too-deep",
            Self::TooManyNames => "too-many-names",
            Self::NotJson => "not-json",
            Self::Number => "number-would-change",
            Self::FieldTwice => "field-twice",
            Self::UnknownField => "unknown-field",
            Self::MissingField => "missing-field",
            Self::WrongType => "wrong-type",
            Self::WrongValue => "value-not-allowed",
            Self::CutOff => "answer-cut-off",
            Self::OtherModel => "other-model",
            Self::Picture => "not-the-picture-it-says",
            Self::Pointer => "pointer-to-outside",
            Self::UnknownTool => "tool-not-offered",
            Self::NoMemory => "no-memory",
        }
    }
}

/// A place in our table, never a word of the agent: the name of a shape and of one of its fields.
/// Both are empty for the head.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Place {
    pub shape: &'static str,
    pub field: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Refused {
    pub code: Code,
    pub place: Place,
    /// Only with [`Code::TooLarge`]: more than half of what was checked are pictures and PDFs, so a
    /// session without them may help. The check can end before the limit, and never goes behind it.
    pub pictures: bool,
}

impl From<Code> for Refused {
    fn from(code: Code) -> Self {
        Self {
            code,
            place: Place::default(),
            pictures: false,
        }
    }
}

/// A request that may be sent: the line of `pair`, and this body with this length.
#[derive(Debug)]
pub struct Checked {
    pub pair: &'static Pair,
    /// Lies only in memory. Nobody can change it any more. It is read from its beginning.
    pub body: File,
    pub length: usize,
}

/// A request whose head has passed.
pub struct Request<'a> {
    wire: Wire<'a>,
    /// The agent sends the body only after `100 Continue`.
    pub waits: bool,
    pub pair: &'static Pair,
    allowed: &'a Allowed,
}

/// What a head that has passed asks for.
pub enum Asked<'a> {
    /// The names of the models, with [`MODELS`]. We know them ourselves.
    Models,
    Request(Request<'a>),
}

/// The first line that asks for the names of the models.
pub const MODELS: &str = "GET /v1/models HTTP/1.1";

/// Reads and checks the head. The first line tells which of `pairs` it is. All headers are
/// dropped. Only those that say where the body ends, and whether the agent waits before it, are
/// looked at.
pub fn head<'a>(
    from: &'a mut dyn Source,
    pairs: &[&'static Pair],
    allowed: &'a Allowed,
) -> Result<Asked<'a>, Refused> {
    let mut wire = Wire {
        from,
        buffer: vec![0; PIECE],
        at: 0,
        end: 0,
        until: Instant::now() + allowed.limits.time,
        left: Left::Nothing,
    };
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() == MAX_HEAD {
            return Err(Code::Head.into());
        }
        head.push(wire.byte()?.ok_or(Code::Head)?);
    }
    // Each `\r` has its `\n`. A lone one could end a line for another reader.
    if head.windows(2).any(|w| (w[0] == b'\r') != (w[1] == b'\n')) {
        return Err(Code::Head.into());
    }
    head.truncate(head.len() - 4);
    let mut lines = head
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line));
    let line = lines.next().unwrap_or_default();
    if line == MODELS.as_bytes() {
        return Ok(Asked::Models);
    }
    let mut pairs = pairs.iter().copied();
    let Some(pair) = pairs.find(|pair| pair.line.as_bytes() == line) else {
        return Err(Code::Line.into());
    };
    let (left, waits) = framing(lines)?;
    wire.left = left;
    Ok(Asked::Request(Request {
        wire,
        waits,
        pair,
        allowed,
    }))
}

/// Where the body ends, and whether the agent waits before it.
fn framing<'h>(lines: impl Iterator<Item = &'h [u8]>) -> Result<(Left, bool), Code> {
    let (mut length, mut pieces, mut waits) = (None, false, false);
    for line in lines {
        let colon = line.iter().position(|b| *b == b':').ok_or(Code::Head)?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty()
            || !name.iter().all(u8::is_ascii_graphic)
            || value.iter().any(|b| b.is_ascii_control() && *b != b'\t')
        {
            return Err(Code::Head);
        }
        let value = value.trim_ascii();
        match name.to_ascii_lowercase().as_slice() {
            b"content-encoding" => return Err(Code::Packed),
            b"content-length" => {
                let digits = !value.is_empty() && value.iter().all(u8::is_ascii_digit);
                let number = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                if length.is_some() || !digits || number.is_none() {
                    return Err(Code::Length);
                }
                length = number;
            }
            b"transfer-encoding" if pieces || !value.eq_ignore_ascii_case(b"chunked") => {
                return Err(Code::Pieces);
            }
            b"transfer-encoding" => pieces = true,
            b"expect" => waits = value.eq_ignore_ascii_case(b"100-continue"),
            _ => {}
        }
    }
    match (length, pieces) {
        (Some(length), false) => Ok((Left::Length(length), waits)),
        (None, true) => Ok((Left::NextPiece, waits)),
        _ => Err(Code::Length),
    }
}

/// Makes this process take only the memory that it uses, and give it back at once. The process that
/// checks requests calls it first.
///
/// By itself, `malloc` learns from the first long text that is freed to keep the next ones between
/// everything else. A text that grows there is copied, and the room of the copies stays taken. With
/// a fixed limit each one has pages of its own, which are only moved. Huge pages would take 2 MiB
/// for the first byte of each of them. And without a limit nearly every thread gets a heap of its
/// own, which keeps what the thread has freed.
pub fn steady_memory() -> io::Result<()> {
    // SAFETY: the calls take only numbers.
    unsafe {
        if libc::mallopt(libc::M_MMAP_THRESHOLD, PIECE as libc::c_int) != 1
            || libc::mallopt(libc::M_ARENA_MAX, 2) != 1
        {
            return Err(io::Error::other("mallopt"));
        }
        match libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0) {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

impl Request<'_> {
    /// The most memory that [`check`](Self::check) takes, to be set aside before: once for the text
    /// that came or the new one, once for one long text that is just being read, and what is kept
    /// for each part. Without a length it is that of the largest request. It is only true after
    /// [`steady_memory`].
    pub fn room(&self) -> usize {
        let limits = &self.allowed.limits;
        let most = limits.bytes;
        let length = match self.wire.left {
            Left::Length(length) => usize::try_from(length).map_or(most, |l| l.min(most)),
            _ => most,
        };
        2 * length + KEPT * limits.parts.min(length) + 6 * PIECE
    }

    /// Reads and checks the body.
    pub fn check(self) -> Result<Checked, Refused> {
        let Self {
            mut wire,
            pair,
            allowed,
            ..
        } = self;
        wire.until = Instant::now() + allowed.limits.time;
        let state = State {
            raw: wire.whole_body(allowed.limits.bytes)?,
            allowed,
            limits: allowed.limits,
            refused: Cell::new(None),
            place: Cell::default(),
            bytes: Cell::new(0),
            pictures: Cell::new(0),
            picture: Cell::new(None),
            parts: Cell::new(0),
            levels: Cell::new(0),
            number: RefCell::default(),
            between: Cell::new(true),
            offered: RefCell::default(),
            wanted: RefCell::default(),
            out: RefCell::new(Out::new().map_err(|_| Code::NoMemory)?),
        };
        let mut reader = serde_json::Deserializer::from_reader(Body {
            state: &state,
            bytes: Bytes::new(&state.raw, 0, PIECE),
        });
        let body = Value {
            state: &state,
            want: Want::Rule(Rule::Object(pair.body)),
        };
        let read = body.deserialize(&mut reader).and_then(|_| reader.end());
        drop(reader);
        if read.is_err() || state.raw.cut {
            // What we have refused ourselves is noted, and this changes nothing. The rest is what
            // `serde_json` does not take, also a number that is too large, like `1e400`.
            state.note(Code::NotJson);
        }
        let offered = state.offered.take();
        for (tool, place) in state.wanted.take() {
            if !offered.contains(&tool) {
                state.place.set(place);
                state.note(Code::UnknownTool);
            }
        }
        if let Some(refused) = state.refused.get() {
            return Err(refused);
        }
        if wire.more()? {
            return Err(Code::Length.into());
        }
        let (body, length) = state
            .out
            .into_inner()
            .sealed()
            .map_err(|_| Code::NoMemory)?;
        if Instant::now() >= wire.until {
            return Err(Code::TooSlow.into());
        }
        Ok(Checked { pair, body, length })
    }
}

/// The bytes as they come, and where the body ends.
struct Wire<'a> {
    from: &'a mut dyn Source,
    buffer: Vec<u8>,
    at: usize,
    end: usize,
    until: Instant,
    left: Left,
}

#[derive(Clone, Copy)]
enum Left {
    Nothing,
    Length(u64),
    /// Of the piece that is just being read.
    Piece(u64),
    EndOfPiece,
    NextPiece,
}

impl Wire<'_> {
    fn byte(&mut self) -> Result<Option<u8>, Code> {
        if self.at == self.end {
            let read = self.from.read(&mut self.buffer, self.until);
            if Instant::now() >= self.until {
                return Err(Code::TooSlow);
            }
            (self.at, self.end) = match read {
                Ok(0) => return Ok(None),
                Ok(size) => (0, size),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => return Err(Code::TooSlow),
                Err(_) => return Err(Code::Connection),
            };
        }
        self.at += 1;
        Ok(Some(self.buffer[self.at - 1]))
    }

    fn more(&mut self) -> Result<bool, Code> {
        Ok(self.at < self.end || self.from.more().map_err(|_| Code::Connection)?)
    }

    /// The body, or its first `most` bytes if there are more.
    fn whole_body(&mut self, most: usize) -> Result<Raw, Code> {
        let mut out = Out::new().map_err(|_| Code::NoMemory)?;
        let mut cut = false;
        while let Some(byte) = self.body()? {
            if out.length() == most {
                cut = true;
                break;
            }
            out.write_all(&[byte]).map_err(|_| Code::NoMemory)?;
        }
        out.flush().map_err(|_| Code::NoMemory)?;
        Ok(Raw {
            file: out.file,
            cut,
            until: self.until,
        })
    }

    /// The next byte of the body.
    fn body(&mut self) -> Result<Option<u8>, Code> {
        loop {
            self.left = match self.left {
                Left::Nothing | Left::Length(0) => return Ok(None),
                Left::Length(left) => {
                    self.left = Left::Length(left - 1);
                    return self.byte()?.ok_or(Code::Length).map(Some);
                }
                Left::Piece(left) => {
                    self.left = match left {
                        1 => Left::EndOfPiece,
                        _ => Left::Piece(left - 1),
                    };
                    return self.byte()?.ok_or(Code::Length).map(Some);
                }
                Left::EndOfPiece => {
                    self.end_of_line()?;
                    Left::NextPiece
                }
                Left::NextPiece => match self.size_of_piece()? {
                    0 => {
                        self.end_of_line()?;
                        Left::Nothing
                    }
                    size => Left::Piece(size),
                },
            };
        }
    }

    /// Only a number. No addition behind it, and no header after the last piece.
    fn size_of_piece(&mut self) -> Result<u64, Code> {
        let mut size = None;
        for _ in 0..=8 {
            let digit = match self.byte()?.ok_or(Code::Length)? {
                b'\r' if self.byte()? == Some(b'\n') => return size.ok_or(Code::Pieces),
                b => (b as char).to_digit(16).ok_or(Code::Pieces)?,
            };
            size = Some(size.unwrap_or(0) * 16 + u64::from(digit));
        }
        Err(Code::Pieces)
    }

    fn end_of_line(&mut self) -> Result<(), Code> {
        for want in *b"\r\n" {
            if self.byte()?.ok_or(Code::Length)? != want {
                return Err(Code::Pieces);
            }
        }
        Ok(())
    }
}

/// The body as it came. It lies only in memory.
struct Raw {
    file: File,
    /// It was longer than a request may be, and this is only its beginning.
    cut: bool,
    until: Instant,
}

impl Raw {
    /// Gives the memory of these bytes back. So a body and its new text together take only as much
    /// as one of them.
    fn forget(&self, from: usize, length: usize) -> io::Result<()> {
        let how = libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE;
        let (from, length) = (from as libc::off_t, length as libc::off_t);
        // SAFETY: the descriptor is open, and the call takes only numbers.
        match unsafe { libc::fallocate(self.file.as_raw_fd(), how, from, length) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}

/// Reads the bytes of a body from one place on.
struct Bytes<'s> {
    raw: &'s Raw,
    /// The place in the body behind what is in the buffer.
    next: usize,
    buffer: Vec<u8>,
    at: usize,
    end: usize,
}

impl<'s> Bytes<'s> {
    fn new(raw: &'s Raw, from: usize, piece: usize) -> Self {
        Self {
            raw,
            next: from,
            buffer: vec![0; piece],
            at: 0,
            end: 0,
        }
    }

    fn next(&mut self) -> Result<Option<u8>, Code> {
        if self.at == self.end {
            if Instant::now() >= self.raw.until {
                return Err(Code::TooSlow);
            }
            let read = self.raw.file.read_at(&mut self.buffer, self.next as u64);
            (self.at, self.end) = (0, read.map_err(|_| Code::NoMemory)?);
            self.next += self.end;
            if self.end == 0 {
                return Ok(None);
            }
        }
        self.at += 1;
        Ok(Some(self.buffer[self.at - 1]))
    }
}

/// The text of the field `name` in the rest of an object, whose reader stands behind the name of
/// another field.
///
/// It only finds out which rule to read the object with. It need not see what is wrong in the
/// text, because all of it is read after that, and this field too must fit the rule then. The
/// tables have at most three such objects one inside another, so no byte is looked at more often.
fn look_ahead(mut bytes: Bytes, name: &str) -> Result<Option<String>, Code> {
    let (mut levels, mut in_value, mut found) = (0, true, false);
    while let Some(byte) = bytes.next()? {
        match byte {
            b'"' => {
                let text = short_text(&mut bytes)?;
                match (levels, in_value) {
                    (0, true) if found => return Ok(text),
                    (0, false) => found = text.as_deref() == Some(name),
                    _ => {}
                }
            }
            b'[' | b'{' => levels += 1,
            b']' | b'}' if levels == 0 => break,
            b']' | b'}' => levels -= 1,
            b':' if levels == 0 => in_value = true,
            b',' if levels == 0 => (in_value, found) = (false, false),
            _ => {}
        }
    }
    Ok(None)
}

/// The rest of a text, if it is short and right.
fn short_text(bytes: &mut Bytes) -> Result<Option<String>, Code> {
    let (mut text, mut escaped) = (vec![b'"'], false);
    while let Some(byte) = bytes.next()? {
        if text.len() < MAX_WORD {
            text.push(byte);
        }
        if byte == b'"' && !escaped {
            // One that is too long has no end here.
            return Ok(serde_json::from_slice(&text).ok());
        }
        escaped = byte == b'\\' && !escaped;
    }
    Ok(None)
}

/// The body for `serde_json`, which asks for single bytes and at most one ahead.
struct Body<'s> {
    state: &'s State<'s>,
    bytes: Bytes<'s>,
}

impl Read for Body<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let state = self.state;
        let stop = |code| {
            state.note(code);
            io::Error::other(code.as_str())
        };
        let Some(byte) = self.bytes.next().map_err(stop)? else {
            return Ok(0);
        };
        let at = state.bytes.get();
        if at > 0 && at.is_multiple_of(PIECE) {
            let done = state.raw.forget(at - PIECE, PIECE);
            done.map_err(|_| stop(Code::NoMemory))?;
        }
        state.bytes.set(at + 1);
        // `serde_json` gives us a number only as it has understood it. So we keep the text since
        // the last sign that ends one. A long text is not kept.
        let ends = matches!(byte, b',' | b':' | b'[' | b']' | b'{' | b'}') || byte <= b' ';
        let mut number = state.number.borrow_mut();
        if !ends {
            if state.between.get() {
                number.clear();
            }
            if number.len() <= MAX_NUMBER {
                number.push(byte);
            }
        }
        state.between.set(ends);
        into[0] = byte;
        Ok(1)
    }
}

/// What all places of one request share.
struct State<'a> {
    raw: Raw,
    allowed: &'a Allowed,
    limits: Limits,
    refused: Cell<Option<Refused>>,
    place: Cell<Place>,
    bytes: Cell<usize>,
    /// How many of them belong to pictures that were read, and where one begins that is being read.
    pictures: Cell<usize>,
    picture: Cell<Option<usize>>,
    parts: Cell<usize>,
    levels: Cell<usize>,
    number: RefCell<Vec<u8>>,
    between: Cell<bool>,
    offered: RefCell<HashSet<[u8; 32]>>,
    wanted: RefCell<Vec<([u8; 32], Place)>>,
    out: RefCell<Out>,
}

impl State<'_> {
    fn note(&self, code: Code) {
        let code = match code {
            Code::TooSlow | Code::NoMemory => code,
            // It is refused for its size, wherever it breaks off.
            _ if self.raw.cut => Code::TooLarge,
            _ => code,
        };
        let bytes = self.bytes.get();
        let pictures = self.pictures.get() + self.picture.get().map_or(0, |from| bytes - from);
        if self.refused.get().is_none() {
            self.refused.set(Some(Refused {
                code,
                place: self.place.get(),
                pictures: code == Code::TooLarge && 2 * pictures > bytes,
            }));
        }
    }

    fn refuse<T, E: de::Error>(&self, code: Code) -> Result<T, E> {
        self.note(code);
        Err(E::custom(code.as_str()))
    }

    fn put<E: de::Error>(&self, bytes: &[u8]) -> Result<(), E> {
        self.write(|out| out.write_all(bytes))
    }

    /// The comma before all but the first.
    fn comma<E: de::Error>(&self, first: bool) -> Result<(), E> {
        if first { Ok(()) } else { self.put(b",") }
    }

    fn text<E: de::Error>(&self, text: &str) -> Result<(), E> {
        self.write(|out| Ok(serde_json::to_writer(out, text)?))
    }

    fn write<E: de::Error>(&self, f: impl FnOnce(&mut Out) -> io::Result<()>) -> Result<(), E> {
        let mut out = self.out.borrow_mut();
        match f(&mut out) {
            Ok(()) if out.length() <= self.bytes.get() + GROWTH => Ok(()),
            Ok(()) => self.refuse(Code::Longer),
            Err(_) => self.refuse(Code::NoMemory),
        }
    }

    fn length(&self) -> usize {
        self.out.borrow().length()
    }

    /// Takes back what was written since `length`.
    fn cut<E: de::Error>(&self, length: usize) -> Result<(), E> {
        let cut = self.out.borrow_mut().cut(length);
        cut.or_else(|_| self.refuse(Code::NoMemory))
    }

    fn part<E: de::Error>(&self) -> Result<(), E> {
        self.parts.set(self.parts.get() + 1);
        match self.parts.get() > self.limits.parts {
            true => self.refuse(Code::TooManyParts),
            false => Ok(()),
        }
    }

    fn open<E: de::Error>(&self, sign: &[u8]) -> Result<(), E> {
        self.part()?;
        self.levels.set(self.levels.get() + 1);
        if self.levels.get() > self.limits.levels {
            return self.refuse(Code::TooDeep);
        }
        self.put(sign)
    }

    fn close<E: de::Error>(&self, sign: &[u8]) -> Result<(), E> {
        self.levels.set(self.levels.get() - 1);
        self.put(sign)
    }

    /// Writes the number that was just read, if it is still the same number then.
    fn number<E: de::Error>(&self) -> Result<Done, E> {
        let read = self.number.borrow();
        let text = std::str::from_utf8(&read).unwrap_or_default();
        let new = match text.parse::<i64>() {
            _ if text.len() > MAX_NUMBER => return self.refuse(Code::Number),
            // The sign of `-0` would be lost.
            Ok(number) if number != 0 || text == "0" => number.to_string(),
            _ => match (text.parse::<u64>(), text.parse::<f64>()) {
                (Ok(number), _) => number.to_string(),
                (_, Ok(number)) => serde_json::to_string(&number).unwrap_or_default(),
                _ => return self.refuse(Code::Number),
            },
        };
        if decimal(text).is_none() || decimal(text) != decimal(&new) {
            return self.refuse(Code::Number);
        }
        self.put(new.as_bytes())?;
        Ok(Done::Kept)
    }
}

/// The exact value of a number: its sign, its digits without zeros at both ends, and the power of
/// ten behind them.
fn decimal(text: &str) -> Option<(bool, String, i64)> {
    let (negative, text) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (digits, power) = match text.split_once(['e', 'E']) {
        Some((digits, power)) => (digits, power.parse::<i64>().ok()?),
        None => (text, 0),
    };
    let (whole, part) = digits.split_once('.').unwrap_or((digits, ""));
    let all = format!("{whole}{part}");
    let short = all.trim_end_matches('0');
    let zeros = i64::try_from(all.len() - short.len()).ok()?;
    let power = power
        .checked_sub(i64::try_from(part.len()).ok()?)?
        .checked_add(zeros)?;
    let short = short.trim_start_matches('0').to_owned();
    let power = if short.is_empty() { 0 } else { power };
    (!all.is_empty() && all.bytes().all(|b| b.is_ascii_digit())).then_some((negative, short, power))
}

/// What is expected at one place.
#[derive(Clone, Copy)]
enum Want {
    Rule(Rule),
    /// A word of this field, which tells these shapes apart.
    Kind(&'static [Shape], &'static str),
    /// Anything, below an object whose names are free.
    Any(Free),
}

#[derive(Clone, Copy, PartialEq)]
enum Free {
    /// What a tool was given.
    Data,
    /// The description of a tool's input.
    Schema,
    /// The value of a name that points to another place. It may only point into the same text.
    Pointer,
    /// The value of a name that changes where pointers lead.
    Base,
    /// The name of the language of the description. It is left out.
    Language,
}

impl Free {
    /// What a name means inside of a value of this kind.
    fn below(self, name: &str, top: bool) -> Self {
        match name {
            _ if self == Self::Data => Self::Data,
            "$schema" if top => Self::Language,
            "$ref" | "$dynamicRef" | "$recursiveRef" => Self::Pointer,
            "$id" | "$schema" | "$anchor" | "$dynamicAnchor" => Self::Base,
            _ => Self::Schema,
        }
    }
}

enum Done {
    Kept,
    /// Nothing of it goes to the server.
    Gone,
    /// It was this word of the table.
    Word(&'static str),
    /// It was a picture of this type.
    Picture(&'static str),
}

struct Value<'s> {
    state: &'s State<'s>,
    want: Want,
}

impl Value<'_> {
    /// Whether anything may stand here. Of what is left out in a description, only a text may.
    fn anything(&self) -> bool {
        matches!(self.want, Want::Any(kind) if kind != Free::Language)
    }
}

impl<'de> DeserializeSeed<'de> for Value<'_> {
    type Value = Done;

    fn deserialize<D: de::Deserializer<'de>>(self, reader: D) -> Result<Done, D::Error> {
        reader.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Value<'_> {
    type Value = Done;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("what the table says")
    }

    fn visit_unit<E: de::Error>(self) -> Result<Done, E> {
        if !self.anything() && !matches!(self.want, Want::Rule(Rule::NullOrEmpty)) {
            return self.state.refuse(Code::WrongType);
        }
        self.state.put(b"null").map(|()| Done::Kept)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Done, E> {
        match self.want {
            Want::Rule(Rule::Is(only)) if only != value => {
                return self.state.refuse(Code::WrongValue);
            }
            Want::Rule(Rule::Bool | Rule::Is(_)) => {}
            _ if self.anything() => {}
            _ => return self.state.refuse(Code::WrongType),
        }
        self.state.put(value.to_string().as_bytes())?;
        Ok(Done::Kept)
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Done, E> {
        let most = self.state.allowed.max_tokens;
        match self.want {
            Want::Rule(Rule::Number(only)) if only != value => self.state.refuse(Code::WrongValue),
            Want::Rule(Rule::MaxTokens) if value == 0 || value > most => {
                self.state.refuse(Code::WrongValue)
            }
            Want::Rule(Rule::Number(_) | Rule::MaxTokens) => self.state.number(),
            _ => self.visit_f64(0.0),
        }
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Done, E> {
        self.visit_f64(0.0)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Done, E> {
        match self.anything() {
            true => self.state.number(),
            false => self.state.refuse(Code::WrongType),
        }
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Done, E> {
        let state = self.state;
        let mut done = Done::Kept;
        match self.want {
            Want::Rule(Rule::Text | Rule::TextOrList(_)) => {}
            Want::Rule(Rule::NullOrEmpty) if text.is_empty() => {}
            Want::Rule(Rule::Model) if state.allowed.models.iter().any(|m| m == text) => {}
            Want::Rule(Rule::Model) => return state.refuse(Code::OtherModel),
            Want::Rule(Rule::Tool) => {
                state.offered.borrow_mut().insert(digest(text));
            }
            Want::Rule(Rule::ToolOffered) => {
                let place = state.place.get();
                state.wanted.borrow_mut().push((digest(text), place));
            }
            Want::Rule(Rule::Word(words)) => match words.iter().find(|word| **word == text) {
                Some(word) => done = Done::Word(word),
                None if text == CUT_OFF && words == ["completed"] => {
                    return state.refuse(Code::CutOff);
                }
                None => return state.refuse(Code::WrongValue),
            },
            Want::Kind(shapes, name) => match shapes
                .iter()
                .flat_map(|shape| words(shape, name))
                .find(|word| **word == text)
            {
                Some(word) => done = Done::Word(word),
                None => return state.refuse(Code::WrongValue),
            },
            Want::Rule(Rule::File) if base64(text) => {}
            Want::Rule(Rule::Picture) if base64(text) => match picture_type(text) {
                Some(kind) => done = Done::Picture(kind),
                None => return state.refuse(Code::Picture),
            },
            Want::Rule(Rule::PictureText(kinds)) => {
                let data = kinds.iter().find_map(|kind| {
                    let data = text.strip_prefix("data:")?.strip_prefix(kind)?;
                    Some((*kind, data.strip_prefix(";base64,")?))
                });
                match data {
                    Some((kind, data)) if base64(data) && picture_type(data) == Some(kind) => {}
                    _ => return state.refuse(Code::Picture),
                }
            }
            Want::Rule(Rule::File | Rule::Picture) => return state.refuse(Code::Picture),
            Want::Any(Free::Pointer) if !text.starts_with('#') => {
                return state.refuse(Code::Pointer);
            }
            Want::Any(Free::Base) => return state.refuse(Code::Pointer),
            Want::Any(_) => {}
            Want::Rule(_) => return state.refuse(Code::WrongType),
        }
        state.text(text)?;
        Ok(done)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<Done, A::Error> {
        let state = self.state;
        state.open(b"[")?;
        let (mut read, mut empty) = (0, true);
        loop {
            let want = match self.want {
                Want::Rule(Rule::List(of) | Rule::Filled(of) | Rule::TextOrList(of)) => {
                    Want::Rule(Rule::Object(of))
                }
                Want::Rule(Rule::Words(all)) => {
                    Want::Rule(Rule::Word(all.get(read..=read).unwrap_or_default()))
                }
                // A list is no pointer. What is in it can hold one again.
                Want::Any(kind) if self.anything() => Want::Any(kind.below("", false)),
                _ => return state.refuse(Code::WrongType),
            };
            let before = state.length();
            state.comma(empty)?;
            match list.next_element_seed(Value { state, want })? {
                Some(Done::Gone) => state.cut(before)?,
                Some(_) => empty = false,
                None => {
                    state.cut(before)?;
                    break;
                }
            }
            state.part()?;
            read += 1;
        }
        match self.want {
            Want::Rule(Rule::Words(all)) if read != all.len() => state.refuse(Code::WrongValue),
            Want::Rule(Rule::Filled(_)) if read == 0 => state.refuse(Code::MissingField),
            _ => state.close(b"]").map(|()| Done::Kept),
        }
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Done, A::Error> {
        match self.want {
            Want::Rule(Rule::Object(shapes)) => object(self.state, shapes, map),
            Want::Rule(Rule::Input) => free(self.state, Free::Data, false, map),
            Want::Rule(Rule::Schema) => free(self.state, Free::Schema, true, map),
            Want::Any(kind) if self.anything() => {
                free(self.state, kind.below("", false), false, map)
            }
            _ => self.state.refuse(Code::WrongType),
        }
    }
}

/// An object of our table. Where it can have several shapes, the first field of each tells them
/// apart, like `type`. As long as that has not come, a field passes only if it means the same in
/// all that are possible. If not, we look ahead.
fn object<'de, A: MapAccess<'de>>(
    state: &State,
    shapes: &'static [Shape],
    mut map: A,
) -> Result<Done, A::Error> {
    let (outer, start) = (state.place.get(), state.length());
    let mut possible: Vec<&'static Shape> = shapes.iter().collect();
    let here = |possible: &[&'static Shape], field| match possible {
        [only] => Place {
            shape: only.name,
            field,
        },
        _ => outer,
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut words_read: Vec<&'static str> = Vec::new();
    let (mut picture, mut empty) = (None, true);
    state.open(b"{")?;
    loop {
        state.place.set(here(&possible, ""));
        let key = Name {
            state,
            of: Names::Table(&possible, &seen),
        };
        let Some(Known::Field(mut field)) = map.next_key_seed(key)? else {
            break;
        };
        seen.push(field.name);
        possible.retain(|shape| find(shape, field.name).is_some());
        state.place.set(here(&possible, field.name));
        let tells = shapes[0].fields[0].name;
        let same = |other: &Field| (other.rule, other.pass) == (field.rule, field.pass);
        let want = if shapes.len() > 1 && field.name == tells {
            Want::Kind(shapes, tells)
        } else if possible
            .iter()
            .all(|shape| find(shape, field.name).is_some_and(same))
        {
            Want::Rule(field.rule)
        } else {
            let rest = Bytes::new(&state.raw, state.bytes.get(), PIECE_AHEAD);
            match look_ahead(rest, tells) {
                Ok(Some(word)) => {
                    possible.retain(|shape| words(shape, tells).contains(&word.as_str()));
                }
                // It may stand behind the limit. We read on only to learn whether pictures are
                // the reason. This request is refused in any case.
                Ok(None) if state.raw.cut => possible.truncate(1),
                Ok(None) => return state.refuse(Code::MissingField),
                Err(code) => return state.refuse(code),
            }
            state.place.set(here(&possible, field.name));
            match possible[..] {
                [only] => field = find(only, field.name).unwrap_or(field),
                _ => return state.refuse(Code::WrongValue),
            }
            Want::Rule(field.rule)
        };
        let before = state.length();
        state.comma(empty)?;
        state.text(field.name)?;
        state.put(b":")?;
        let begins = state.bytes.get();
        if let Rule::File | Rule::Picture | Rule::PictureText(_) = field.rule {
            state.picture.set(Some(begins));
        }
        let done = map.next_value_seed(Value { state, want })?;
        if state.picture.take().is_some() {
            let size = state.bytes.get() - begins;
            state.pictures.set(state.pictures.get() + size);
        }
        match done {
            Done::Word(word) => {
                possible.retain(|shape| words(shape, field.name).contains(&word));
                words_read.push(word);
                if possible.is_empty() {
                    return state.refuse(Code::WrongValue);
                }
            }
            Done::Picture(kind) => picture = Some(kind),
            Done::Kept | Done::Gone => {}
        }
        if field.pass && !matches!(done, Done::Gone) {
            empty = false;
        } else {
            state.cut(before)?;
        }
    }
    let [shape] = possible[..] else {
        return state.refuse(Code::MissingField);
    };
    for field in shape.fields {
        if field.must && !seen.contains(&field.name) {
            state.place.set(here(&possible, field.name));
            return state.refuse(Code::MissingField);
        }
    }
    if picture.is_some_and(|kind| !words_read.contains(&kind)) {
        return state.refuse(Code::Picture);
    }
    state.close(b"}")?;
    state.place.set(outer);
    match shape.becomes {
        Becomes::Nothing => return Ok(Done::Gone),
        Becomes::NothingIfEmpty if empty => return Ok(Done::Gone),
        Becomes::Itself | Becomes::NothingIfEmpty => {}
        Becomes::Text(text) => {
            state.cut(start)?;
            state.put(br#"{"type":"text","text":"#)?;
            state.text(text)?;
            state.put(b"}")?;
        }
    }
    Ok(Done::Kept)
}

/// An object in which any name may stand, but none twice.
fn free<'de, A: MapAccess<'de>>(
    state: &State,
    kind: Free,
    top: bool,
    mut map: A,
) -> Result<Done, A::Error> {
    state.open(b"{")?;
    // Digests, so that long names do not lie in memory a second time.
    let mut names = HashSet::new();
    let mut empty = true;
    loop {
        let before = state.length();
        state.comma(empty)?;
        let key = Name {
            state,
            of: Names::Free(&mut names, kind, top),
        };
        let Some(Known::Free(below)) = map.next_key_seed(key)? else {
            state.cut(before)?;
            break;
        };
        state.put(b":")?;
        let want = Want::Any(below);
        map.next_value_seed(Value { state, want })?;
        if below == Free::Language {
            state.cut(before)?;
        } else {
            empty = false;
        }
    }
    state.close(b"}")?;
    Ok(Done::Kept)
}

/// The name of a field.
struct Name<'s, 'n> {
    state: &'s State<'s>,
    of: Names<'n>,
}

enum Names<'n> {
    /// The shapes that are still possible, and the fields that were there.
    Table(&'n [&'static Shape], &'n [&'static str]),
    Free(&'n mut HashSet<[u8; 32]>, Free, bool),
}

enum Known {
    Field(&'static Field),
    Free(Free),
}

impl<'de> DeserializeSeed<'de> for Name<'_, '_> {
    type Value = Known;

    fn deserialize<D: de::Deserializer<'de>>(self, reader: D) -> Result<Known, D::Error> {
        reader.deserialize_str(self)
    }
}

impl Visitor<'_> for Name<'_, '_> {
    type Value = Known;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a name")
    }

    fn visit_str<E: de::Error>(self, name: &str) -> Result<Known, E> {
        let state = self.state;
        state.part()?;
        match self.of {
            Names::Table(possible, seen) => {
                let Some(field) = possible.iter().find_map(|shape| find(shape, name)) else {
                    return state.refuse(Code::UnknownField);
                };
                if seen.contains(&field.name) {
                    return state.refuse(Code::FieldTwice);
                }
                Ok(Known::Field(field))
            }
            Names::Free(names, kind, top) => {
                if !names.insert(digest(name)) {
                    return state.refuse(Code::FieldTwice);
                }
                if names.len() > state.limits.names {
                    return state.refuse(Code::TooManyNames);
                }
                state.text(name)?;
                Ok(Known::Free(kind.below(name, top)))
            }
        }
    }
}

fn find(shape: &'static Shape, name: &str) -> Option<&'static Field> {
    shape.fields.iter().find(|field| field.name == name)
}

/// The words that this field may be in this shape.
fn words(shape: &'static Shape, name: &str) -> &'static [&'static str] {
    match find(shape, name).map(|field| field.rule) {
        Some(Rule::Word(words)) => words,
        _ => &[],
    }
}

fn digest(text: &str) -> [u8; 32] {
    Sha256::digest(text).into()
}

/// One sign of base64 as its six bits.
fn six_bits(sign: u8) -> Option<u8> {
    Some(match sign {
        b'A'..=b'Z' => sign - b'A',
        b'a'..=b'z' => sign - b'a' + 26,
        b'0'..=b'9' => sign - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    })
}

/// Strict base64: whole groups of four, nothing between them, and no bits that are lost.
fn base64(text: &str) -> bool {
    let data = text.trim_end_matches('=').as_bytes();
    let lost = match text.len() - data.len() {
        0 => 0,
        1 => 0b11,
        2 => 0b1111,
        _ => return false,
    };
    text.len().is_multiple_of(4)
        && data.iter().all(|sign| six_bits(*sign).is_some())
        && data
            .last()
            .is_some_and(|last| six_bits(*last).is_some_and(|bits| bits & lost == 0))
}

/// What the first bytes of a picture say, as its media type.
fn picture_type(data: &str) -> Option<&'static str> {
    let mut start = Vec::new();
    for four in data.as_bytes().chunks(4).take(4) {
        let bits = four.iter().fold(0, |bits: u32, sign| {
            bits << 6 | u32::from(six_bits(*sign).unwrap_or(0))
        });
        start.extend_from_slice(&bits.to_be_bytes()[1..]);
    }
    match start.as_slice() {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', b'7' | b'9', b'a', ..] => Some("image/gif"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P'] => Some("image/webp"),
        _ => None,
    }
}

/// The new text, in memory that belongs to no file system.
struct Out {
    file: File,
    written: usize,
    buffer: Vec<u8>,
}

impl Out {
    fn new() -> io::Result<Self> {
        let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
        // SAFETY: the name is a C string, and the call has no other memory argument.
        let fd = unsafe { libc::memfd_create(c"sandyard-model".as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // SAFETY: the descriptor is new, valid and owned only here.
            file: unsafe { File::from_raw_fd(fd) },
            written: 0,
            buffer: Vec::with_capacity(PIECE),
        })
    }

    fn length(&self) -> usize {
        self.written + self.buffer.len()
    }

    fn cut(&mut self, length: usize) -> io::Result<()> {
        if length < self.written {
            self.file.set_len(length as u64)?;
            self.file.seek(SeekFrom::Start(length as u64))?;
            self.written = length;
        }
        self.buffer.truncate(length - self.written);
        Ok(())
    }

    /// Nobody can write to it, shorten it, lengthen it or take these seals off any more.
    fn sealed(mut self) -> io::Result<(File, usize)> {
        self.flush()?;
        self.file.rewind()?;
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        // SAFETY: the descriptor is open, and the call takes only numbers.
        if unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_ADD_SEALS, seals) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((self.file, self.written))
    }
}

impl Write for Out {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.buffer.len() + bytes.len() > PIECE {
            self.flush()?;
        }
        if bytes.len() > PIECE {
            self.file.write_all(bytes)?;
            self.written += bytes.len();
        } else {
            self.buffer.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.write_all(&self.buffer)?;
        self.written += self.buffer.len();
        self.buffer.clear();
        Ok(())
    }
}
