//! The frames on the link between the supervisor and the starter: a kind, a channel and up to
//! 64 KiB of data, with a window for each channel.
//!
//! Only the supervisor and the starter hold the two ends of this Unix connection. Channel `0`
//! belongs to the main command of the run; every later channel (`1..=u32::MAX`) carries either
//! one `open exec` child (whose input and output travel over its own terminal or pipes handed
//! over with `SCM_RIGHTS`), one `open port` stream to `127.0.0.1:PORT` in the yard's network, or one
//! `open import` stream to the process in the yard that stores the owner's commits in the copy.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString, OsString};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixStream;
use std::ptr;
use std::time::{Duration, Instant};

use crate::types::{Refusal, RefusalKind, SandyardResult};

/// Fixed frame header length: 1 byte kind, 4 bytes big-endian channel, 4 bytes big-endian length.
pub const HEADER_BYTES: usize = 9;

/// Largest payload carried in a single frame (64 KiB).
pub const MAX_FRAME_DATA: usize = 64 * 1024;

/// Per-channel flow-control window (256 KiB). One stalled receiver can hold at most this many
/// bytes in memory before the sender stops reading from that channel's stream, leaving the shared
/// link free for every other channel.
pub const CHANNEL_WINDOW: usize = 256 * 1024;

/// Channel reserved for the run's initial command.
pub const AGENT_CHANNEL: u32 = 0;

/// Minimum drained bytes before returning a batched `Window` credit while more bytes still wait.
const WINDOW_BATCH: usize = 32 * 1024;

/// Outbound queue water-mark on the shared link above which port channels pause reading new data
/// until queued bytes flush, keeping control frames responsive.
const OUTBOUND_DATA_HIGH_WATER: usize = 256 * 1024;

/// Maximum descriptors buffered ahead of unparsed frames on the link.
const MAX_BUFFERED_FDS: usize = 32;

/// Descriptors of one [`Frame::OpenExec`]: its input and its two outputs.
const EXEC_FDS: usize = 3;

/// Bound on non-blocking loopback `connect` completion inside the yard.
const PORT_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

/// Bound on waiting for `TIOCOUTQ` (`SIOCOUTQ`) to shrink before closing after an abrupt `Close`.
const RESET_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Poll interval returned by `next_timeout` while waiting for `TIOCOUTQ` to reach 0.
const RESET_DRAIN_TICK: Duration = Duration::from_millis(20);

/// Maximum unparsed bytes buffered inside [`FrameLink::read_available`] during one drain pass so a
/// burst on the socket cannot grow `in_bytes` without bound before frames are parsed.
const MAX_INBOUND_BUFFER: usize = 8 * (HEADER_BYTES + MAX_FRAME_DATA);

/// Internal argument marker passed after `internal-starter --` when `execve` launches the fresh
/// zero-secret loopback dialer image.
pub(crate) const INTERNAL_DIAL_FLAG: &str = "--sandyard-internal-dial";

fn broken(reason: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InternalError, reason)
}

fn failed(what: &str) -> impl Fn(io::Error) -> Refusal {
    move |e| broken(format!("Could not {what}: {e}."))
}

/// Wire kind of one frame on the starter link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    OpenExec = 1,
    OpenPort = 2,
    Opened = 3,
    OpenFailed = 4,
    Data = 5,
    Window = 6,
    HalfClose = 7,
    Close = 8,
    Exit = 9,
    OpenImport = 10,
}

impl FrameKind {
    fn from_byte(byte: u8) -> SandyardResult<Self> {
        match byte {
            1 => Ok(Self::OpenExec),
            2 => Ok(Self::OpenPort),
            3 => Ok(Self::Opened),
            4 => Ok(Self::OpenFailed),
            5 => Ok(Self::Data),
            6 => Ok(Self::Window),
            7 => Ok(Self::HalfClose),
            8 => Ok(Self::Close),
            9 => Ok(Self::Exit),
            10 => Ok(Self::OpenImport),
            _ => Err(broken("The starter link carried an unknown frame kind.")),
        }
    }
}

/// One typed frame exchanged between the supervisor and the starter.
#[derive(Debug)]
pub enum Frame {
    /// Supervisor to starter (`channel != 0`), with `(stdin, stdout, stderr)` attached.
    OpenExec {
        channel: u32,
        command: Vec<OsString>,
        stdio: [OwnedFd; 3],
    },
    /// Supervisor to starter (`channel != 0`): connect to `127.0.0.1:port` in the yard.
    OpenPort { channel: u32, port: u16 },
    /// Supervisor to starter (`channel != 0`): start the import that `request` describes. The bundle
    /// and the answers follow as `Data` in the same window as every other stream.
    OpenImport { channel: u32, request: Vec<u8> },
    /// Starter to supervisor (`channel != 0`): `OpenExec`, `OpenPort` or `OpenImport` is ready.
    Opened { channel: u32 },
    /// Starter to supervisor (`channel != 0`): opening a channel failed with `errno`.
    OpenFailed { channel: u32, errno: i32 },
    /// Bidirectional (`channel != 0`): `1..=MAX_FRAME_DATA` bytes of stream data.
    Data { channel: u32, data: Vec<u8> },
    /// Bidirectional (`channel != 0`): returns `credit` drained bytes to the sender's window.
    Window { channel: u32, credit: u32 },
    /// Bidirectional (`channel != 0`): EOF on the sender's write half.
    HalfClose { channel: u32 },
    /// Bidirectional (`channel != 0`): closes the channel immediately.
    Close { channel: u32 },
    /// Starter to supervisor: child exit code (`channel == 0` for the agent, `!= 0` for `exec`).
    Exit { channel: u32, code: i32 },
    /// The main command died from this signal.
    AgentSignal(i32),
    /// The main command could not be executed (126 or 127).
    AgentNotStarted(i32),
}

impl Frame {
    pub fn channel(&self) -> u32 {
        match self {
            Self::OpenExec { channel, .. }
            | Self::OpenPort { channel, .. }
            | Self::OpenImport { channel, .. }
            | Self::Opened { channel }
            | Self::OpenFailed { channel, .. }
            | Self::Data { channel, .. }
            | Self::Window { channel, .. }
            | Self::HalfClose { channel }
            | Self::Close { channel }
            | Self::Exit { channel, .. } => *channel,
            Self::AgentSignal(_) | Self::AgentNotStarted(_) => AGENT_CHANNEL,
        }
    }
}

/// Encodes `command` into length-prefixed arguments, rejecting empty commands and NUL bytes.
pub fn encode_exec_command(command: &[OsString]) -> SandyardResult<Vec<u8>> {
    if command.is_empty() {
        return Err(Refusal::new(
            RefusalKind::InvalidCommand,
            "There is no command to start.",
        ));
    }
    let count = u32::try_from(command.len()).map_err(|_| {
        Refusal::new(
            RefusalKind::InvalidCommand,
            "The command has too many words.",
        )
    })?;
    let mut out = Vec::new();
    out.extend_from_slice(&count.to_be_bytes());
    for word in command {
        let bytes = word.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "A word of the command contains a NUL byte.",
            ));
        }
        let len = u32::try_from(bytes.len()).map_err(|_| {
            Refusal::new(
                RefusalKind::InvalidCommand,
                "A word of the command is too long.",
            )
        })?;
        if out.len().saturating_add(4).saturating_add(bytes.len()) > MAX_FRAME_DATA {
            return Err(Refusal::new(
                RefusalKind::InvalidCommand,
                "The command is too long for one frame.",
            ));
        }
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Decodes an `OpenExec` payload produced by [`encode_exec_command`].
pub fn decode_exec_command(payload: &[u8]) -> SandyardResult<Vec<OsString>> {
    let Some((&count_bytes, mut rest)) = payload.split_first_chunk::<4>() else {
        return Err(broken("An exec frame is too short."));
    };
    let count = u32::from_be_bytes(count_bytes) as usize;
    if count == 0 || count > MAX_FRAME_DATA / 4 {
        return Err(broken("An exec frame has an invalid argument count."));
    }
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let Some((&len_bytes, after_len)) = rest.split_first_chunk::<4>() else {
            return Err(broken("An exec frame ended inside an argument header."));
        };
        let len = u32::from_be_bytes(len_bytes) as usize;
        if after_len.len() < len {
            return Err(broken("An exec frame ended inside an argument."));
        }
        let (word, tail) = after_len.split_at(len);
        if word.contains(&0) {
            return Err(broken("An exec frame carried a NUL byte."));
        }
        out.push(OsString::from_vec(word.to_vec()));
        rest = tail;
    }
    if !rest.is_empty() {
        return Err(broken("An exec frame carried trailing bytes."));
    }
    Ok(out)
}

/// Validates a 9-byte header before waiting for or allocating its payload.
pub fn parse_header(head: [u8; HEADER_BYTES]) -> SandyardResult<(FrameKind, u32, usize)> {
    let kind = FrameKind::from_byte(head[0])?;
    let channel = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let length = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) as usize;
    if length > MAX_FRAME_DATA {
        return Err(broken("The starter link carried a frame above 64 KiB."));
    }
    let valid = match kind {
        FrameKind::OpenExec => channel != AGENT_CHANNEL && length >= 4,
        FrameKind::OpenPort => channel != AGENT_CHANNEL && length == 2,
        FrameKind::Opened | FrameKind::HalfClose | FrameKind::Close => {
            channel != AGENT_CHANNEL && length == 0
        }
        FrameKind::OpenFailed => channel != AGENT_CHANNEL && length == 4,
        FrameKind::Data | FrameKind::OpenImport => channel != AGENT_CHANNEL && length >= 1,
        FrameKind::Window => channel != AGENT_CHANNEL && length == 4,
        FrameKind::Exit if channel == AGENT_CHANNEL => length == 5,
        FrameKind::Exit => length == 4,
    };
    if !valid {
        return Err(broken(
            "The starter link carried a frame with an invalid channel or length.",
        ));
    }
    Ok((kind, channel, length))
}

// Only channel zero prefixes the signed big-endian value with a cause.
const EXITED: u8 = 0;
const SIGNALED: u8 = 1;
const NOT_STARTED: u8 = 2;

fn agent_payload(tag: u8, value: i32) -> Vec<u8> {
    let mut payload = vec![tag];
    payload.extend(value.to_be_bytes());
    payload
}

fn encode_frame(frame: Frame) -> SandyardResult<(Vec<u8>, Vec<OwnedFd>)> {
    let (kind, channel, payload, fds) = match frame {
        Frame::OpenExec {
            channel,
            command,
            stdio,
        } => {
            if channel == AGENT_CHANNEL {
                return Err(broken("An exec frame may not use channel 0."));
            }
            let payload = encode_exec_command(&command)?;
            (FrameKind::OpenExec, channel, payload, Vec::from(stdio))
        }
        Frame::OpenPort { channel, port } => {
            if channel == AGENT_CHANNEL || port == 0 {
                return Err(broken("A port frame needs a non-zero channel and port."));
            }
            (
                FrameKind::OpenPort,
                channel,
                port.to_be_bytes().to_vec(),
                Vec::new(),
            )
        }
        Frame::OpenImport { channel, request } => {
            if channel == AGENT_CHANNEL || request.is_empty() || request.len() > MAX_FRAME_DATA {
                return Err(broken("An import frame has an invalid channel or size."));
            }
            (FrameKind::OpenImport, channel, request, Vec::new())
        }
        Frame::Opened { channel } => (FrameKind::Opened, channel, Vec::new(), Vec::new()),
        Frame::OpenFailed { channel, errno } => (
            FrameKind::OpenFailed,
            channel,
            errno.to_be_bytes().to_vec(),
            Vec::new(),
        ),
        Frame::Data { channel, data } => {
            if channel == AGENT_CHANNEL || data.is_empty() || data.len() > MAX_FRAME_DATA {
                return Err(broken("A data frame has an invalid channel or size."));
            }
            (FrameKind::Data, channel, data, Vec::new())
        }
        Frame::Window { channel, credit } => {
            if channel == AGENT_CHANNEL || credit == 0 || credit as usize > CHANNEL_WINDOW {
                return Err(broken("A window frame has an invalid channel or credit."));
            }
            (
                FrameKind::Window,
                channel,
                credit.to_be_bytes().to_vec(),
                Vec::new(),
            )
        }
        Frame::HalfClose { channel } => (FrameKind::HalfClose, channel, Vec::new(), Vec::new()),
        Frame::Close { channel } => (FrameKind::Close, channel, Vec::new(), Vec::new()),
        Frame::AgentSignal(signal) => (
            FrameKind::Exit,
            AGENT_CHANNEL,
            agent_payload(SIGNALED, signal),
            Vec::new(),
        ),
        Frame::AgentNotStarted(code) => (
            FrameKind::Exit,
            AGENT_CHANNEL,
            agent_payload(NOT_STARTED, code),
            Vec::new(),
        ),
        Frame::Exit {
            channel: AGENT_CHANNEL,
            code,
        } => (
            FrameKind::Exit,
            AGENT_CHANNEL,
            agent_payload(EXITED, code),
            Vec::new(),
        ),
        Frame::Exit { channel, code } => (
            FrameKind::Exit,
            channel,
            code.to_be_bytes().to_vec(),
            Vec::new(),
        ),
    };
    let mut bytes = Vec::with_capacity(HEADER_BYTES + payload.len());
    bytes.push(kind as u8);
    bytes.extend_from_slice(&channel.to_be_bytes());
    bytes.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&payload);
    parse_header(*bytes.first_chunk::<HEADER_BYTES>().expect("frame header"))?;
    Ok((bytes, fds))
}

#[derive(Debug)]
struct OutboundFrame {
    bytes: Vec<u8>,
    offset: usize,
    fds: Vec<OwnedFd>,
}

/// Non-blocking framed Unix connection carrying bytes and `SCM_RIGHTS` descriptors.
#[derive(Debug)]
pub struct FrameLink {
    socket: UnixStream,
    in_bytes: Vec<u8>,
    /// Cumulative stream offset of `in_bytes[0]`.
    parsed_pos: u64,
    /// Received descriptors tagged with the exact stream byte offset at which `recvmsg` delivered them.
    in_fds: VecDeque<(u64, OwnedFd)>,
    out: VecDeque<OutboundFrame>,
    out_bytes: usize,
    eof: bool,
    /// How many bytes one read may leave waiting for the parser: [`MAX_INBOUND_BUFFER`].
    read_cap: usize,
}

impl FrameLink {
    /// Ends the connection at once, also while a child of another test still holds its socket.
    #[cfg(test)]
    pub(crate) fn hang_up(self) {
        self.socket.shutdown(std::net::Shutdown::Both).unwrap();
    }

    /// Makes one read as small as a socket of a test can fill it. The largest frame of the test
    /// must fit into it.
    #[cfg(test)]
    pub(crate) fn set_read_cap(&mut self, bytes: usize) {
        self.read_cap = bytes;
    }

    /// How many bytes of whole frames this side has taken out so far.
    #[cfg(test)]
    pub(crate) fn parsed(&self) -> u64 {
        self.parsed_pos
    }

    pub fn new(socket: UnixStream) -> SandyardResult<Self> {
        socket
            .set_nonblocking(true)
            .map_err(failed("configure the starter link"))?;
        Ok(Self {
            socket,
            in_bytes: Vec::new(),
            parsed_pos: 0,
            in_fds: VecDeque::new(),
            out: VecDeque::new(),
            out_bytes: 0,
            eof: false,
            read_cap: MAX_INBOUND_BUFFER,
        })
    }

    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }

    pub fn poll_events(&self) -> libc::c_short {
        let mut events = 0;
        if !self.eof {
            events |= libc::POLLIN;
        }
        if !self.out.is_empty() {
            events |= libc::POLLOUT;
        }
        events
    }

    pub fn wants_write(&self) -> bool {
        !self.out.is_empty()
    }

    pub fn outbound_bytes(&self) -> usize {
        self.out_bytes
    }

    pub fn is_eof(&self) -> bool {
        self.eof
    }

    pub fn enqueue(&mut self, frame: Frame) -> SandyardResult<()> {
        let (bytes, fds) = encode_frame(frame)?;
        self.out_bytes += bytes.len();
        self.out.push_back(OutboundFrame {
            bytes,
            offset: 0,
            fds,
        });
        Ok(())
    }

    /// Writes as many queued frames as the non-blocking socket takes at once.
    pub fn flush(&mut self) -> SandyardResult<()> {
        if !self.flush_or_closed()? {
            return Err(failed("write to the starter link")(io::Error::from(
                ErrorKind::BrokenPipe,
            )));
        }
        Ok(())
    }

    /// Writes queued outbound frames, returning `Ok(false)` on `BrokenPipe` so a caller that also
    /// receives frames can drain `Frame::Exit` before deciding whether the peer ended cleanly.
    pub fn flush_or_closed(&mut self) -> SandyardResult<bool> {
        while let Some(front) = self.out.front_mut() {
            let slice = &front.bytes[front.offset..];
            let sent = if front.fds.is_empty() {
                send_bytes(self.socket.as_raw_fd(), slice)
            } else {
                send_bytes_with_fds(self.socket.as_raw_fd(), slice, &front.fds)
            };
            match sent {
                Ok(0) => return Err(broken("The starter link wrote zero bytes.")),
                Ok(n) => {
                    // Any attached descriptors travelled with the first chunk of this frame.
                    front.fds.clear();
                    front.offset += n;
                    self.out_bytes -= n;
                    if front.offset == front.bytes.len() {
                        self.out.pop_front();
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {
                    return Ok(true);
                }
                // The `ConnectionReset` half is kept for safety only. On Linux an `AF_UNIX` write
                // to a closed peer gives `BrokenPipe`, and the reset shows up only when reading,
                // so this arm may never run on the starter link. A write does report a reset on
                // other socket kinds - e.g. TCP whose peer sent `RST` fails the write with
                // `ConnectionReset` - and `Ok(false)` then still lets the caller drain
                // `Frame::Exit` and fail closed, as for `BrokenPipe`.
                Err(e)
                    if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(failed("write to the starter link")(e)),
            }
        }
        Ok(true)
    }

    /// Queues once more, as one piece, every exit frame that `other` has not sent whole. The last
    /// one comes first: that is the one of the main command, and the first always finds room.
    pub fn repeat_unsent_exits(&mut self, other: &Self) {
        let exits = other.out.iter().rev();
        let exits = exits.filter(|frame| frame.bytes[0] == FrameKind::Exit as u8);
        let bytes: Vec<u8> = exits.flat_map(|frame| frame.bytes.clone()).collect();
        if !bytes.is_empty() {
            self.out_bytes += bytes.len();
            self.out.push_back(OutboundFrame {
                bytes,
                offset: 0,
                fds: Vec::new(),
            });
        }
    }

    /// True when the starter closed the link in the middle of a frame, as it does when it ends
    /// while the link is full. What has come must be the beginning of a frame that it may send.
    pub fn is_cut_off(&self) -> bool {
        use FrameKind::{OpenExec, OpenImport, OpenPort};
        let kind = self
            .in_bytes
            .first()
            .map(|kind| FrameKind::from_byte(*kind));
        self.eof
            && self.in_fds.is_empty()
            && matches!(kind, Some(Ok(kind)) if !matches!(kind, OpenExec | OpenPort | OpenImport))
            && self.in_bytes.first_chunk().is_none_or(|head| {
                parse_header(*head)
                    .is_ok_and(|(_, _, length)| self.in_bytes.len() < HEADER_BYTES + length)
            })
    }

    /// Drops the beginning of a frame whose rest never comes.
    pub fn forget_cut_off(&mut self) {
        self.in_bytes.clear();
    }

    /// True while something has come that is no whole frame.
    pub fn has_rest(&self) -> bool {
        !self.in_bytes.is_empty() || !self.in_fds.is_empty()
    }

    /// Drops unsent outbound frames after the link's peer has closed.
    pub fn discard_outbound(&mut self) {
        self.out.clear();
        self.out_bytes = 0;
    }

    /// Flushes all queued frames within `timeout` (used when sending the final exit frame).
    pub fn flush_blocking(&mut self, timeout: Duration) -> SandyardResult<()> {
        let deadline = Instant::now() + timeout;
        while self.wants_write() {
            self.flush()?;
            if !self.wants_write() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(broken("Timed out flushing the starter link."));
            }
            let mut pfd = [libc::pollfd {
                fd: self.socket.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            }];
            crate::terminal::wait(&mut pfd, Some(left), None)?;
        }
        Ok(())
    }

    /// Reads available bytes and descriptors from the non-blocking socket via `recvmsg`, stopping
    /// once `in_bytes` reaches [`MAX_INBOUND_BUFFER`] so callers parse frames with bounded memory.
    /// It also stops before the descriptors of one more exec could pass [`MAX_BUFFERED_FDS`].
    pub fn read_available(&mut self) -> SandyardResult<()> {
        if self.eof {
            return Ok(());
        }
        let mut scratch = vec![0u8; HEADER_BYTES + MAX_FRAME_DATA];
        while self.in_bytes.len() < self.read_cap && !self.waits_for_parser() {
            let cap = (self.read_cap - self.in_bytes.len()).min(scratch.len());
            match recv_bytes_and_fds(self.socket.as_raw_fd(), &mut scratch[..cap]) {
                Ok((0, fds)) => {
                    drop(fds);
                    self.eof = true;
                    return Ok(());
                }
                Ok((n, fds)) => {
                    // On Linux `AF_UNIX` stream sockets, `unix_stream_read_generic` may coalesce
                    // preceding plain chunks before a chunk carrying `SCM_RIGHTS`, and always
                    // stops immediately after the chunk that carried `SCM_RIGHTS`. Thus the last
                    // byte returned by `recvmsg` belongs to the exact frame that sent `fds`.
                    let last_byte = self.parsed_pos + (self.in_bytes.len() + n - 1) as u64;
                    if self.in_fds.len().saturating_add(fds.len()) > MAX_BUFFERED_FDS {
                        return Err(broken(
                            "The starter link carried too many open descriptors.",
                        ));
                    }
                    for fd in fds {
                        self.in_fds.push_back((last_byte, fd));
                    }
                    self.in_bytes.extend_from_slice(&scratch[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(()),
                // When the peer exits while outbound frames remain unread in its receive queue,
                // Linux sets `ConnectionReset` after queued inbound data. Mark EOF so
                // `StarterLink` can parse any buffered `Frame::Exit` first and fail closed if none
                // arrived.
                Err(e) if e.kind() == ErrorKind::ConnectionReset => {
                    self.eof = true;
                    return Ok(());
                }
                Err(e) => return Err(failed("read from the starter link")(e)),
            }
        }
        Ok(())
    }

    /// True when `read_available` filled the bounded input buffer, with bytes or with descriptors,
    /// and more may still wait on the socket once parsed frames are drained.
    pub fn hit_read_cap(&self) -> bool {
        !self.eof && (self.in_bytes.len() >= self.read_cap || self.waits_for_parser())
    }

    /// True when one more exec could bring too many descriptors, and [`Self::next_frame`] can take
    /// some out first. Without a whole frame it cannot. Then the reading goes on, and what passes
    /// [`MAX_BUFFERED_FDS`] is an error.
    fn waits_for_parser(&self) -> bool {
        self.in_fds.len() + EXEC_FDS > MAX_BUFFERED_FDS
            && self.in_bytes.first_chunk().is_some_and(|head| {
                parse_header(*head)
                    .is_ok_and(|(_, _, length)| self.in_bytes.len() >= HEADER_BYTES + length)
            })
    }

    /// True when the other side can write nothing more: it has closed the connection or its
    /// sending half. What waits in the socket is then all that ever comes, so reading it to its
    /// end takes a bounded time. The kernel says this, and the other side cannot take it back.
    pub fn peer_has_ended(&self) -> bool {
        if self.eof {
            return true;
        }
        let mut files = [crate::terminal::watch(Some(&self.socket), libc::POLLRDHUP)];
        let ended = libc::POLLHUP | libc::POLLRDHUP;
        crate::terminal::wait(&mut files, Some(Duration::ZERO), None).is_ok()
            && files[0].revents & ended != 0
    }

    /// Parses and returns the next complete frame from the input buffer, if one has arrived.
    pub fn next_frame(&mut self) -> SandyardResult<Option<Frame>> {
        let Some(&head) = self.in_bytes.first_chunk::<HEADER_BYTES>() else {
            if self
                .in_fds
                .front()
                .is_some_and(|(pos, _)| *pos < self.parsed_pos)
            {
                return Err(broken(
                    "The starter link carried descriptors without a frame.",
                ));
            }
            if self.eof && (!self.in_bytes.is_empty() || !self.in_fds.is_empty()) {
                return Err(broken("The starter link ended inside a partial frame."));
            }
            return Ok(None);
        };
        let (kind, channel, length) = parse_header(head)?;
        let frame_start = self.parsed_pos;
        let total = HEADER_BYTES + length;
        let frame_end = frame_start + total as u64;
        if kind != FrameKind::OpenExec
            && self.in_fds.front().is_some_and(|(pos, _)| *pos < frame_end)
        {
            return Err(broken(
                "The starter link attached descriptors to a frame that takes none.",
            ));
        }
        if self.in_bytes.len() < total {
            if self.eof {
                return Err(broken("The starter link ended inside a partial frame."));
            }
            return Ok(None);
        }
        let mut attached = Vec::new();
        let mut batch_pos = None;
        while self.in_fds.front().is_some_and(|(pos, _)| *pos < frame_end) {
            let (pos, fd) = self.in_fds.pop_front().expect("checked front");
            if pos < frame_start || *batch_pos.get_or_insert(pos) != pos {
                return Err(broken(
                    "The starter link attached descriptors across frame boundaries.",
                ));
            }
            attached.push(fd);
        }

        let payload = self.in_bytes[HEADER_BYTES..total].to_vec();
        self.in_bytes.drain(..total);
        self.parsed_pos = frame_end;

        if kind != FrameKind::OpenExec && !attached.is_empty() {
            return Err(broken(
                "The starter link attached descriptors to a non-exec frame.",
            ));
        }

        let frame = match kind {
            FrameKind::OpenExec => {
                let stdio: [OwnedFd; 3] = attached.try_into().map_err(|_| {
                    broken("An exec frame did not carry exactly three descriptors.")
                })?;
                let command = decode_exec_command(&payload)?;
                Frame::OpenExec {
                    channel,
                    command,
                    stdio,
                }
            }
            FrameKind::OpenPort => {
                let port = u16::from_be_bytes([payload[0], payload[1]]);
                if port == 0 {
                    return Err(broken("A port frame named port 0."));
                }
                Frame::OpenPort { channel, port }
            }
            FrameKind::OpenImport => Frame::OpenImport {
                channel,
                request: payload,
            },
            FrameKind::Opened => Frame::Opened { channel },
            FrameKind::OpenFailed => {
                let errno = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Frame::OpenFailed { channel, errno }
            }
            FrameKind::Data => Frame::Data {
                channel,
                data: payload,
            },
            FrameKind::Window => {
                let credit = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if credit == 0 || credit as usize > CHANNEL_WINDOW {
                    return Err(broken("A window frame carried an invalid credit."));
                }
                Frame::Window { channel, credit }
            }
            FrameKind::HalfClose => Frame::HalfClose { channel },
            FrameKind::Close => Frame::Close { channel },
            FrameKind::Exit if channel == AGENT_CHANNEL => {
                let value = i32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
                match (payload[0], value) {
                    (EXITED, 0..=255) => Frame::Exit {
                        channel,
                        code: value,
                    },
                    (SIGNALED, 1..=64) => Frame::AgentSignal(value),
                    (NOT_STARTED, 126 | 127) => Frame::AgentNotStarted(value),
                    _ => return Err(broken("The starter sent an invalid agent status.")),
                }
            }
            FrameKind::Exit => {
                let code = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                Frame::Exit { channel, code }
            }
        };
        Ok(Some(frame))
    }
}

fn send_bytes(fd: RawFd, data: &[u8]) -> io::Result<usize> {
    // SAFETY: `fd` is an open socket and `data` is a live slice of `data.len()` bytes.
    let rc = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

fn send_bytes_with_fds(fd: RawFd, data: &[u8], fds: &[OwnedFd]) -> io::Result<usize> {
    let raw_fds: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    let fd_bytes = size_of_val(raw_fds.as_slice());
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: `CMSG_SPACE` is plain integer arithmetic.
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes as u32) } as usize;
    let mut control = vec![0usize; cmsg_space.div_ceil(size_of::<usize>())];
    // SAFETY: `iov` and `control` are live, aligned, and sized for `raw_fds.len()` descriptors.
    let rc = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space;
        let hdr = libc::CMSG_FIRSTHDR(&raw const msg);
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        (*hdr).cmsg_len = libc::CMSG_LEN(fd_bytes as u32) as usize;
        ptr::copy_nonoverlapping(raw_fds.as_ptr().cast(), libc::CMSG_DATA(hdr), fd_bytes);
        libc::sendmsg(fd, &raw const msg, libc::MSG_NOSIGNAL)
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

/// Low-level `recvmsg(..., MSG_CMSG_CLOEXEC)` returning bytes read and any received descriptors.
/// Fails closed if `MSG_CTRUNC` indicates ancillary truncation.
pub(crate) fn recv_bytes_and_fds(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0usize; 16];
    let mut fds = Vec::new();
    // SAFETY: `iov` and `control` are live stack/slice buffers of the declared lengths, and every
    // received file descriptor is wrapped in `OwnedFd` at most once.
    let (n, flags) = unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of_val(&control);
        let rc = libc::recvmsg(fd, &raw mut msg, libc::MSG_CMSG_CLOEXEC);
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut hdr = libc::CMSG_FIRSTHDR(&raw const msg);
        while !hdr.is_null() {
            if ((*hdr).cmsg_level, (*hdr).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                let bytes = (*hdr).cmsg_len - libc::CMSG_LEN(0) as usize;
                let base = libc::CMSG_DATA(hdr).cast::<RawFd>();
                for i in 0..bytes / size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(base.add(i).read_unaligned()));
                }
            }
            hdr = libc::CMSG_NXTHDR(&raw const msg, hdr);
        }
        (rc as usize, msg.msg_flags)
    };
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "ancillary descriptor data was truncated",
        ));
    }
    Ok((n, fds))
}

// ---------------------------------------------------------------------------
// Per-channel non-blocking stream multiplexer (`open port`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortState {
    Dialing {
        pid: libc::pid_t,
        port: u16,
        deadline: Instant,
    },
    Connected,
}

#[derive(Debug, Clone, Copy)]
struct ResetDrain {
    last_outq: usize,
    stall_deadline: Instant,
}

#[derive(Debug)]
struct PortChannel {
    fd: OwnedFd,
    state: PortState,
    send_window: usize,
    recv_allowance: usize,
    recv_buf: VecDeque<u8>,
    uncredited: usize,
    local_read_eof: bool,
    /// Set once `poll` reports `POLLHUP` or `POLLERR` after `local_read_eof`, so `push_poll_fds`
    /// parks the descriptor (`-1`) while `recv_buf` is empty instead of spinning or sending `Close`.
    local_hung_up: bool,
    peer_sent_eof: bool,
    wrote_eof: bool,
    /// Set once the peer sent `Close` while the channel stays open locally: either after
    /// `HalfClose` (untimed `recv_buf` drain until `SHUT_WR`, `close_channel`, hang-up, or run
    /// end) or without `HalfClose` while waiting on `reset_drain`.
    peer_sent_close: bool,
    /// Pending TCP reset after `Close` without `HalfClose`: `recv_buf` is dropped, nothing is
    /// read or buffered, and `PortMux` waits until `TIOCOUTQ` reaches 0 or `RESET_DRAIN_TIMEOUT`
    /// passes without progress (or `POLLHUP`/`POLLERR` or `close_channel` ends the wait at once).
    /// Only when `TIOCOUTQ` reaches 0 does it close with `SO_LINGER { l_onoff: 1, l_linger: 0 }`;
    /// `close_channel` (including `unpublish`), an expired wait (where the kernel keeps delivering
    /// only if nothing unread waits locally), and `AF_UNIX` peers (where Linux ignores
    /// `SO_LINGER`) close plainly and can still end cleanly.
    reset_drain: Option<ResetDrain>,
}

impl PortChannel {
    fn connected(fd: OwnedFd) -> SandyardResult<Self> {
        set_nonblocking_fd(fd.as_raw_fd())?;
        Ok(Self {
            fd,
            state: PortState::Connected,
            send_window: CHANNEL_WINDOW,
            recv_allowance: CHANNEL_WINDOW,
            recv_buf: VecDeque::new(),
            uncredited: 0,
            local_read_eof: false,
            local_hung_up: false,
            peer_sent_eof: false,
            wrote_eof: false,
            peer_sent_close: false,
            reset_drain: None,
        })
    }

    fn dialing(rx_fd: OwnedFd, pid: libc::pid_t, port: u16, deadline: Instant) -> Self {
        Self {
            fd: rx_fd,
            state: PortState::Dialing {
                pid,
                port,
                deadline,
            },
            send_window: CHANNEL_WINDOW,
            recv_allowance: CHANNEL_WINDOW,
            recv_buf: VecDeque::new(),
            uncredited: 0,
            local_read_eof: false,
            local_hung_up: false,
            peer_sent_eof: false,
            wrote_eof: false,
            peer_sent_close: false,
            reset_drain: None,
        }
    }

    fn poll_events(&self, link_outbound_bytes: usize) -> libc::c_short {
        match self.state {
            PortState::Dialing { .. } => libc::POLLIN,
            PortState::Connected => {
                let mut ev = 0;
                if !self.local_read_eof
                    && !self.peer_sent_close
                    && self.send_window > 0
                    && link_outbound_bytes < OUTBOUND_DATA_HIGH_WATER
                {
                    ev |= libc::POLLIN;
                }
                if !self.recv_buf.is_empty() {
                    ev |= libc::POLLOUT;
                }
                ev
            }
        }
    }

    fn is_finished(&self) -> bool {
        self.state == PortState::Connected
            && self.wrote_eof
            && self.recv_buf.is_empty()
            && (self.local_read_eof || self.peer_sent_close)
    }
}

impl Drop for PortChannel {
    fn drop(&mut self) {
        if let PortState::Dialing { pid, .. } = self.state {
            let _ = kill_and_try_reap_dialer(pid);
        }
    }
}

pub(crate) fn set_nonblocking_fd(fd: RawFd) -> SandyardResult<()> {
    // SAFETY: `F_GETFL` and `F_SETFL` take plain integer flags on an open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(failed("inspect stream flags")(io::Error::last_os_error()));
    }
    // SAFETY: `fd` is valid and `flags | O_NONBLOCK` is a plain integer bitmask.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if rc < 0 {
        return Err(failed("set stream non-blocking")(io::Error::last_os_error()));
    }
    Ok(())
}

/// Configures `SO_LINGER { l_onoff: 1, l_linger: 0 }` so closing a TCP socket sends `RST` instead
/// of `FIN` (discarding bytes still queued in the kernel; ignored by Linux on `AF_UNIX` streams).
pub(crate) fn reset_socket(fd: &OwnedFd) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `fd` is an open socket and `linger` is a live `libc::linger` of matching size.
    let _ = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    };
}

/// Returns unsent/unacknowledged bytes queued in the kernel send buffer (`TIOCOUTQ` / `SIOCOUTQ`).
fn socket_unsent_bytes(fd: &OwnedFd) -> Option<usize> {
    let mut outq: libc::c_int = 0;
    // SAFETY: `fd` is an open socket and `TIOCOUTQ` writes one `c_int` into `outq`.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCOUTQ, &raw mut outq) };
    (rc == 0 && outq >= 0).then_some(outq as usize)
}

/// What one step of [`PortMux::pass_on`] has done and what it still waits for.
pub(crate) struct PassOn {
    /// Frames were queued.
    pub(crate) queued: bool,
    /// Something is still on its way: the peer has not given the whole window back, or a connection
    /// may have more, because it had something or because the full link has left it unread.
    pub(crate) waiting: bool,
    /// The connections to read again as soon as something comes and the link has taken its frames.
    pub(crate) readable: Vec<RawFd>,
}

/// Multiplexes non-blocking stream channels (`open port`) over one [`FrameLink`], enforcing a
/// separate [`CHANNEL_WINDOW`] per channel so a stalled reader never stops any other channel.
#[derive(Debug, Default)]
pub struct PortMux {
    channels: HashMap<u32, PortChannel>,
    order: Vec<u32>,
    /// Channels for which this side sent `Frame::Close` and is awaiting the peer's terminal
    /// `Frame::Close` (or `Frame::OpenFailed`) before retiring the channel ID, mapped to the
    /// channel's remaining `recv_allowance` so post-close `Data` cannot exceed the promised window.
    awaiting_close_ack: HashMap<u32, usize>,
    /// Executable path of `sandyard` on the starter side (`Some`), used to `execve` a fresh
    /// memory-wiped dialer process; `None` on the supervisor side.
    starter_exe: Option<CString>,
    /// Dialer child PIDs sent `SIGKILL` and awaiting non-blocking `waitpid(..., WNOHANG)`.
    pending_reap: Vec<libc::pid_t>,
    cursor: usize,
}

impl PortMux {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the starter-side port multiplexer configured to `execve` `starter_exe` for
    /// isolated loopback dialing.
    pub fn for_starter(starter_exe: CString) -> Self {
        let mut mux = Self::default();
        mux.starter_exe = Some(starter_exe);
        mux
    }

    pub fn len(&self) -> usize {
        self.channels.len()
    }

    pub fn is_empty(&self) -> bool {
        self.channels.is_empty()
    }

    pub fn has_channel(&self, channel: u32) -> bool {
        self.channels.contains_key(&channel)
    }

    /// True if `channel` is currently active or still awaiting its peer `Close` acknowledgement.
    pub fn is_in_use(&self, channel: u32) -> bool {
        self.channels.contains_key(&channel) || self.awaiting_close_ack.contains_key(&channel)
    }

    /// True if this side already initiated closing `channel` and is awaiting the peer's terminal
    /// `Close` or `OpenFailed` frame.
    pub fn is_awaiting_close_ack(&self, channel: u32) -> bool {
        self.awaiting_close_ack.contains_key(&channel)
    }

    /// Retires `channel` from `awaiting_close_ack` when `OpenFailed` arrives instead of `Close`.
    pub fn retire_open_failed(&mut self, channel: u32) -> bool {
        self.awaiting_close_ack.remove(&channel).is_some()
    }

    /// Unread bytes currently buffered in `channel`'s local receive queue, if active.
    pub fn buffered_recv_bytes(&self, channel: u32) -> Option<usize> {
        self.channels.get(&channel).map(|ch| ch.recv_buf.len())
    }

    /// Non-blockingly reaps any dialer child processes via `waitpid(..., WNOHANG)`.
    pub fn reap_finished_dialers(&mut self) {
        self.pending_reap.retain(|&pid| !try_reap_dialer(pid));
    }

    fn record_dialer_for_reap(&mut self, mut ch: PortChannel) {
        if let PortState::Dialing { pid, .. } = ch.state {
            ch.state = PortState::Connected;
            if !kill_and_try_reap_dialer(pid) {
                self.pending_reap.push(pid);
            }
        }
    }

    fn take_active(&mut self, channel: u32) -> Option<PortChannel> {
        let removed = self.channels.remove(&channel);
        if let Some(ch) = removed {
            self.order.retain(|&c| c != channel);
            Some(ch)
        } else {
            None
        }
    }

    fn initiate_close(&mut self, channel: u32, link: &mut FrameLink) -> SandyardResult<()> {
        if let Some(ch) = self.take_active(channel) {
            let peer_sent_close = ch.peer_sent_close;
            let remaining = if ch.peer_sent_eof {
                0
            } else {
                ch.recv_allowance
            };
            self.record_dialer_for_reap(ch);
            if !peer_sent_close {
                self.awaiting_close_ack.insert(channel, remaining);
            }
            link.enqueue(Frame::Close { channel })?;
        }
        Ok(())
    }

    /// Initiates two-way close for a port channel that was cancelled before being inserted into
    /// `channels` (for example when a caller disconnected before `Opened`, or a pending open was
    /// cancelled or timed out).
    pub fn close_aborted_open(&mut self, channel: u32, link: &mut FrameLink) -> SandyardResult<()> {
        if let std::collections::hash_map::Entry::Vacant(slot) =
            self.awaiting_close_ack.entry(channel)
        {
            slot.insert(CHANNEL_WINDOW);
            link.enqueue(Frame::Close { channel })?;
        }
        Ok(())
    }

    /// Registers an already-connected non-blocking stream socket under `channel`.
    pub fn insert_connected(&mut self, channel: u32, stream: OwnedFd) -> SandyardResult<()> {
        if channel == AGENT_CHANNEL || self.is_in_use(channel) {
            return Err(broken("Duplicate or reserved port channel."));
        }
        let ch = PortChannel::connected(stream)?;
        self.channels.insert(channel, ch);
        self.order.push(channel);
        Ok(())
    }

    /// Starter-side `open port`: connects to `127.0.0.1:port` ONLY via an isolated short-lived
    /// `execve`d dialer child so the starter process itself keeps `PR_SET_DUMPABLE = 0`
    /// permanently and the dialer runs in a fresh memory image with zero starter memory or files
    /// (independent of Yama `ptrace_scope`) while nono's seccomp-notify supervisor inspects the
    /// dialer's loopback `sockaddr_in`.
    pub fn connect_loopback(
        &mut self,
        channel: u32,
        port: u16,
        link: &mut FrameLink,
    ) -> SandyardResult<()> {
        if channel == AGENT_CHANNEL || port == 0 || self.is_in_use(channel) {
            return Err(broken("Invalid or duplicate channel for open port."));
        }
        self.reap_finished_dialers();
        let Some(starter_exe) = self.starter_exe.as_ref() else {
            return Err(broken("PortMux cannot dial without a starter executable."));
        };

        let mut pair = [-1; 2];
        // SAFETY: `pair` is a live 2-int stack buffer and `SOCK_CLOEXEC` sets close-on-exec.
        let pair_rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                pair.as_mut_ptr(),
            )
        };
        if pair_rc < 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            return link.enqueue(Frame::OpenFailed { channel, errno });
        }
        // SAFETY: `socketpair` created two fresh open descriptors owned solely here.
        let (parent_rx, child_tx) =
            unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };
        if set_nonblocking_fd(parent_rx.as_raw_fd()).is_err() {
            return link.enqueue(Frame::OpenFailed {
                channel,
                errno: libc::EIO,
            });
        }

        let mut port_buf = [0u8; 8];
        let port_len = write_u16_ascii(port, &mut port_buf);
        port_buf[port_len] = 0;
        let exe_ptr = starter_exe.as_ptr();
        let port_ptr = port_buf.as_ptr().cast::<libc::c_char>();
        let tx_raw = child_tx.as_raw_fd();

        // SAFETY: `internal-starter` is single-threaded, and the child branch performs zero heap
        // allocations, keeps `PR_SET_DUMPABLE == 0`, closes every starter descriptor via
        // `close_range`, and calls `execve` (or `_exit`) immediately.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            let errno = io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EAGAIN);
            return link.enqueue(Frame::OpenFailed { channel, errno });
        }
        if pid == 0 {
            exec_loopback_dialer_child(tx_raw, exe_ptr, port_ptr);
        }
        drop(child_tx);
        let deadline = Instant::now() + PORT_CONNECT_TIMEOUT;
        self.channels.insert(
            channel,
            PortChannel::dialing(parent_rx, pid, port, deadline),
        );
        self.order.push(channel);
        Ok(())
    }

    /// Closes `channel` locally and initiates the two-way `Frame::Close` handshake.
    pub fn close_channel(&mut self, channel: u32, link: &mut FrameLink) {
        let _ = self.initiate_close(channel, link);
    }

    /// Applies one incoming `Data`, `Window`, `HalfClose`, or `Close` frame to the matching port
    /// channel.
    pub fn handle_frame(&mut self, frame: Frame, link: &mut FrameLink) -> SandyardResult<()> {
        match frame {
            Frame::Data { channel, data } => {
                let Some(ch) = self.channels.get_mut(&channel) else {
                    if let Some(remaining) = self.awaiting_close_ack.get_mut(&channel) {
                        if data.len() > *remaining {
                            return Err(broken(
                                "Peer exceeded the per-channel flow-control window.",
                            ));
                        }
                        *remaining -= data.len();
                        return Ok(());
                    }
                    return Err(broken("Received data for an unknown channel."));
                };
                if ch.state != PortState::Connected || ch.peer_sent_eof || ch.peer_sent_close {
                    return Err(broken(
                        "Received data on a channel that is not open for data.",
                    ));
                }
                if data.len() > ch.recv_allowance {
                    return Err(broken("Peer exceeded the per-channel flow-control window."));
                }
                ch.recv_allowance -= data.len();
                ch.recv_buf.extend(&data);
                self.flush_channel_recv(channel, link)?;
            }
            Frame::Window { channel, credit } => {
                let Some(ch) = self.channels.get_mut(&channel) else {
                    if self.awaiting_close_ack.contains_key(&channel) {
                        return Ok(());
                    }
                    return Err(broken("Received window credit for an unknown channel."));
                };
                if ch.peer_sent_close {
                    return Err(broken("Received window credit for a closed channel."));
                }
                let updated = ch
                    .send_window
                    .checked_add(credit as usize)
                    .filter(|&w| w <= CHANNEL_WINDOW)
                    .ok_or_else(|| broken("Window credit overflowed the channel window."))?;
                ch.send_window = updated;
            }
            Frame::HalfClose { channel } => {
                let Some(ch) = self.channels.get_mut(&channel) else {
                    if let Some(remaining) = self.awaiting_close_ack.get_mut(&channel) {
                        *remaining = 0;
                        return Ok(());
                    }
                    return Err(broken("Received half-close for an unknown channel."));
                };
                if ch.peer_sent_close {
                    return Err(broken("Received half-close for a closed channel."));
                }
                ch.peer_sent_eof = true;
                self.flush_channel_recv(channel, link)?;
            }
            Frame::Close { channel } => {
                if self.awaiting_close_ack.remove(&channel).is_some() {
                    return Ok(());
                }
                if let Some(ch) = self.channels.get_mut(&channel) {
                    if ch.peer_sent_close {
                        return Err(broken("Received duplicate close for a channel."));
                    }
                    // When the peer already sent `HalfClose` and bytes remain queued for the local
                    // socket (`POLLOUT`), defer teardown until `flush_channel_recv` drains
                    // `recv_buf` and writes EOF so a fast `Close` never truncates the tail.
                    if ch.peer_sent_eof && (!ch.recv_buf.is_empty() || !ch.wrote_eof) {
                        ch.peer_sent_close = true;
                        return Ok(());
                    }
                    if ch.state == PortState::Connected && !ch.peer_sent_eof {
                        ch.recv_buf.clear();
                        if let Some(outq) = socket_unsent_bytes(&ch.fd).filter(|&q| q > 0) {
                            ch.peer_sent_close = true;
                            ch.reset_drain = Some(ResetDrain {
                                last_outq: outq,
                                stall_deadline: Instant::now() + RESET_DRAIN_TIMEOUT,
                            });
                            return Ok(());
                        }
                    }
                }
                if let Some(ch) = self.take_active(channel) {
                    if ch.state == PortState::Connected && !ch.peer_sent_eof {
                        reset_socket(&ch.fd);
                    }
                    self.record_dialer_for_reap(ch);
                    link.enqueue(Frame::Close { channel })?;
                    return Ok(());
                }
                // On the starter side, the supervisor may send `Close` concurrently with our own
                // `OpenFailed` or `Exit` on that channel; treat that late teardown command as a
                // clean no-op, while the supervisor still fails closed on unknown `Close` frames.
                if self.starter_exe.is_some() && channel != AGENT_CHANNEL {
                    return Ok(());
                }
                return Err(broken("Received close for an unknown channel."));
            }
            _ => return Err(broken("Port multiplexer received a non-stream frame.")),
        }
        Ok(())
    }

    /// Appends `pollfd` entries for every active channel in rotated order, returning the channel
    /// IDs corresponding to the appended entries.
    pub fn push_poll_fds(
        &mut self,
        fds: &mut Vec<libc::pollfd>,
        link_outbound_bytes: usize,
    ) -> Vec<u32> {
        let len = self.order.len();
        if len == 0 {
            return Vec::new();
        }
        let start = self.cursor % len;
        self.cursor = start.wrapping_add(1);
        let mut watched = Vec::with_capacity(len);
        for offset in 0..len {
            let channel = self.order[(start + offset) % len];
            if let Some(ch) = self.channels.get(&channel) {
                let events = ch.poll_events(link_outbound_bytes);
                // Keep `reset_drain` descriptors polled (with `events == 0`) so `POLLHUP`/`POLLERR`
                // ends the wait at once; otherwise park once `events == 0` so it cannot spin.
                let fd = if events == 0
                    && ch.reset_drain.is_none()
                    && (ch.local_hung_up || !ch.local_read_eof)
                {
                    -1
                } else {
                    ch.fd.as_raw_fd()
                };
                fds.push(libc::pollfd {
                    fd,
                    events,
                    revents: 0,
                });
                watched.push(channel);
            }
        }
        watched
    }

    /// Shortest remaining deadline among in-progress connects and pending reset drains, if any.
    pub fn next_timeout(&self) -> Option<Duration> {
        let now = Instant::now();
        self.channels
            .values()
            .filter_map(|ch| match ch.state {
                PortState::Dialing { deadline, .. } => {
                    Some(deadline.saturating_duration_since(now))
                }
                PortState::Connected => ch.reset_drain.map(|drain| {
                    drain
                        .stall_deadline
                        .saturating_duration_since(now)
                        .min(RESET_DRAIN_TICK)
                }),
            })
            .min()
    }

    /// Drives all ready or timed-out port channels after `poll`.
    pub fn drive(
        &mut self,
        watched: &[u32],
        polled: &[libc::pollfd],
        link: &mut FrameLink,
    ) -> SandyardResult<()> {
        self.reap_finished_dialers();
        let mut scratch = vec![0u8; MAX_FRAME_DATA];
        for (&channel, pfd) in watched.iter().zip(polled.iter()) {
            let Some(state) = self.channels.get(&channel).map(|c| c.state) else {
                continue;
            };
            if let PortState::Dialing {
                pid,
                port,
                deadline,
            } = state
            {
                if pfd.revents != 0 {
                    let mut reply = [0u8; 4];
                    match recv_bytes_and_fds(pfd.fd, &mut reply) {
                        Ok((4, mut fds)) => {
                            let errno = i32::from_be_bytes(reply);
                            if errno == 0
                                && fds.len() == 1
                                && let Some(tcp_fd) = fds.pop()
                                && verify_connected_loopback_peer(&tcp_fd, port)
                                && set_nonblocking_fd(tcp_fd.as_raw_fd()).is_ok()
                            {
                                if let Some(ch) = self.channels.get_mut(&channel) {
                                    ch.state = PortState::Connected;
                                    ch.fd = tcp_fd;
                                }
                                if !kill_and_try_reap_dialer(pid) {
                                    self.pending_reap.push(pid);
                                }
                                link.enqueue(Frame::Opened { channel })?;
                            } else {
                                if let Some(ch) = self.take_active(channel) {
                                    self.record_dialer_for_reap(ch);
                                }
                                let code = if errno > 0 { errno } else { libc::ECONNREFUSED };
                                link.enqueue(Frame::OpenFailed {
                                    channel,
                                    errno: code,
                                })?;
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::WouldBlock | ErrorKind::Interrupted
                            ) =>
                        {
                            if Instant::now() >= deadline {
                                if let Some(ch) = self.take_active(channel) {
                                    self.record_dialer_for_reap(ch);
                                }
                                link.enqueue(Frame::OpenFailed {
                                    channel,
                                    errno: libc::ETIMEDOUT,
                                })?;
                            }
                        }
                        _ => {
                            if let Some(ch) = self.take_active(channel) {
                                self.record_dialer_for_reap(ch);
                            }
                            link.enqueue(Frame::OpenFailed {
                                channel,
                                errno: libc::ECONNREFUSED,
                            })?;
                        }
                    }
                } else if Instant::now() >= deadline {
                    if let Some(ch) = self.take_active(channel) {
                        self.record_dialer_for_reap(ch);
                    }
                    link.enqueue(Frame::OpenFailed {
                        channel,
                        errno: libc::ETIMEDOUT,
                    })?;
                }
                continue;
            }

            if pfd.revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR) != 0 {
                self.flush_channel_recv(channel, link)?;
            }
            if !self.channels.contains_key(&channel) {
                continue;
            }
            if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                self.read_channel_into_link(channel, &mut scratch, link, false)?;
            }
            // `POLLHUP`/`POLLERR` means nothing more can reach the local peer; a half-close alone
            // does not raise it. Wait until reading has reached EOF so queued bytes can be read
            // first, then park the descriptor in `push_poll_fds` instead of sending an early
            // `Close` (which would stop the remote side from reading and risk a TCP reset).
            if pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0
                && let Some(ch) = self.channels.get_mut(&channel)
                && ch.local_read_eof
            {
                ch.local_hung_up = true;
            }
            let mut close_reset_drain = false;
            let mut reset_before_close = false;
            if let Some(ch) = self.channels.get_mut(&channel)
                && let Some(drain) = ch.reset_drain.as_mut()
            {
                let now = Instant::now();
                if pfd.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
                    close_reset_drain = true;
                } else if let Some(outq) = socket_unsent_bytes(&ch.fd).filter(|&q| q > 0) {
                    if outq < drain.last_outq {
                        drain.last_outq = outq;
                        drain.stall_deadline = now + RESET_DRAIN_TIMEOUT;
                    } else if now >= drain.stall_deadline {
                        close_reset_drain = true;
                    }
                } else {
                    close_reset_drain = true;
                    reset_before_close = true;
                }
            }
            if close_reset_drain {
                if reset_before_close && let Some(ch) = self.channels.get(&channel) {
                    reset_socket(&ch.fd);
                }
                self.initiate_close(channel, link)?;
                continue;
            }
            if self
                .channels
                .get(&channel)
                .is_some_and(PortChannel::is_finished)
            {
                self.initiate_close(channel, link)?;
            }
        }
        Ok(())
    }

    fn flush_channel_recv(&mut self, channel: u32, link: &mut FrameLink) -> SandyardResult<()> {
        let mut close_now = false;
        let mut credit_to_send = 0usize;
        if let Some(ch) = self.channels.get_mut(&channel) {
            while !ch.recv_buf.is_empty() {
                let (first, _) = ch.recv_buf.as_slices();
                match send_bytes(ch.fd.as_raw_fd(), first) {
                    Ok(0) => {
                        close_now = true;
                        break;
                    }
                    Ok(n) => {
                        ch.recv_buf.drain(..n);
                        ch.uncredited += n;
                    }
                    Err(e)
                        if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) =>
                    {
                        break;
                    }
                    Err(_) => {
                        close_now = true;
                        break;
                    }
                }
            }
            if !close_now
                && !ch.peer_sent_close
                && (ch.uncredited >= WINDOW_BATCH || (ch.recv_buf.is_empty() && ch.uncredited > 0))
            {
                credit_to_send = ch.uncredited;
                ch.recv_allowance += credit_to_send;
                ch.uncredited = 0;
            }
            if !close_now && ch.peer_sent_eof && ch.recv_buf.is_empty() && !ch.wrote_eof {
                // SAFETY: `ch.fd` is an open socket descriptor and `SHUT_WR` takes no pointers.
                unsafe { libc::shutdown(ch.fd.as_raw_fd(), libc::SHUT_WR) };
                ch.wrote_eof = true;
            }
        }
        if close_now {
            // A server can reject an upload with a reply already queued. Read only
            // immediately available bytes within the current window and link budget.
            // Never send HalfClose here: the uploader must still see an abrupt close.
            let mut scratch = vec![0; MAX_FRAME_DATA];
            while self.read_channel_into_link(channel, &mut scratch, link, true)? {}
            self.initiate_close(channel, link)?;
            return Ok(());
        }
        if credit_to_send > 0 {
            link.enqueue(Frame::Window {
                channel,
                credit: credit_to_send as u32,
            })?;
        }
        if self
            .channels
            .get(&channel)
            .is_some_and(PortChannel::is_finished)
        {
            self.initiate_close(channel, link)?;
        }
        Ok(())
    }

    /// For the end of the main command: reads once, without waiting, from each open connection what
    /// its local side has written, and queues it, with `HalfClose` at the end of its input. `taken`
    /// counts the bytes of each channel up to `limit`. The channel `not` is left alone.
    ///
    /// Nothing is closed here and nothing is written to a local side. After an error of a connection
    /// there is nothing more to take, and a `Close` would make the peer drop what it still holds.
    pub(crate) fn pass_on(
        &mut self,
        link: &mut FrameLink,
        taken: &mut HashMap<u32, usize>,
        limit: usize,
        not: Option<u32>,
    ) -> SandyardResult<PassOn> {
        let mut step = PassOn {
            queued: false,
            waiting: false,
            readable: Vec::new(),
        };
        let mut scratch = vec![0u8; MAX_FRAME_DATA];
        // Each call begins with the next one, so that none has the room of the link for itself.
        let len = self.order.len();
        let start = self.cursor;
        self.cursor = start.wrapping_add(1);
        for offset in 0..len {
            let channel = self.order[start.wrapping_add(offset) % len];
            let Some(ch) = self.channels.get_mut(&channel) else {
                continue;
            };
            if Some(channel) == not || ch.state != PortState::Connected || ch.peer_sent_close {
                continue;
            }
            let taken = taken.entry(channel).or_insert(0);
            let room = scratch.len().min(ch.send_window).min(limit - *taken);
            let full = link.outbound_bytes() >= OUTBOUND_DATA_HIGH_WATER;
            if !ch.local_read_eof && room > 0 && !full {
                // SAFETY: `ch.fd` is an open socket and `scratch[..room]` is live and writable.
                let rc =
                    unsafe { libc::recv(ch.fd.as_raw_fd(), scratch.as_mut_ptr().cast(), room, 0) };
                if rc > 0 {
                    let n = rc as usize;
                    ch.send_window -= n;
                    *taken += n;
                    let data = scratch[..n].to_vec();
                    link.enqueue(Frame::Data { channel, data })?;
                    step.queued = true;
                } else if rc == 0 {
                    ch.local_read_eof = true;
                    link.enqueue(Frame::HalfClose { channel })?;
                    step.queued = true;
                } else {
                    let kind = io::Error::last_os_error().kind();
                    if !matches!(kind, ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                        ch.local_read_eof = true;
                    }
                }
            }
            let open = !ch.local_read_eof && *taken < limit;
            step.waiting |= ch.send_window < CHANNEL_WINDOW || (open && (*taken > 0 || full));
            if open && ch.send_window > 0 {
                step.readable.push(ch.fd.as_raw_fd());
            }
        }
        Ok(step)
    }

    /// Returns true when a data frame was queued.
    fn read_channel_into_link(
        &mut self,
        channel: u32,
        scratch: &mut [u8],
        link: &mut FrameLink,
        write_failed: bool,
    ) -> SandyardResult<bool> {
        if link.outbound_bytes() >= OUTBOUND_DATA_HIGH_WATER {
            return Ok(false);
        }
        let Some(ch) = self.channels.get_mut(&channel) else {
            return Ok(false);
        };
        if ch.local_read_eof || ch.peer_sent_close || ch.send_window == 0 {
            return Ok(false);
        }
        let max_read = scratch.len().min(ch.send_window);
        // SAFETY: `ch.fd` is an open socket and `scratch[..max_read]` is live and writable.
        let rc = unsafe { libc::recv(ch.fd.as_raw_fd(), scratch.as_mut_ptr().cast(), max_read, 0) };
        if rc > 0 {
            let n = rc as usize;
            ch.send_window -= n;
            link.enqueue(Frame::Data {
                channel,
                data: scratch[..n].to_vec(),
            })?;
            return Ok(true);
        } else if write_failed {
            return Ok(false);
        } else if rc == 0 {
            ch.local_read_eof = true;
            link.enqueue(Frame::HalfClose { channel })?;
        } else {
            let err = io::Error::last_os_error();
            if !matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                self.initiate_close(channel, link)?;
            }
        }
        Ok(false)
    }
}

impl Drop for PortMux {
    fn drop(&mut self) {
        self.reap_finished_dialers();
    }
}

fn write_u16_ascii(mut value: u16, out: &mut [u8; 8]) -> usize {
    let mut tmp = [0u8; 5];
    let mut idx = 0;
    loop {
        tmp[idx] = b'0' + (value % 10) as u8;
        value /= 10;
        idx += 1;
        if value == 0 {
            break;
        }
    }
    for i in 0..idx {
        out[i] = tmp[idx - 1 - i];
    }
    idx
}

fn exec_loopback_dialer_child(
    tx_raw: RawFd,
    exe_ptr: *const libc::c_char,
    port_ptr: *const libc::c_char,
) -> ! {
    // SAFETY: runs in the single-threaded forked child before `execve` / `_exit`. Keeps
    // `PR_SET_DUMPABLE == 0` throughout this function, closes every starter descriptor except its
    // reply socketpair at descriptor 3 (`close_range`), and calls `execve` with an empty
    // environment so Linux `begin_new_exec` destroys the starter's virtual memory before resetting
    // dumpability on the fresh image (removing any reliance on Yama `ptrace_scope`).
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        if tx_raw != 3 && libc::dup2(tx_raw, 3) < 0 {
            libc::_exit(1);
        }
        // Clear close-on-exec on descriptor 3 (`dup2` clears it when `tx_raw != 3`, and `F_SETFD`
        // ensures it is also cleared when `tx_raw == 3`).
        if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
            libc::_exit(1);
        }
        if libc::close_range(0, 2, 0) < 0 || libc::close_range(4, libc::c_uint::MAX, 0) < 0 {
            libc::_exit(1);
        }
        let argv = [
            exe_ptr,
            c"internal-starter".as_ptr(),
            c"--".as_ptr(),
            c"--sandyard-internal-dial".as_ptr(),
            port_ptr,
            ptr::null(),
        ];
        let envp = [ptr::null()];
        libc::execve(exe_ptr, argv.as_ptr(), envp.as_ptr());
        libc::_exit(1);
    }
}

#[used]
// SAFETY: On Linux (`gnu`), glibc invokes `.init_array` entries with `(argc, argv, envp)` before
// `main` and before Rust's `std` runtime opens `/dev/null` onto closed standard descriptors or
// requires `HOME`. Priority `.00101` orders this ahead of plain `.init_array` hooks (such as
// integration test role dispatchers). Non-dialer invocations return after comparing `argc` and
// static C strings; the dialer invocation performs only plain socket syscalls and exits via `_exit`.
#[unsafe(link_section = ".init_array.00101")]
static DIALER_PRE_MAIN: unsafe extern "C" fn(
    libc::c_int,
    *const *const libc::c_char,
    *const *const libc::c_char,
) = dialer_pre_main;

unsafe extern "C" fn dialer_pre_main(
    argc: libc::c_int,
    argv: *const *const libc::c_char,
    envp: *const *const libc::c_char,
) {
    if argc != 5 || argv.is_null() {
        return;
    }
    // SAFETY: `argc == 5` and `argv` is non-null, so `argv[1..=4]` are valid C strings from `execve`.
    unsafe {
        let arg1 = *argv.add(1);
        let arg2 = *argv.add(2);
        let arg3 = *argv.add(3);
        let arg4 = *argv.add(4);
        if arg1.is_null() || arg2.is_null() || arg3.is_null() || arg4.is_null() {
            return;
        }
        if CStr::from_ptr(arg1) != c"internal-starter"
            || CStr::from_ptr(arg2) != c"--"
            || CStr::from_ptr(arg3) != c"--sandyard-internal-dial"
        {
            return;
        }
        let env_empty = !envp.is_null() && (*envp).is_null();
        let port = parse_u16_ascii(CStr::from_ptr(arg4).to_bytes());
        if env_empty
            && is_nameless_unix_socket(3)
            && let Some(port) = port
        {
            run_execed_loopback_dialer(port);
        }
        libc::_exit(2);
    }
}

fn parse_u16_ascii(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    (1..=u32::from(u16::MAX))
        .contains(&acc)
        .then_some(acc as u16)
}

fn is_nameless_unix_socket(fd: RawFd) -> bool {
    let check_end = |ask: unsafe extern "C" fn(
        RawFd,
        *mut libc::sockaddr,
        *mut libc::socklen_t,
    ) -> libc::c_int| {
        // SAFETY: `sockaddr_un` holds plain numeric fields for which zero is valid.
        let mut name: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let mut len = size_of_val(&name) as libc::socklen_t;
        // SAFETY: `name` and `len` are live stack values.
        let rc = unsafe { ask(fd, (&raw mut name).cast(), &raw mut len) };
        rc == 0
            && libc::c_int::from(name.sun_family) == libc::AF_UNIX
            && len as usize == size_of::<libc::sa_family_t>()
    };
    check_end(libc::getsockname) && check_end(libc::getpeername)
}

/// Entry point of the fresh `execve`d loopback dialer child (`internal-starter -- --sandyard-internal-dial PORT`).
///
/// Descriptor `3` is the reply socketpair to `internal-starter`, all starter descriptors and
/// starter virtual memory were wiped across `close_range` + `execve`, and `mm->dumpable` is `1` on
/// this clean image so `nono`'s `SECCOMP_RET_USER_NOTIF` handler can inspect the loopback
/// `sockaddr_in`.
pub(crate) fn run_execed_loopback_dialer(port: u16) -> ! {
    let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: target.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(target.ip().octets()),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: owns descriptor 3 exclusively and calls plain socket syscalls before `_exit(0)`.
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            let err = (*libc::__errno_location()).max(1).to_be_bytes();
            let _ = libc::send(3, err.as_ptr().cast(), err.len(), libc::MSG_NOSIGNAL);
            libc::_exit(0);
        }
        let timeout = libc::timeval {
            tv_sec: PORT_CONNECT_TIMEOUT.as_secs() as libc::time_t,
            tv_usec: 0,
        };
        let _ = libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&raw const timeout).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        );
        let rc = libc::connect(
            sock,
            (&raw const addr).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        );
        if rc == 0 {
            let mut ok_bytes = [0u8; 4];
            let mut iov = libc::iovec {
                iov_base: ok_bytes.as_mut_ptr().cast(),
                iov_len: ok_bytes.len(),
            };
            let mut control = [0usize; 8];
            let space = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as usize;
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = space;
            let hdr = libc::CMSG_FIRSTHDR(&raw const msg);
            (*hdr).cmsg_level = libc::SOL_SOCKET;
            (*hdr).cmsg_type = libc::SCM_RIGHTS;
            (*hdr).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as usize;
            ptr::copy_nonoverlapping(
                (&raw const sock).cast(),
                libc::CMSG_DATA(hdr),
                size_of::<RawFd>(),
            );
            let _ = libc::sendmsg(3, &raw const msg, libc::MSG_NOSIGNAL);
        } else {
            let errno = (*libc::__errno_location()).max(1);
            let err = errno.to_be_bytes();
            let _ = libc::send(3, err.as_ptr().cast(), err.len(), libc::MSG_NOSIGNAL);
        }
        let _ = libc::close(sock);
        let _ = libc::close(3);
        libc::_exit(0);
    }
}

/// Second-layer defense behind the yard's private network namespace, `nono`'s loopback-only
/// `connect(2)` policy, and the fresh `execve`d dialer image: even on a system with
/// `yama.ptrace_scope = 0` where the agent traced the dialer child, the starter accepts the
/// returned descriptor only if the kernel confirms it is a non-listening `AF_INET`/`IPPROTO_TCP`
/// stream socket connected from `127.0.0.1` to `127.0.0.1:expected_port` (not self-connected).
fn verify_connected_loopback_peer(fd: &OwnedFd, expected_port: u16) -> bool {
    let sockopt_int = |optname: libc::c_int| -> Option<libc::c_int> {
        let mut val: libc::c_int = 0;
        let mut len = size_of_val(&val) as libc::socklen_t;
        // SAFETY: `val` and `len` are live stack values on an open descriptor.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                optname,
                (&raw mut val).cast(),
                &raw mut len,
            )
        };
        (rc == 0 && len == size_of_val(&val) as libc::socklen_t).then_some(val)
    };
    if sockopt_int(libc::SO_DOMAIN) != Some(libc::AF_INET)
        || sockopt_int(libc::SO_TYPE) != Some(libc::SOCK_STREAM)
        || sockopt_int(libc::SO_PROTOCOL) != Some(libc::IPPROTO_TCP)
        || sockopt_int(libc::SO_ACCEPTCONN) != Some(0)
    {
        return false;
    }
    // SAFETY: `sockaddr_in` holds plain numeric fields for which zero is valid.
    let mut peer: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut peer_len = size_of_val(&peer) as libc::socklen_t;
    // SAFETY: `peer` and `peer_len` are live stack values on an open socket.
    let peer_rc =
        unsafe { libc::getpeername(fd.as_raw_fd(), (&raw mut peer).cast(), &raw mut peer_len) };
    // SAFETY: `sockaddr_in` holds plain numeric fields for which zero is valid.
    let mut local: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut local_len = size_of_val(&local) as libc::socklen_t;
    // SAFETY: `local` and `local_len` are live stack values on an open socket.
    let local_rc =
        unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut local).cast(), &raw mut local_len) };
    let expected_ip = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let addr_size = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    peer_rc == 0
        && local_rc == 0
        && peer_len == addr_size
        && local_len == addr_size
        && libc::c_int::from(peer.sin_family) == libc::AF_INET
        && libc::c_int::from(local.sin_family) == libc::AF_INET
        && peer.sin_addr.s_addr == expected_ip
        && local.sin_addr.s_addr == expected_ip
        && peer.sin_port == expected_port.to_be()
        && local.sin_port != expected_port.to_be()
}

/// Sends `SIGKILL` (in case the agent stopped or traced the dialer after its reply) and tries to
/// reap `pid` non-blockingly via `WNOHANG`, returning `true` once reaped.
fn kill_and_try_reap_dialer(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return true;
    }
    if try_reap_dialer(pid) {
        return true;
    }
    // SAFETY: `pid` is an un-reaped dialer child created by `connect_loopback`.
    unsafe {
        let _ = libc::kill(pid, libc::SIGKILL);
    }
    try_reap_dialer(pid)
}

fn try_reap_dialer(pid: libc::pid_t) -> bool {
    if pid <= 0 {
        return true;
    }
    // SAFETY: `pid` is our own dialer child and `WNOHANG` never blocks the starter event loop.
    let rc = unsafe { libc::waitpid(pid, ptr::null_mut(), libc::WNOHANG) };
    if rc > 0 {
        return true;
    }
    if rc < 0 {
        let err = io::Error::last_os_error();
        return err.raw_os_error() == Some(libc::ECHILD);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn headers_validate_kind_channel_and_bounds() {
        assert!(parse_header([0, 0, 0, 0, 1, 0, 0, 0, 0]).is_err());
        assert!(parse_header([99, 0, 0, 0, 1, 0, 0, 0, 0]).is_err());
        // Oversized (> 64 KiB).
        let [a, b, c, d] = ((MAX_FRAME_DATA + 1) as u32).to_be_bytes();
        assert!(parse_header([FrameKind::Data as u8, 0, 0, 0, 1, a, b, c, d]).is_err());
        // Channel 0 is allowed only on Exit.
        assert!(parse_header([FrameKind::Data as u8, 0, 0, 0, 0, 0, 0, 0, 1]).is_err());
        assert!(parse_header([FrameKind::OpenPort as u8, 0, 0, 0, 0, 0, 0, 0, 2]).is_err());
        assert_eq!(
            parse_header([FrameKind::Exit as u8, 0, 0, 0, 0, 0, 0, 0, 5]).unwrap(),
            (FrameKind::Exit, 0, 5)
        );
    }

    #[test]
    fn an_import_request_has_a_channel_a_text_and_a_limit() {
        let head = |channel: u32, length: u32| {
            let mut head = [0u8; HEADER_BYTES];
            head[0] = FrameKind::OpenImport as u8;
            head[1..5].copy_from_slice(&channel.to_be_bytes());
            head[5..].copy_from_slice(&length.to_be_bytes());
            parse_header(head)
        };
        let most = MAX_FRAME_DATA as u32;
        assert_eq!(
            head(3, most).unwrap(),
            (FrameKind::OpenImport, 3, most as usize)
        );
        for (channel, length) in [(0, 5), (3, 0), (3, most + 1)] {
            head(channel, length).unwrap_err();
        }
        for (channel, length) in [(0, 5), (3, 0), (3, MAX_FRAME_DATA + 1)] {
            let request = vec![0; length];
            encode_frame(Frame::OpenImport { channel, request }).unwrap_err();
        }
    }

    #[test]
    fn pipelined_exec_and_data_frames_preserve_exact_descriptors() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut sender, mut receiver) = (FrameLink::new(a).unwrap(), FrameLink::new(b).unwrap());

        let (r1, w1) = io::pipe().unwrap();
        let (r2, mut w2) = io::pipe().unwrap();
        let (mut r3, w3) = io::pipe().unwrap();
        sender
            .enqueue(Frame::Data {
                channel: 2,
                data: b"before".to_vec(),
            })
            .unwrap();
        sender
            .enqueue(Frame::OpenExec {
                channel: 1,
                command: vec!["/bin/echo".into(), "hi".into()],
                stdio: [r1.into(), r2.into(), w3.into()],
            })
            .unwrap();
        sender
            .enqueue(Frame::Exit {
                channel: 0,
                code: 7,
            })
            .unwrap();
        drop(w1);
        sender.flush_blocking(Duration::from_secs(5)).unwrap();

        receiver.read_available().unwrap();
        match receiver.next_frame().unwrap().unwrap() {
            Frame::Data { channel, data } => {
                assert_eq!((channel, data.as_slice()), (2, &b"before"[..]));
            }
            other => panic!("unexpected first frame: {other:?}"),
        }
        match receiver.next_frame().unwrap().unwrap() {
            Frame::OpenExec {
                channel,
                command,
                stdio,
            } => {
                assert_eq!(channel, 1);
                assert_eq!(
                    command,
                    vec![OsString::from("/bin/echo"), OsString::from("hi")]
                );
                w2.write_all(b"stdin-ok").unwrap();
                drop(w2);
                let mut got = String::new();
                std::fs::File::from(stdio[1].try_clone().unwrap())
                    .read_to_string(&mut got)
                    .unwrap();
                assert_eq!(got, "stdin-ok");
                std::fs::File::from(stdio[2].try_clone().unwrap())
                    .write_all(b"stderr-ok")
                    .unwrap();
                drop(stdio);
                let mut err_got = String::new();
                r3.read_to_string(&mut err_got).unwrap();
                assert_eq!(err_got, "stderr-ok");
            }
            other => panic!("unexpected second frame: {other:?}"),
        }
        match receiver.next_frame().unwrap().unwrap() {
            Frame::Exit { channel, code } => assert_eq!((channel, code), (0, 7)),
            other => panic!("unexpected third frame: {other:?}"),
        }
        assert!(receiver.next_frame().unwrap().is_none());
    }

    /// The three descriptors of one exec, all of them the file with the number that comes back.
    fn exec_files() -> ([OwnedFd; 3], u64) {
        use std::os::unix::fs::MetadataExt;
        let file = tempfile::tempfile().unwrap();
        let number = file.metadata().unwrap().ino();
        let again = || file.try_clone().unwrap().into();
        ([again(), again(), again()], number)
    }

    /// Eleven execs bring 33 descriptors, one more than may wait. They come in one go when the
    /// starter was busy. Each one must get its own files.
    #[test]
    fn many_waiting_execs_are_read_in_turns() {
        use std::os::unix::fs::MetadataExt;
        let (a, b) = UnixStream::pair().unwrap();
        let (mut sender, mut receiver) = (FrameLink::new(a).unwrap(), FrameLink::new(b).unwrap());
        let mut sent = Vec::new();
        for channel in 1..=25 {
            let (stdio, number) = exec_files();
            let command = vec!["true".into()];
            sender
                .enqueue(Frame::OpenExec {
                    channel,
                    command,
                    stdio,
                })
                .unwrap();
            sent.push((channel, [number; 3]));
        }
        sender.flush().unwrap();
        assert!(!sender.wants_write(), "the control: all of them wait");

        // As the starter reads.
        let mut came = Vec::new();
        loop {
            receiver.read_available().unwrap();
            assert!(receiver.in_fds.len() <= MAX_BUFFERED_FDS);
            let more = receiver.hit_read_cap();
            while let Some(frame) = receiver.next_frame().unwrap() {
                let Frame::OpenExec { channel, stdio, .. } = frame else {
                    panic!("{frame:?}");
                };
                let number = |fd| std::fs::File::from(fd).metadata().unwrap().ino();
                came.push((channel, stdio.map(number)));
            }
            if !more {
                break;
            }
        }
        assert_eq!(came, sent);
        assert!(!receiver.has_rest());
    }

    /// Descriptors that no whole frame takes out are too many, also behind a frame that is whole.
    #[test]
    fn too_many_descriptors_for_one_frame_end_the_link() {
        for whole_first in [false, true] {
            let (a, b) = UnixStream::pair().unwrap();
            let mut receiver = FrameLink::new(b).unwrap();
            let (bytes, _) = encode_frame(Frame::OpenExec {
                channel: 1,
                command: vec!["x".repeat(100).into()],
                stdio: exec_files().0,
            })
            .unwrap();
            if whole_first {
                send_bytes_with_fds(a.as_raw_fd(), &bytes, &exec_files().0).unwrap();
            }
            for byte in &bytes[..11] {
                send_bytes_with_fds(a.as_raw_fd(), &[*byte], &exec_files().0).unwrap();
            }
            let mut frames = 0;
            let error = loop {
                if let Err(e) = receiver.read_available() {
                    break e;
                }
                assert!(receiver.hit_read_cap(), "the rest was not read");
                while receiver.next_frame().unwrap().is_some() {
                    frames += 1;
                }
                assert!(frames <= 1 && !receiver.waits_for_parser());
            };
            assert_eq!(
                error.message,
                "The starter link carried too many open descriptors."
            );
            assert_eq!(frames, usize::from(whole_first));
        }
    }

    #[test]
    fn unexpected_descriptors_on_non_exec_frame_are_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut receiver = FrameLink::new(b).unwrap();
        let (r, _w) = io::pipe().unwrap();
        let fd: OwnedFd = r.into();
        let mut raw = vec![FrameKind::Opened as u8];
        raw.extend_from_slice(&1u32.to_be_bytes());
        raw.extend_from_slice(&0u32.to_be_bytes());
        send_bytes_with_fds(a.as_raw_fd(), &raw, &[fd]).unwrap();

        receiver.read_available().unwrap();
        assert!(receiver.next_frame().is_err());
    }

    #[test]
    fn slow_channel_never_stops_another_channel_on_shared_link() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let (mut mux_a, mut mux_b) = (PortMux::new(), PortMux::new());

        // Channel 1: sender_1 -> side_a -> side_b -> slow_reader_1 (never reads at first).
        let (mut sender_1, a_1) = UnixStream::pair().unwrap();
        let (mut slow_reader_1, b_1) = UnixStream::pair().unwrap();
        sender_1.set_nonblocking(true).unwrap();
        slow_reader_1.set_nonblocking(true).unwrap();
        mux_a.insert_connected(1, a_1.into()).unwrap();
        mux_b.insert_connected(1, b_1.into()).unwrap();

        // Channel 2: sender_2 -> side_a -> side_b -> fast_reader_2 (reads 1 MiB).
        let (mut sender_2, a_2) = UnixStream::pair().unwrap();
        let (mut fast_reader_2, b_2) = UnixStream::pair().unwrap();
        sender_2.set_nonblocking(true).unwrap();
        fast_reader_2.set_nonblocking(true).unwrap();
        mux_a.insert_connected(2, a_2.into()).unwrap();
        mux_b.insert_connected(2, b_2.into()).unwrap();

        let step_both = |side_a: &mut FrameLink,
                         mux_a: &mut PortMux,
                         side_b: &mut FrameLink,
                         mux_b: &mut PortMux| {
            for (link, mux) in [(&mut *side_a, &mut *mux_a), (&mut *side_b, &mut *mux_b)] {
                link.flush().unwrap();
                link.read_available().unwrap();
                while let Some(frame) = link.next_frame().unwrap() {
                    mux.handle_frame(frame, link).unwrap();
                }
                let mut pfds = Vec::new();
                let watched = mux.push_poll_fds(&mut pfds, link.outbound_bytes());
                crate::terminal::wait(&mut pfds, Some(Duration::ZERO), None).unwrap();
                mux.drive(&watched, &pfds, link).unwrap();
                link.flush().unwrap();
            }
        };

        // Flood channel 1 until its window (256 KiB) + kernel socket buffer saturate completely.
        let payload_1: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
        let mut sent_1 = 0;
        for _ in 0..80 {
            if sent_1 < payload_1.len()
                && let Ok(n) = sender_1.write(&payload_1[sent_1..])
            {
                sent_1 += n;
            }
            step_both(&mut side_a, &mut mux_a, &mut side_b, &mut mux_b);
        }
        // Channel 1's window on side_a must now be 0 (paused), with side_b holding at most 256 KiB.
        assert_eq!(mux_a.channels[&1].send_window, 0);
        assert!(mux_b.channels[&1].recv_buf.len() <= CHANNEL_WINDOW);

        // Now transfer 1 MiB (4x CHANNEL_WINDOW) over channel 2 while channel 1 remains completely unread!
        let payload_2: Vec<u8> = (0..(1024 * 1024)).map(|i| ((i * 7) % 253) as u8).collect();
        let (mut sent_2, mut got_2) = (0, Vec::with_capacity(payload_2.len()));
        let mut buf = vec![0u8; 64 * 1024];
        let deadline = Instant::now() + Duration::from_secs(5);
        while got_2.len() < payload_2.len() {
            assert!(Instant::now() < deadline, "channel 2 stalled");
            if sent_2 < payload_2.len()
                && let Ok(n) = sender_2.write(&payload_2[sent_2..])
            {
                sent_2 += n;
            }
            step_both(&mut side_a, &mut mux_a, &mut side_b, &mut mux_b);
            while let Ok(n @ 1..) = fast_reader_2.read(&mut buf) {
                got_2.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(got_2, payload_2);

        // Finally drain channel 1 and verify every byte arrives intact once its reader resumes.
        let mut got_1 = Vec::with_capacity(payload_1.len());
        let deadline = Instant::now() + Duration::from_secs(5);
        while got_1.len() < payload_1.len() {
            assert!(Instant::now() < deadline, "channel 1 failed to resume");
            if sent_1 < payload_1.len()
                && let Ok(n) = sender_1.write(&payload_1[sent_1..])
            {
                sent_1 += n;
            } else {
                let _ = sender_1.shutdown(std::net::Shutdown::Write);
            }
            step_both(&mut side_a, &mut mux_a, &mut side_b, &mut mux_b);
            while let Ok(n @ 1..) = slow_reader_1.read(&mut buf) {
                got_1.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(got_1, payload_1);
    }

    #[test]
    fn failed_upload_forwards_waiting_reply_before_abrupt_close() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut link = FrameLink::new(a).unwrap();
        let mut peer = FrameLink::new(b).unwrap();
        let (socket, mut service) = UnixStream::pair().unwrap();
        let mut mux = PortMux::new();
        mux.insert_connected(1, socket.into()).unwrap();
        let reply = [vec![b'a'; MAX_FRAME_DATA], b"marked tail".to_vec()].concat();
        service.write_all(&reply).unwrap();
        // Closing the descriptor alone does not close the socket for sure: a program that another
        // test starts at this moment still holds a copy of it for the instant between `fork` and
        // `exec`, so the reply goes through instead of failing. A shutdown changes the socket
        // itself, which no copy of the descriptor delays.
        service.shutdown(std::net::Shutdown::Both).unwrap();
        drop(service);
        mux.handle_frame(
            Frame::Data {
                channel: 1,
                data: vec![1],
            },
            &mut link,
        )
        .unwrap();
        assert!(!mux.has_channel(1));
        link.flush().unwrap();
        peer.read_available().unwrap();
        let mut received = Vec::new();
        loop {
            match peer.next_frame().unwrap() {
                Some(Frame::Data { channel: 1, data }) => received.extend(data),
                Some(Frame::Close { channel: 1 }) => break,
                _ => panic!("expected data followed by abrupt close"),
            }
        }
        assert_eq!(received.len(), reply.len());
        assert_eq!(received, reply);
    }

    /// Steps of [`PortMux::pass_on`] for as long as each queues something. Returns the bytes and
    /// whether their end was said, as `peer` got them, and what the last step said.
    fn pass_on_all(
        mux: &mut PortMux,
        link: &mut FrameLink,
        peer: &mut FrameLink,
        taken: &mut HashMap<u32, usize>,
        limit: usize,
    ) -> (Vec<u8>, bool, PassOn) {
        let (mut bytes, mut ended) = (Vec::new(), false);
        loop {
            let step = mux.pass_on(link, taken, limit, None).unwrap();
            // The pair takes less than a frame at a time.
            while link.wants_write() {
                link.flush().unwrap();
                peer.read_available().unwrap();
            }
            peer.read_available().unwrap();
            while let Some(frame) = peer.next_frame().unwrap() {
                match frame {
                    Frame::Data { channel: 1, data } => bytes.extend(data),
                    Frame::HalfClose { channel: 1 } => ended = true,
                    frame => panic!("{frame:?}"),
                }
            }
            if !step.queued {
                return (bytes, ended, step);
            }
        }
    }

    fn mux_with_a_service() -> (PortMux, FrameLink, FrameLink, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        let (socket, service) = UnixStream::pair().unwrap();
        let mut mux = PortMux::new();
        mux.insert_connected(1, socket.into()).unwrap();
        let [link, peer] = [a, b].map(|socket| FrameLink::new(socket).unwrap());
        (mux, link, peer, service)
    }

    #[test]
    fn pass_on_takes_what_is_there_with_its_end_and_waits_for_the_window() {
        let (mut mux, mut link, mut peer, mut service) = mux_with_a_service();
        // As much as the pair holds without a reader.
        let answer = vec![b'a'; 32 * 1024];
        service.write_all(&answer).unwrap();
        // Not only a drop: a child of another test may hold the socket for a moment.
        service.shutdown(std::net::Shutdown::Write).unwrap();
        let mut taken = HashMap::new();
        let (bytes, ended, step) =
            pass_on_all(&mut mux, &mut link, &mut peer, &mut taken, usize::MAX);
        assert_eq!((bytes, ended), (answer.clone(), true));
        assert!(step.waiting && step.readable.is_empty());
        let credit = answer.len() as u32;
        mux.handle_frame(Frame::Window { channel: 1, credit }, &mut link)
            .unwrap();
        let step = mux
            .pass_on(&mut link, &mut taken, usize::MAX, None)
            .unwrap();
        assert!(!step.queued && !step.waiting);
        // Nothing was closed: the other side would drop what it still holds.
        assert!(mux.has_channel(1) && !link.wants_write());
    }

    #[test]
    fn pass_on_waits_for_nothing_on_a_quiet_connection() {
        let (mut mux, mut link, mut peer, service) = mux_with_a_service();
        let mut taken = HashMap::new();
        let (bytes, ended, step) =
            pass_on_all(&mut mux, &mut link, &mut peer, &mut taken, usize::MAX);
        assert_eq!((bytes, ended), (Vec::new(), false));
        assert!(!step.waiting);
        assert_eq!(step.readable.len(), 1);
        drop(service);
    }

    #[test]
    fn pass_on_waits_for_a_connection_that_a_full_link_has_left_unread() {
        let (mut mux, mut link, _peer, mut service) = mux_with_a_service();
        service.write_all(b"last words").unwrap();
        while link.outbound_bytes() < OUTBOUND_DATA_HIGH_WATER {
            let data = vec![0; MAX_FRAME_DATA];
            link.enqueue(Frame::Data { channel: 2, data }).unwrap();
        }
        let step = mux
            .pass_on(&mut link, &mut HashMap::new(), usize::MAX, None)
            .unwrap();
        assert!(!step.queued && step.waiting);
        assert_eq!(step.readable.len(), 1);
    }

    #[test]
    fn pass_on_stops_at_its_limit_and_leaves_the_channel_of_a_delivery() {
        let (mut mux, mut link, mut peer, mut service) = mux_with_a_service();
        service.write_all(&[b'a'; 1000]).unwrap();
        let mut taken = HashMap::new();
        let step = mux.pass_on(&mut link, &mut taken, 600, Some(1)).unwrap();
        assert!(!step.queued && !step.waiting && step.readable.is_empty());
        let (bytes, ended, step) = pass_on_all(&mut mux, &mut link, &mut peer, &mut taken, 600);
        assert_eq!((bytes.len(), ended), (600, false));
        // Only the window is still out. More of the connection is not wanted.
        assert!(step.waiting && step.readable.is_empty());
    }

    #[test]
    fn peer_exceeding_channel_window_is_refused() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (_hold, b_1) = UnixStream::pair().unwrap();
        // Fill b_1's kernel send buffer so mux_b cannot immediately drain recv_buf.
        b_1.set_nonblocking(true).unwrap();
        while (&b_1).write(&[b'z'; 65536]).is_ok() {}
        mux_b.insert_connected(1, b_1.into()).unwrap();

        for _ in 0..(CHANNEL_WINDOW / MAX_FRAME_DATA) {
            side_a
                .enqueue(Frame::Data {
                    channel: 1,
                    data: vec![b'a'; MAX_FRAME_DATA],
                })
                .unwrap();
            side_a.flush().unwrap();
            side_b.read_available().unwrap();
        }
        side_a
            .enqueue(Frame::Data {
                channel: 1,
                data: vec![b'!'; 1],
            })
            .unwrap();
        side_a.flush().unwrap();
        side_b.read_available().unwrap();
        let mut err_seen = false;
        while let Some(frame) = side_b.next_frame().unwrap() {
            if mux_b.handle_frame(frame, &mut side_b).is_err() {
                err_seen = true;
                break;
            }
        }
        assert!(err_seen, "window overflow must be refused");
    }

    #[test]
    fn closing_more_than_256_channels_with_in_flight_frames_never_breaks_link() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut sup_link, mut starter_link) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut sup_mux = PortMux::new();

        // Open and immediately close 600 channels on the supervisor side before any reply arrives
        // from the starter. Peak open descriptors stays 4 (well below Ubuntu's 1024 `RLIMIT_NOFILE`),
        // while all 600 channels sit simultaneously in `awaiting_close_ack` (more than twice 256).
        for ch in 1..=600u32 {
            let (_s1, s2) = UnixStream::pair().unwrap();
            sup_mux.insert_connected(ch, s2.into()).unwrap();
            sup_mux.close_channel(ch, &mut sup_link);
        }
        assert_eq!(sup_mux.awaiting_close_ack.len(), 600);

        let starter_peer = std::thread::spawn(move || {
            let mut seen_closes = 0usize;
            while seen_closes < 600 {
                starter_link.read_available().unwrap();
                while let Some(frame) = starter_link.next_frame().unwrap() {
                    if let Frame::Close { channel } = frame {
                        seen_closes += 1;
                        // Simulate frames that were already in flight before starter saw `Close`.
                        starter_link
                            .enqueue(Frame::Data {
                                channel,
                                data: b"banner".to_vec(),
                            })
                            .unwrap();
                        starter_link.enqueue(Frame::HalfClose { channel }).unwrap();
                        starter_link.enqueue(Frame::Close { channel }).unwrap();
                    }
                }
                let _ = starter_link.flush();
            }
            starter_link.flush_blocking(Duration::from_secs(5)).unwrap();
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !sup_mux.awaiting_close_ack.is_empty() || sup_link.outbound_bytes() > 0 {
            assert!(Instant::now() < deadline, "two-way close handshake stalled");
            let _ = sup_link.flush();
            sup_link.read_available().unwrap();
            while let Some(f) = sup_link.next_frame().unwrap() {
                sup_mux.handle_frame(f, &mut sup_link).unwrap();
            }
        }
        starter_peer.join().unwrap();
        assert!(sup_mux.awaiting_close_ack.is_empty());
    }

    #[test]
    fn data_after_local_close_still_enforces_remaining_channel_window() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (_hold, b_1) = UnixStream::pair().unwrap();
        b_1.set_nonblocking(true).unwrap();
        while (&b_1).write(&[b'z'; 65536]).is_ok() {}
        mux_b.insert_connected(1, b_1.into()).unwrap();

        // Consume one 64 KiB frame before closing so 192 KiB of `recv_allowance` remains.
        side_a
            .enqueue(Frame::Data {
                channel: 1,
                data: vec![b'a'; MAX_FRAME_DATA],
            })
            .unwrap();
        side_a.flush().unwrap();
        side_b.read_available().unwrap();
        let first = side_b.next_frame().unwrap().unwrap();
        mux_b.handle_frame(first, &mut side_b).unwrap();

        // Close locally; in-flight data up to the remaining 192 KiB allowance is absorbed, while
        // one extra byte before the peer's Close acknowledgement must still be refused.
        mux_b.close_channel(1, &mut side_b);
        let remaining_chunks = (CHANNEL_WINDOW - MAX_FRAME_DATA) / MAX_FRAME_DATA;
        for _ in 0..remaining_chunks {
            mux_b
                .handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: vec![b'b'; MAX_FRAME_DATA],
                    },
                    &mut side_b,
                )
                .unwrap();
        }
        let err = mux_b
            .handle_frame(
                Frame::Data {
                    channel: 1,
                    data: vec![b'!'; 1],
                },
                &mut side_b,
            )
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InternalError);
        assert!(
            err.message
                .contains("exceeded the per-channel flow-control window"),
            "unexpected refusal: {err:?}"
        );

        // An aborted open (`close_aborted_open`) starts with `CHANNEL_WINDOW` remaining allowance
        // and likewise refuses a peer that exceeds it before sending `Close`.
        let (ab_a, ab_b) = UnixStream::pair().unwrap();
        let (_ab_peer, mut ab_link) =
            (FrameLink::new(ab_a).unwrap(), FrameLink::new(ab_b).unwrap());
        let mut ab_mux = PortMux::new();
        ab_mux.close_aborted_open(2, &mut ab_link).unwrap();
        for _ in 0..(CHANNEL_WINDOW / MAX_FRAME_DATA) {
            ab_mux
                .handle_frame(
                    Frame::Data {
                        channel: 2,
                        data: vec![b'c'; MAX_FRAME_DATA],
                    },
                    &mut ab_link,
                )
                .unwrap();
        }
        let ab_err = ab_mux
            .handle_frame(
                Frame::Data {
                    channel: 2,
                    data: vec![b'?'; 1],
                },
                &mut ab_link,
            )
            .unwrap_err();
        assert!(
            ab_err
                .message
                .contains("exceeded the per-channel flow-control window"),
            "unexpected aborted-open refusal: {ab_err:?}"
        );
    }

    #[test]
    fn data_after_half_close_during_awaiting_close_is_refused() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (_side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (_hold, c_1) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, c_1.into()).unwrap();

        // Close locally first; the peer's `HalfClose` then arrives while the channel is in
        // `awaiting_close_ack` and zeroes what is left of its window, so any further `Data` from
        // the peer must be refused even though bytes were still allowed before the `HalfClose`.
        mux_b.close_channel(1, &mut side_b);
        assert!(mux_b.is_awaiting_close_ack(1));
        mux_b
            .handle_frame(Frame::HalfClose { channel: 1 }, &mut side_b)
            .unwrap();
        let err = mux_b
            .handle_frame(
                Frame::Data {
                    channel: 1,
                    data: vec![b'!'; 1],
                },
                &mut side_b,
            )
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InternalError);
        assert!(
            err.message
                .contains("exceeded the per-channel flow-control window"),
            "unexpected refusal: {err:?}"
        );
    }

    #[test]
    fn data_after_peer_sent_eof_before_local_close_is_refused() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (_side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (_hold, c_1) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, c_1.into()).unwrap();

        // The peer sent EOF (`HalfClose`) before our close, so `initiate_close` records a
        // remaining window of zero and any further `Data` from the peer must be refused.
        mux_b
            .handle_frame(Frame::HalfClose { channel: 1 }, &mut side_b)
            .unwrap();
        mux_b.close_channel(1, &mut side_b);
        assert!(mux_b.is_awaiting_close_ack(1));
        let err = mux_b
            .handle_frame(
                Frame::Data {
                    channel: 1,
                    data: vec![b'!'; 1],
                },
                &mut side_b,
            )
            .unwrap_err();
        assert_eq!(err.kind, RefusalKind::InternalError);
        assert!(
            err.message
                .contains("exceeded the per-channel flow-control window"),
            "unexpected refusal: {err:?}"
        );
    }

    #[test]
    fn read_available_bounds_unparsed_buffer() {
        let (a, b) = UnixStream::pair().unwrap();
        let (mut sender, mut receiver) = (FrameLink::new(a).unwrap(), FrameLink::new(b).unwrap());
        let big = vec![b'x'; MAX_FRAME_DATA];
        let writer = std::thread::spawn(move || {
            for _ in 0..20 {
                sender
                    .enqueue(Frame::Data {
                        channel: 1,
                        data: big.clone(),
                    })
                    .unwrap();
                sender.flush_blocking(Duration::from_secs(5)).unwrap();
            }
        });
        let mut received = 0;
        let deadline = Instant::now() + Duration::from_secs(5);
        while received < 20 {
            assert!(Instant::now() < deadline);
            receiver.read_available().unwrap();
            assert!(receiver.in_bytes.len() <= MAX_INBOUND_BUFFER);
            while let Some(Frame::Data { data, .. }) = receiver.next_frame().unwrap() {
                assert_eq!(data.len(), MAX_FRAME_DATA);
                received += 1;
            }
        }
        writer.join().unwrap();
    }

    #[test]
    fn close_after_half_close_flushes_remaining_recv_buf_before_closing() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (mut client, mux_fd) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, mux_fd.into()).unwrap();

        // Deliver a full `CHANNEL_WINDOW` (256 KiB) followed immediately by `HalfClose` and `Close`
        // before `client` begins reading, so bytes remain buffered in `ch.recv_buf` when `Close`
        // arrives (exceeding Linux's default Unix socket buffer).
        let payload: Vec<u8> = (0..CHANNEL_WINDOW).map(|i| (i % 239) as u8).collect();
        for chunk in payload.chunks(MAX_FRAME_DATA) {
            mux_b
                .handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: chunk.to_vec(),
                    },
                    &mut side_b,
                )
                .unwrap();
        }
        assert!(
            !mux_b.channels[&1].recv_buf.is_empty(),
            "test requires buffered bytes waiting on `POLLOUT` before `Close` arrives"
        );
        mux_b
            .handle_frame(Frame::HalfClose { channel: 1 }, &mut side_b)
            .unwrap();
        mux_b
            .handle_frame(Frame::Close { channel: 1 }, &mut side_b)
            .unwrap();

        // Peer cannot legitimately send another `Close`, `HalfClose`, or `Data` after `Close`.
        assert!(mux_b.channels.contains_key(&1));
        assert!(
            mux_b
                .handle_frame(Frame::Close { channel: 1 }, &mut side_b)
                .is_err()
        );
        assert!(
            mux_b
                .handle_frame(Frame::HalfClose { channel: 1 }, &mut side_b)
                .is_err()
        );
        assert!(
            mux_b
                .handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: b"late".to_vec(),
                    },
                    &mut side_b,
                )
                .is_err()
        );
        assert!(
            mux_b
                .handle_frame(
                    Frame::Window {
                        channel: 1,
                        credit: 1,
                    },
                    &mut side_b,
                )
                .is_err()
        );

        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            client.read_to_end(&mut got).unwrap();
            got
        });

        let mut peer_saw_close = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while !reader.is_finished() || !peer_saw_close {
            assert!(
                Instant::now() < deadline,
                "deferred close failed to drain recv_buf and acknowledge Close"
            );
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
            side_a.read_available().unwrap();
            while let Some(frame) = side_a.next_frame().unwrap() {
                if matches!(frame, Frame::Close { channel: 1 }) {
                    peer_saw_close = true;
                }
            }
        }

        assert_eq!(reader.join().unwrap(), payload);
        assert!(!mux_b.has_channel(1));
        assert!(!mux_b.is_awaiting_close_ack(1));
    }

    #[test]
    fn peer_hangup_during_deferred_close_stops_channel_without_spinning() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (client, mux_fd) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, mux_fd.into()).unwrap();

        let payload = vec![b'h'; CHANNEL_WINDOW];
        for chunk in payload.chunks(MAX_FRAME_DATA) {
            mux_b
                .handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: chunk.to_vec(),
                    },
                    &mut side_b,
                )
                .unwrap();
        }
        assert!(!mux_b.channels[&1].recv_buf.is_empty());
        mux_b
            .handle_frame(Frame::HalfClose { channel: 1 }, &mut side_b)
            .unwrap();
        mux_b
            .handle_frame(Frame::Close { channel: 1 }, &mut side_b)
            .unwrap();
        assert!(mux_b.channels.contains_key(&1));

        // Peer shuts down both directions without reading or closing the fd, so poll reports
        // `POLLHUP` with `recv_buf` still non-empty. Without flushing on `POLLHUP`, driving `poll`
        // busy-loops hundreds of thousands of times without retiring the channel.
        client.shutdown(std::net::Shutdown::Both).unwrap();

        let deadline = Instant::now() + Duration::from_millis(500);
        let mut rounds = 0usize;
        while mux_b.has_channel(1) && Instant::now() < deadline {
            rounds += 1;
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
        }
        assert!(
            !mux_b.has_channel(1),
            "deferred close stalled for {rounds} poll rounds after peer POLLHUP"
        );
        assert!(
            rounds < 100,
            "poll busy-looped {rounds} rounds before retiring channel on POLLHUP"
        );
        side_a.read_available().unwrap();
        let mut saw_close = false;
        while let Some(frame) = side_a.next_frame().unwrap() {
            if matches!(frame, Frame::Close { channel: 1 }) {
                saw_close = true;
            }
        }
        assert!(saw_close, "expected Frame::Close reply after peer POLLHUP");

        // Local `close_channel` on a deferred channel retires it at once and acks `Close`.
        let (c2_a, c2_b) = UnixStream::pair().unwrap();
        let (mut link2_a, mut link2_b) =
            (FrameLink::new(c2_a).unwrap(), FrameLink::new(c2_b).unwrap());
        let mut mux2 = PortMux::new();
        let (_peer2, mux2_fd) = UnixStream::pair().unwrap();
        mux2.insert_connected(2, mux2_fd.into()).unwrap();
        for chunk in payload.chunks(MAX_FRAME_DATA) {
            mux2.handle_frame(
                Frame::Data {
                    channel: 2,
                    data: chunk.to_vec(),
                },
                &mut link2_b,
            )
            .unwrap();
        }
        mux2.handle_frame(Frame::HalfClose { channel: 2 }, &mut link2_b)
            .unwrap();
        mux2.handle_frame(Frame::Close { channel: 2 }, &mut link2_b)
            .unwrap();
        assert!(mux2.has_channel(2));
        mux2.close_channel(2, &mut link2_b);
        assert!(!mux2.has_channel(2));
        assert!(!mux2.is_awaiting_close_ack(2));
        link2_b.flush().unwrap();
        link2_a.read_available().unwrap();
        let mut saw_close2 = false;
        while let Some(frame) = link2_a.next_frame().unwrap() {
            if matches!(frame, Frame::Close { channel: 2 }) {
                saw_close2 = true;
            }
        }
        assert!(
            saw_close2,
            "expected Frame::Close reply from local close_channel on deferred channel"
        );
    }

    #[test]
    fn peer_close_with_empty_recv_buf_parks_channel_without_spinning() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (client, mux_fd) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, mux_fd.into()).unwrap();

        // Local peer closes while nothing is buffered for it and the other side stays silent.
        drop(client);

        let deadline = Instant::now() + Duration::from_millis(500);
        let mut rounds = 0usize;
        let mut last_fd = None;
        while Instant::now() < deadline || rounds < 3 {
            assert!(rounds < 100, "poll busy-looped {rounds} rounds on POLLHUP");
            rounds += 1;
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            last_fd = pfds.first().map(|p| p.fd);
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
        }
        assert!(
            mux_b.has_channel(1),
            "channel should stay open while remote side stays silent"
        );
        assert_eq!(last_fd, Some(-1), "hung-up channel should be parked");
        assert!(!mux_b.is_awaiting_close_ack(1));

        side_a.read_available().unwrap();
        let mut half_closes = 0usize;
        while let Some(frame) = side_a.next_frame().unwrap() {
            match frame {
                Frame::HalfClose { channel: 1 } => half_closes += 1,
                other => panic!("unexpected frame after idle peer close: {other:?}"),
            }
        }
        assert_eq!(half_closes, 1, "expected exactly one HalfClose");
    }

    #[test]
    fn parked_hung_up_channel_closes_on_remote_events_local_close_or_buffered_write() {
        let make_parked = |ch: u32| -> (FrameLink, FrameLink, PortMux) {
            let (la, lb) = UnixStream::pair().unwrap();
            let (mut sa, mut sb) = (FrameLink::new(la).unwrap(), FrameLink::new(lb).unwrap());
            let mut mux = PortMux::new();
            let (client, mux_fd) = UnixStream::pair().unwrap();
            mux.insert_connected(ch, mux_fd.into()).unwrap();
            drop(client);
            for _ in 0..2 {
                let mut pfds = Vec::new();
                let watched = mux.push_poll_fds(&mut pfds, sb.outbound_bytes());
                crate::terminal::wait(&mut pfds, Some(Duration::from_millis(5)), None).unwrap();
                mux.drive(&watched, &pfds, &mut sb).unwrap();
                sb.flush().unwrap();
            }
            sa.read_available().unwrap();
            assert!(matches!(
                sa.next_frame().unwrap(),
                Some(Frame::HalfClose { channel }) if channel == ch
            ));
            assert!(sa.next_frame().unwrap().is_none());
            let mut pfds = Vec::new();
            mux.push_poll_fds(&mut pfds, sb.outbound_bytes());
            assert_eq!(pfds[0].fd, -1, "channel {ch} must be parked");
            (sa, sb, mux)
        };

        // 1. Remote answers later: write to gone peer fails and closes the channel.
        let (mut sa, mut sb, mut mux) = make_parked(1);
        mux.handle_frame(
            Frame::Data {
                channel: 1,
                data: b"reply".to_vec(),
            },
            &mut sb,
        )
        .unwrap();
        assert!(!mux.has_channel(1));
        assert!(mux.is_awaiting_close_ack(1));
        sb.flush().unwrap();
        sa.read_available().unwrap();
        assert!(matches!(
            sa.next_frame().unwrap(),
            Some(Frame::Close { channel: 1 })
        ));

        // 2a. Remote sends only HalfClose: channel closes immediately without waiting for poll.
        let (mut sa, mut sb, mut mux) = make_parked(2);
        mux.handle_frame(Frame::HalfClose { channel: 2 }, &mut sb)
            .unwrap();
        assert!(!mux.has_channel(2));
        assert!(mux.is_awaiting_close_ack(2));
        sb.flush().unwrap();
        sa.read_available().unwrap();
        assert!(matches!(
            sa.next_frame().unwrap(),
            Some(Frame::Close { channel: 2 })
        ));

        // 2b. Remote sends only Close: channel closes immediately and acknowledges Close.
        let (mut sa, mut sb, mut mux) = make_parked(3);
        mux.handle_frame(Frame::Close { channel: 3 }, &mut sb)
            .unwrap();
        assert!(!mux.has_channel(3));
        assert!(!mux.is_awaiting_close_ack(3));
        sb.flush().unwrap();
        sa.read_available().unwrap();
        assert!(matches!(
            sa.next_frame().unwrap(),
            Some(Frame::Close { channel: 3 })
        ));

        // 3. Local close_channel (also used by unpublish) ends a parked channel at once.
        let (mut sa, mut sb, mut mux) = make_parked(4);
        mux.close_channel(4, &mut sb);
        assert!(!mux.has_channel(4));
        assert!(mux.is_awaiting_close_ack(4));
        sb.flush().unwrap();
        sa.read_available().unwrap();
        assert!(matches!(
            sa.next_frame().unwrap(),
            Some(Frame::Close { channel: 4 })
        ));

        // 4. Bytes still buffered for the peer at hang-up (without deferred Close) fail and close.
        let (la, lb) = UnixStream::pair().unwrap();
        let (mut sa, mut sb) = (FrameLink::new(la).unwrap(), FrameLink::new(lb).unwrap());
        let mut mux = PortMux::new();
        let (client, mux_fd) = UnixStream::pair().unwrap();
        mux.insert_connected(5, mux_fd.into()).unwrap();
        for _ in 0..(CHANNEL_WINDOW / MAX_FRAME_DATA) {
            mux.handle_frame(
                Frame::Data {
                    channel: 5,
                    data: vec![b'b'; MAX_FRAME_DATA],
                },
                &mut sb,
            )
            .unwrap();
        }
        assert!(!mux.channels[&5].recv_buf.is_empty());
        drop(client);
        let mut pfds = Vec::new();
        let watched = mux.push_poll_fds(&mut pfds, sb.outbound_bytes());
        assert_ne!(
            pfds[0].fd, -1,
            "buffered channel must stay polled for POLLOUT"
        );
        crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
        mux.drive(&watched, &pfds, &mut sb).unwrap();
        assert!(!mux.has_channel(5));
        assert!(mux.is_awaiting_close_ack(5));
        sb.flush().unwrap();
        sa.read_available().unwrap();
        let mut saw_close = false;
        while let Some(frame) = sa.next_frame().unwrap() {
            if matches!(frame, Frame::Close { channel: 5 }) {
                saw_close = true;
            }
        }
        assert!(
            saw_close,
            "expected Close after buffered write to hung-up peer"
        );
    }

    #[test]
    fn peer_half_close_stays_open_for_reply_until_full_close() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (mut client, mux_fd) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, mux_fd.into()).unwrap();

        client.write_all(b"ping").unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();

        // Drive for ~100 ms (at least 3 rounds) with 20 ms poll timeout: must not spin and must
        // keep the channel open.
        let deadline = Instant::now() + Duration::from_millis(100);
        let mut rounds = 0usize;
        while Instant::now() < deadline || rounds < 3 {
            assert!(
                rounds < 50,
                "half-closed idle channel busy-looped for {rounds} rounds"
            );
            rounds += 1;
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
        }
        assert!(
            mux_b.has_channel(1),
            "half-closed channel must stay open waiting for the peer's reply"
        );
        assert!(
            rounds < 50,
            "half-closed idle channel busy-looped for {rounds} rounds"
        );

        side_a.read_available().unwrap();
        let mut got_data = Vec::new();
        let mut half_closes = 0usize;
        while let Some(frame) = side_a.next_frame().unwrap() {
            match frame {
                Frame::Data { channel: 1, data } => got_data.extend_from_slice(&data),
                Frame::HalfClose { channel: 1 } => half_closes += 1,
                other => panic!("unexpected frame during half-close: {other:?}"),
            }
        }
        assert_eq!(got_data, b"ping");
        assert_eq!(half_closes, 1);

        // Remote reply still reaches the half-closed client cleanly.
        mux_b
            .handle_frame(
                Frame::Data {
                    channel: 1,
                    data: b"pong".to_vec(),
                },
                &mut side_b,
            )
            .unwrap();
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"pong");
        // Flush and consume the Window credit returned for the 4 drained reply bytes.
        side_b.flush().unwrap();
        side_a.read_available().unwrap();
        assert!(matches!(
            side_a.next_frame().unwrap(),
            Some(Frame::Window {
                channel: 1,
                credit: 4
            })
        ));

        // Now the client shuts down both directions (without dropping the fd): POLLHUP parks the
        // channel without spinning and sends neither a second HalfClose nor an early Close.
        client.shutdown(std::net::Shutdown::Both).unwrap();
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut close_rounds = 0usize;
        let mut last_fd = None;
        while Instant::now() < deadline || close_rounds < 3 {
            assert!(
                close_rounds < 50,
                "channel busy-looped for {close_rounds} rounds after Shutdown::Both"
            );
            close_rounds += 1;
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            last_fd = pfds.first().map(|p| p.fd);
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
        }
        assert!(mux_b.has_channel(1));
        assert_eq!(last_fd, Some(-1));
        side_a.read_available().unwrap();
        assert!(side_a.next_frame().unwrap().is_none());

        // Remote HalfClose still ends the parked channel immediately.
        mux_b
            .handle_frame(Frame::HalfClose { channel: 1 }, &mut side_b)
            .unwrap();
        assert!(!mux_b.has_channel(1));
        side_b.flush().unwrap();
        side_a.read_available().unwrap();
        assert!(matches!(
            side_a.next_frame().unwrap(),
            Some(Frame::Close { channel: 1 })
        ));
    }

    #[test]
    fn peer_close_with_queued_bytes_and_backpressure_preserves_all_bytes_without_spinning() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (mut side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux_b = PortMux::new();
        let (mut client, mux_fd) = UnixStream::pair().unwrap();
        mux_b.insert_connected(1, mux_fd.into()).unwrap();

        // Write more than one `MAX_FRAME_DATA` frame and close immediately while the remote side
        // is silent. Restrict `send_window` to `MAX_FRAME_DATA` so the tail must wait for a
        // `Window` credit after `client` has already closed (`POLLHUP`).
        let payload: Vec<u8> = (0..(MAX_FRAME_DATA + 12_345))
            .map(|i| ((i * 31) % 251) as u8)
            .collect();
        client.write_all(&payload).unwrap();
        drop(client);
        mux_b.channels.get_mut(&1).unwrap().send_window = MAX_FRAME_DATA;

        let mut received = Vec::new();
        let mut half_closes = 0usize;
        let mut closes = 0usize;
        let drain_link = |side_a: &mut FrameLink,
                          received: &mut Vec<u8>,
                          half_closes: &mut usize,
                          closes: &mut usize| {
            side_a.read_available().unwrap();
            while let Some(frame) = side_a.next_frame().unwrap() {
                match frame {
                    Frame::Data { channel: 1, data } => {
                        assert_eq!(*half_closes, 0, "Data must precede HalfClose");
                        assert_eq!(*closes, 0, "Data must precede Close");
                        received.extend_from_slice(&data);
                    }
                    Frame::HalfClose { channel: 1 } => {
                        assert_eq!(*closes, 0, "HalfClose must precede Close");
                        *half_closes += 1;
                    }
                    Frame::Close { channel: 1 } => *closes += 1,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        };

        // First chunk exhausts `send_window`; while paused at `send_window == 0`, `poll` must not
        // busy-loop on `POLLHUP` and the channel must stay open holding the remaining bytes.
        let deadline = Instant::now() + Duration::from_millis(120);
        let mut paused_rounds = 0usize;
        while Instant::now() < deadline || paused_rounds < 3 {
            assert!(
                paused_rounds < 50,
                "backpressured closed channel busy-looped for {paused_rounds} rounds"
            );
            paused_rounds += 1;
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
            drain_link(&mut side_a, &mut received, &mut half_closes, &mut closes);
        }
        assert_eq!(received.len(), MAX_FRAME_DATA);
        assert_eq!(half_closes, 0);
        assert_eq!(closes, 0);
        assert!(mux_b.has_channel(1));

        // Returning window credit lets the tail drain in order, followed by one HalfClose and no
        // early Close, and parks the channel without spinning.
        mux_b
            .handle_frame(
                Frame::Window {
                    channel: 1,
                    credit: MAX_FRAME_DATA as u32,
                },
                &mut side_b,
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut resume_rounds = 0usize;
        let mut last_fd = None;
        while Instant::now() < deadline || resume_rounds < 3 {
            assert!(
                resume_rounds < 50,
                "resumed closed channel busy-looped for {resume_rounds} rounds"
            );
            resume_rounds += 1;
            let mut pfds = Vec::new();
            let watched = mux_b.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            last_fd = pfds.first().map(|p| p.fd);
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(20)), None).unwrap();
            mux_b.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
            drain_link(&mut side_a, &mut received, &mut half_closes, &mut closes);
        }
        assert!(mux_b.has_channel(1));
        assert_eq!(last_fd, Some(-1));
        assert_eq!(received, payload);
        assert_eq!(half_closes, 1);
        assert_eq!(closes, 0);
    }

    #[test]
    fn unix_upload_with_late_tcp_line_delivers_all_bytes_cleanly() {
        use std::net::{TcpListener, TcpStream};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        const TOTAL: usize = 3 * 1024 * 1024;
        let payload: Vec<u8> = (0..TOTAL).map(|i| ((i * 17) % 251) as u8).collect();
        // Bytes the slow TCP service reads after the starter receives `HalfClose` (while the tail
        // still waits in `recv_buf` and the loopback TCP buffers) before writing one `late\n` line.
        let moments = [0, 16_384, 32_768, 65_536, 131_072, 196_608];
        let mut failures = Vec::new();

        for &extra_after_eof in &moments {
            let (link_sup, link_st) = UnixStream::pair().unwrap();
            let (mut sup_link, mut st_link) = (
                FrameLink::new(link_sup).unwrap(),
                FrameLink::new(link_st).unwrap(),
            );
            let (mut sup_mux, mut st_mux) = (PortMux::new(), PortMux::new());

            let (mut caller, sup_fd) = UnixStream::pair().unwrap();
            sup_mux.insert_connected(1, sup_fd.into()).unwrap();

            // Cap loopback TCP buffers so kernel autotuning (e.g. high `net.ipv4.tcp_rmem`)
            // cannot absorb the whole 3 MiB before `HalfClose` arrives at the starter.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let buf_sz: libc::c_int = 32 * 1024;
            // SAFETY: `listener` is an open socket and `buf_sz` is a live `c_int`.
            let rc = unsafe {
                libc::setsockopt(
                    listener.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const buf_sz).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0);
            let st_tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            // SAFETY: `st_tcp` is an open socket and `buf_sz` is a live `c_int`.
            let rc = unsafe {
                libc::setsockopt(
                    st_tcp.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const buf_sz).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(rc, 0);
            let (mut svc, _) = listener.accept().unwrap();
            st_mux.insert_connected(1, st_tcp.into()).unwrap();

            let to_send = payload.clone();
            let caller_thread = std::thread::spawn(move || {
                caller.write_all(&to_send).unwrap();
                drop(caller);
            });

            let eof_at_starter = Arc::new(AtomicBool::new(false));
            let eof_flag = Arc::clone(&eof_at_starter);
            let svc_thread = std::thread::spawn(move || {
                let mut got = Vec::with_capacity(TOTAL);
                let mut buf = [0u8; 32 * 1024];
                let mut after_eof = 0usize;
                let mut wrote_late = false;
                loop {
                    if !wrote_late
                        && eof_flag.load(Ordering::Acquire)
                        && after_eof >= extra_after_eof
                    {
                        let _ = svc.write_all(b"late\n");
                        wrote_late = true;
                    }
                    match svc.read(&mut buf) {
                        Ok(0) => return Ok((got, wrote_late)),
                        Ok(n) => {
                            got.extend_from_slice(&buf[..n]);
                            if eof_flag.load(Ordering::Acquire) {
                                after_eof += n;
                            }
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err((got.len(), wrote_late, e)),
                    }
                }
            });

            let deadline = Instant::now() + Duration::from_secs(10);
            while !svc_thread.is_finished()
                || sup_mux.has_channel(1)
                || st_mux.has_channel(1)
                || sup_mux.is_awaiting_close_ack(1)
                || st_mux.is_awaiting_close_ack(1)
            {
                assert!(
                    Instant::now() < deadline,
                    "moment {extra_after_eof}: pump stalled (sup_has={}, st_has={}, svc_done={})",
                    sup_mux.has_channel(1),
                    st_mux.has_channel(1),
                    svc_thread.is_finished()
                );
                for (link, mux) in [(&mut sup_link, &mut sup_mux), (&mut st_link, &mut st_mux)] {
                    link.flush().unwrap();
                    link.read_available().unwrap();
                    while let Some(frame) = link.next_frame().unwrap() {
                        mux.handle_frame(frame, link).unwrap();
                    }
                    link.flush().unwrap();
                }
                if st_mux.channels.get(&1).is_some_and(|ch| ch.peer_sent_eof) {
                    eof_at_starter.store(true, Ordering::Release);
                }
                let mut pfds = Vec::new();
                pfds.push(libc::pollfd {
                    fd: sup_link.as_fd().as_raw_fd(),
                    events: sup_link.poll_events(),
                    revents: 0,
                });
                let sup_watched = sup_mux.push_poll_fds(&mut pfds, sup_link.outbound_bytes());
                let st_link_idx = pfds.len();
                pfds.push(libc::pollfd {
                    fd: st_link.as_fd().as_raw_fd(),
                    events: st_link.poll_events(),
                    revents: 0,
                });
                let st_watched = st_mux.push_poll_fds(&mut pfds, st_link.outbound_bytes());
                crate::terminal::wait(&mut pfds, Some(Duration::from_millis(5)), None).unwrap();
                sup_mux
                    .drive(&sup_watched, &pfds[1..st_link_idx], &mut sup_link)
                    .unwrap();
                st_mux
                    .drive(&st_watched, &pfds[st_link_idx + 1..], &mut st_link)
                    .unwrap();
                sup_link.flush().unwrap();
                st_link.flush().unwrap();
                if st_mux.channels.get(&1).is_some_and(|ch| ch.peer_sent_eof) {
                    eof_at_starter.store(true, Ordering::Release);
                }
            }

            caller_thread.join().unwrap();
            match svc_thread.join().unwrap() {
                Ok((got, wrote_late)) => {
                    if !wrote_late {
                        failures.push(format!("moment {extra_after_eof}: never wrote late line"));
                    } else if got != payload {
                        failures.push(format!(
                            "moment {extra_after_eof}: got {} of {TOTAL} bytes (mismatch)",
                            got.len()
                        ));
                    }
                }
                Err((got_len, wrote_late, e)) => {
                    failures.push(format!(
                        "moment {extra_after_eof}: got {got_len} of {TOTAL} bytes (wrote_late={wrote_late}), err={e:?}"
                    ));
                }
            }
        }

        assert!(
            failures.is_empty(),
            "{} of {} moments failed:\n{}",
            failures.len(),
            moments.len(),
            failures.join("\n")
        );
    }

    fn set_sock_buf(fd: RawFd, opt: libc::c_int, bytes: libc::c_int) {
        // SAFETY: `fd` is an open socket and `bytes` is a live `c_int`.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                opt,
                (&raw const bytes).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(rc, 0, "setsockopt({opt}, {bytes}) failed");
    }

    fn capped_tcp_pair(buf_sz: libc::c_int) -> (std::net::TcpStream, std::net::TcpStream) {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        set_sock_buf(listener.as_raw_fd(), libc::SO_RCVBUF, buf_sz);
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_sock_buf(client.as_raw_fd(), libc::SO_SNDBUF, buf_sz);
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    fn pump_pair_once(
        sup_link: &mut FrameLink,
        sup_mux: &mut PortMux,
        st_link: &mut FrameLink,
        st_mux: &mut PortMux,
        max_wait: Duration,
    ) {
        for (link, mux) in [
            (&mut *sup_link, &mut *sup_mux),
            (&mut *st_link, &mut *st_mux),
        ] {
            link.flush().unwrap();
            link.read_available().unwrap();
            while let Some(frame) = link.next_frame().unwrap() {
                mux.handle_frame(frame, link)
                    .unwrap_or_else(|e| panic!("handle_frame failed: {e:?}"));
            }
            link.flush().unwrap();
        }
        let mut pfds = Vec::new();
        pfds.push(libc::pollfd {
            fd: sup_link.as_fd().as_raw_fd(),
            events: sup_link.poll_events(),
            revents: 0,
        });
        let sup_watched = sup_mux.push_poll_fds(&mut pfds, sup_link.outbound_bytes());
        let st_link_idx = pfds.len();
        pfds.push(libc::pollfd {
            fd: st_link.as_fd().as_raw_fd(),
            events: st_link.poll_events(),
            revents: 0,
        });
        let st_watched = st_mux.push_poll_fds(&mut pfds, st_link.outbound_bytes());
        let wait = [max_wait]
            .into_iter()
            .chain(sup_mux.next_timeout())
            .chain(st_mux.next_timeout())
            .min()
            .unwrap();
        crate::terminal::wait(&mut pfds, Some(wait), None).unwrap();
        sup_mux
            .drive(&sup_watched, &pfds[1..st_link_idx], sup_link)
            .unwrap();
        st_mux
            .drive(&st_watched, &pfds[st_link_idx + 1..], st_link)
            .unwrap();
        sup_link.flush().unwrap();
        st_link.flush().unwrap();
    }

    #[test]
    fn caller_close_with_unread_byte_resets_service_instead_of_clean_eof() {
        const TOTAL: usize = 3 * 1024 * 1024;
        const BUF_SZ: libc::c_int = 32 * 1024;
        let payload: Vec<u8> = (0..TOTAL).map(|i| ((i * 19) % 251) as u8).collect();
        // Read counts at which the service injects one unread byte before the caller finishes.
        let moments = [0usize, 262_144, 1_048_576, 2_097_152];
        let mut failures = Vec::new();

        for is_tcp in [false, true] {
            let kind = if is_tcp { "tcp" } else { "unix" };
            for &reply_at in &moments {
                let (link_sup, link_st) = UnixStream::pair().unwrap();
                let (mut sup_link, mut st_link) = (
                    FrameLink::new(link_sup).unwrap(),
                    FrameLink::new(link_st).unwrap(),
                );
                let (mut sup_mux, mut st_mux) = (PortMux::new(), PortMux::new());
                let (caller_fd, sup_fd): (OwnedFd, OwnedFd) = if is_tcp {
                    let (c, s) = capped_tcp_pair(BUF_SZ);
                    (c.into(), s.into())
                } else {
                    let (c, s) = UnixStream::pair().unwrap();
                    (c.into(), s.into())
                };
                sup_mux.insert_connected(1, sup_fd).unwrap();
                let (st_tcp, mut svc) = capped_tcp_pair(BUF_SZ);
                st_mux.insert_connected(1, st_tcp.into()).unwrap();

                let to_send = payload.clone();
                let caller_thread = std::thread::spawn(move || {
                    let mut written = 0usize;
                    while written < to_send.len() {
                        match send_bytes(caller_fd.as_raw_fd(), &to_send[written..]) {
                            Ok(0) => break,
                            Ok(n) => written += n,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }
                    // Wait until the service's unread byte is seated in `caller_fd`'s receive
                    // queue so `close(caller_fd)` triggers `ECONNRESET` / `RST`.
                    let mut pfd = [libc::pollfd {
                        fd: caller_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    }];
                    let _ = crate::terminal::wait(&mut pfd, Some(Duration::from_secs(2)), None);
                    drop(caller_fd);
                });

                let svc_thread = std::thread::spawn(move || {
                    let mut got = Vec::with_capacity(TOTAL);
                    let mut buf = [0u8; 32 * 1024];
                    let mut sent_reply = false;
                    loop {
                        if !sent_reply && got.len() >= reply_at {
                            svc.write_all(b"x").unwrap();
                            sent_reply = true;
                        }
                        match svc.read(&mut buf) {
                            Ok(0) => return Ok((got, sent_reply)),
                            Ok(n) => {
                                got.extend_from_slice(&buf[..n]);
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => return Err((got, sent_reply, e)),
                        }
                    }
                });

                let deadline = Instant::now() + Duration::from_secs(10);
                while !svc_thread.is_finished() || sup_mux.is_in_use(1) || st_mux.is_in_use(1) {
                    assert!(
                        Instant::now() < deadline,
                        "{kind}@{reply_at}: pump stalled (sup={}, st={}, svc={})",
                        sup_mux.is_in_use(1),
                        st_mux.is_in_use(1),
                        svc_thread.is_finished()
                    );
                    pump_pair_once(
                        &mut sup_link,
                        &mut sup_mux,
                        &mut st_link,
                        &mut st_mux,
                        Duration::from_millis(5),
                    );
                }

                caller_thread.join().unwrap();
                match svc_thread.join().unwrap() {
                    Ok((got, sent_reply)) => {
                        failures.push(format!(
                            "{kind}@{reply_at}: got clean EOF after {} of {TOTAL} bytes (sent_reply={sent_reply})",
                            got.len()
                        ));
                    }
                    Err((got, sent_reply, e)) => {
                        if !sent_reply {
                            failures.push(format!("{kind}@{reply_at}: never sent unread byte"));
                        } else if e.kind() != ErrorKind::ConnectionReset {
                            failures.push(format!(
                                "{kind}@{reply_at}: expected ConnectionReset, got {e:?} after {}",
                                got.len()
                            ));
                        } else if got.as_slice() != &payload[..got.len()] {
                            failures.push(format!(
                                "{kind}@{reply_at}: payload mismatch in first {} bytes",
                                got.len()
                            ));
                        }
                    }
                }
            }
        }

        assert!(
            failures.is_empty(),
            "{} failures:\n{}",
            failures.len(),
            failures.join("\n")
        );
    }

    fn default_tcp_pair() -> (std::net::TcpStream, std::net::TcpStream) {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        (client, server)
    }

    #[test]
    fn abrupt_close_drains_kernel_buffer_before_reset() {
        // M2: on `Close` without `HalfClose`, `recv_buf` is dropped, and every byte that already
        // left `recv_buf` for the kernel must be delivered before `SO_LINGER` sends `RST` — even
        // when the peer starts reading later and regardless of the host's `tcp_wmem`/`tcp_rmem`.
        let payload: Vec<u8> = (0..CHANNEL_WINDOW)
            .map(|i| ((i * 37) % 251) as u8)
            .collect();
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (_side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut sup_mux = PortMux::new();
        let (sup_tcp, mut caller) = capped_tcp_pair(64 * 1024);
        set_sock_buf(sup_tcp.as_raw_fd(), libc::SO_SNDBUF, 64 * 1024);
        set_sock_buf(caller.as_raw_fd(), libc::SO_RCVBUF, 32 * 1024);
        sup_mux.insert_connected(1, sup_tcp.into()).unwrap();

        for chunk in payload.chunks(MAX_FRAME_DATA) {
            sup_mux
                .handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: chunk.to_vec(),
                    },
                    &mut side_b,
                )
                .unwrap();
        }
        // Exact byte count handed to the kernel before `Close` drops `recv_buf`.
        let handed_to_kernel = payload.len() - sup_mux.buffered_recv_bytes(1).unwrap();
        assert!(handed_to_kernel > 0);
        sup_mux
            .handle_frame(Frame::Close { channel: 1 }, &mut side_b)
            .unwrap();
        assert!(
            sup_mux.channels[&1]
                .reset_drain
                .is_some_and(|d| d.last_outq > 0),
            "expected kernel-queued bytes waiting in TIOCOUTQ when Close arrived"
        );

        let caller_thread = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            let mut got = Vec::new();
            let res = caller.read_to_end(&mut got);
            (got, res)
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !caller_thread.is_finished() || sup_mux.is_in_use(1) {
            assert!(Instant::now() < deadline, "M2 drain stalled");
            let mut pfds = Vec::new();
            let watched = sup_mux.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            let wait = sup_mux.next_timeout().unwrap_or(Duration::from_millis(10));
            crate::terminal::wait(&mut pfds, Some(wait), None).unwrap();
            sup_mux.drive(&watched, &pfds, &mut side_b).unwrap();
            side_b.flush().unwrap();
        }
        let (got, res) = caller_thread.join().unwrap();
        let err = res.expect_err("caller must see a reset after abrupt close");
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
        assert_eq!(
            got.len(),
            handed_to_kernel,
            "lost {} of {} kernel-buffered bytes before reset",
            handed_to_kernel - got.len(),
            handed_to_kernel
        );
        assert_eq!(got, &payload[..handed_to_kernel]);
    }

    #[test]
    fn aborted_echo_callers_do_not_stick_channels() {
        // M1: 40 callers write to an echo service without reading and abort. A 41st caller still
        // gets its echo, and once the reset-drain limit passes neither multiplexer holds any of
        // the 40 channels.
        const CALLERS: u32 = 40;
        let (link_sup, link_st) = UnixStream::pair().unwrap();
        let (mut sup_link, mut st_link) = (
            FrameLink::new(link_sup).unwrap(),
            FrameLink::new(link_st).unwrap(),
        );
        let (mut sup_mux, mut st_mux) = (PortMux::new(), PortMux::new());

        let mut caller_threads = Vec::new();
        let mut svc_threads = Vec::new();
        let abort_now = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blob = std::sync::Arc::new(vec![b'e'; 64 * 1024]);
        for ch in 1..=CALLERS {
            let (mut caller, sup_tcp) = capped_tcp_pair(32 * 1024);
            let (st_tcp, mut svc) = capped_tcp_pair(32 * 1024);
            set_sock_buf(sup_tcp.as_raw_fd(), libc::SO_SNDBUF, 32 * 1024);
            set_sock_buf(svc.as_raw_fd(), libc::SO_SNDBUF, 32 * 1024);
            caller.set_nonblocking(true).unwrap();
            sup_mux.insert_connected(ch, sup_tcp.into()).unwrap();
            st_mux.insert_connected(ch, st_tcp.into()).unwrap();
            let to_send = std::sync::Arc::clone(&blob);
            let abort_flag = std::sync::Arc::clone(&abort_now);
            caller_threads.push(std::thread::spawn(move || {
                // It never runs out of data. The kernel lets a receive buffer grow, on some computers
                // until it holds megabytes, and only when that is full do the windows fill.
                while !abort_flag.load(std::sync::atomic::Ordering::Acquire) {
                    match caller.write(&to_send) {
                        Ok(1..) => {}
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Ok(0) | Err(_) => break,
                    }
                }
                while !abort_flag.load(std::sync::atomic::Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(2));
                }
                drop(caller);
            }));
            svc_threads.push(std::thread::spawn(move || {
                let mut buf = [0u8; 32 * 1024];
                while let Ok(n @ 1..) = svc.read(&mut buf) {
                    if svc.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }));
        }

        // Pump until all 40 channels saturate both directions' flow-control windows, so the echo
        // handlers are blocked in `write_all` while `recv_buf` holds data on both sides, then
        // abort all 40 callers without reading. The time only ends a test that has failed.
        let sat_deadline = Instant::now() + Duration::from_secs(30);
        let mut saturated = 0usize;
        while Instant::now() < sat_deadline {
            saturated = (1..=CALLERS)
                .filter(|c| {
                    sup_mux
                        .channels
                        .get(c)
                        .is_some_and(|ch| ch.send_window == 0)
                        && st_mux.channels.get(c).is_some_and(|ch| ch.send_window == 0)
                })
                .count();
            if saturated == CALLERS as usize {
                break;
            }
            pump_pair_once(
                &mut sup_link,
                &mut sup_mux,
                &mut st_link,
                &mut st_mux,
                Duration::ZERO,
            );
        }
        assert_eq!(
            saturated, CALLERS as usize,
            "channels with both windows saturated"
        );
        abort_now.store(true, std::sync::atomic::Ordering::Release);
        let deadline = Instant::now() + Duration::from_secs(5);
        while caller_threads.iter().any(|t| !t.is_finished()) {
            assert!(Instant::now() < deadline, "aborted callers did not finish");
            pump_pair_once(
                &mut sup_link,
                &mut sup_mux,
                &mut st_link,
                &mut st_mux,
                Duration::from_millis(5),
            );
        }
        for t in caller_threads {
            t.join().unwrap();
        }

        let probe_ch = CALLERS + 1;
        let (mut probe_caller, probe_sup) = default_tcp_pair();
        let (probe_st, mut probe_svc) = default_tcp_pair();
        sup_mux
            .insert_connected(probe_ch, probe_sup.into())
            .unwrap();
        st_mux.insert_connected(probe_ch, probe_st.into()).unwrap();
        let probe_svc_t = std::thread::spawn(move || {
            let mut buf = [0u8; 4];
            probe_svc.read_exact(&mut buf).unwrap();
            probe_svc.write_all(&buf).unwrap();
        });
        let probe_cli_t = std::thread::spawn(move || {
            probe_caller
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            probe_caller.write_all(b"ping").unwrap();
            let mut buf = [0u8; 4];
            probe_caller.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"ping");
        });
        while !probe_cli_t.is_finished() {
            assert!(Instant::now() < deadline, "probe channel stalled after M1");
            pump_pair_once(
                &mut sup_link,
                &mut sup_mux,
                &mut st_link,
                &mut st_mux,
                Duration::from_millis(5),
            );
        }
        probe_cli_t.join().unwrap();
        probe_svc_t.join().unwrap();

        // All 40 channels must drain and close on both sides (count channels, not elapsed time).
        let drain_deadline = Instant::now() + Duration::from_secs(5);
        while (!sup_mux.is_empty()
            || !st_mux.is_empty()
            || (1..=probe_ch).any(|c| sup_mux.is_in_use(c) || st_mux.is_in_use(c)))
            && Instant::now() < drain_deadline
        {
            pump_pair_once(
                &mut sup_link,
                &mut sup_mux,
                &mut st_link,
                &mut st_mux,
                Duration::from_millis(5),
            );
        }
        let stuck_sup = (1..=CALLERS).filter(|&c| sup_mux.is_in_use(c)).count();
        let stuck_st = (1..=CALLERS).filter(|&c| st_mux.is_in_use(c)).count();
        assert_eq!(
            (stuck_sup, stuck_st, sup_mux.len(), st_mux.len()),
            (0, 0, 0, 0),
            "channels stuck after 40 aborted echo callers"
        );
        for t in svc_threads {
            t.join().unwrap();
        }
    }

    #[test]
    fn upload_after_early_service_close_fails_instead_of_discarding() {
        // M3: service answers `done` and closes cleanly; caller then sends a large body without
        // reading `done`. The caller's write must fail rather than being silently discarded.
        let (link_sup, link_st) = UnixStream::pair().unwrap();
        let (mut sup_link, mut st_link) = (
            FrameLink::new(link_sup).unwrap(),
            FrameLink::new(link_st).unwrap(),
        );
        let (mut sup_mux, mut st_mux) = (PortMux::new(), PortMux::new());
        let (mut caller, sup_tcp) = default_tcp_pair();
        let (st_tcp, mut svc) = default_tcp_pair();
        sup_mux.insert_connected(1, sup_tcp.into()).unwrap();
        st_mux.insert_connected(1, st_tcp.into()).unwrap();

        svc.write_all(b"done").unwrap();
        drop(svc);

        let caller_thread = std::thread::spawn(move || {
            // Wait for `done` to arrive so `HalfClose` + `Close` have been sent, then send 64 MiB.
            let mut pfd = [libc::pollfd {
                fd: caller.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            let _ = crate::terminal::wait(&mut pfd, Some(Duration::from_secs(2)), None);
            let chunk = vec![b'u'; 64 * 1024];
            let mut sent = 0usize;
            while sent < 64 * 1024 * 1024 {
                match caller.write(&chunk) {
                    Ok(0) => return Err((sent, ErrorKind::WriteZero)),
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(e) => return Err((sent, e.kind())),
                }
            }
            Ok(sent)
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        while !caller_thread.is_finished() {
            assert!(Instant::now() < deadline, "M3 pump stalled");
            pump_pair_once(
                &mut sup_link,
                &mut sup_mux,
                &mut st_link,
                &mut st_mux,
                Duration::from_millis(5),
            );
        }
        let res = caller_thread.join().unwrap();
        assert!(
            res.is_err(),
            "upload after service closed must fail, not report success: {res:?}"
        );
    }

    #[test]
    fn clean_half_close_and_close_stays_clean_for_late_reader() {
        const ANSWER: usize = 512 * 1024;
        let payload: Vec<u8> = (0..ANSWER).map(|i| ((i * 41) % 251) as u8).collect();
        let (link_sup, link_st) = UnixStream::pair().unwrap();
        let (mut sup_link, mut st_link) = (
            FrameLink::new(link_sup).unwrap(),
            FrameLink::new(link_st).unwrap(),
        );
        let (mut sup_mux, mut st_mux) = (PortMux::new(), PortMux::new());
        let (mut caller, sup_tcp) = default_tcp_pair();
        let (st_tcp, mut svc) = default_tcp_pair();
        sup_mux.insert_connected(1, sup_tcp.into()).unwrap();
        st_mux.insert_connected(1, st_tcp.into()).unwrap();

        let expected = payload.clone();
        let caller_thread = std::thread::spawn(move || {
            caller.shutdown(std::net::Shutdown::Write).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let mut got = Vec::new();
            caller.read_to_end(&mut got).map(|_| got)
        });
        let svc_thread = std::thread::spawn(move || {
            let mut drain = Vec::new();
            svc.read_to_end(&mut drain).unwrap();
            svc.write_all(&payload).unwrap();
            drop(svc);
        });

        let deadline = Instant::now() + Duration::from_secs(10);
        while !caller_thread.is_finished() || sup_mux.is_in_use(1) || st_mux.is_in_use(1) {
            assert!(Instant::now() < deadline, "clean late-reader pump stalled");
            pump_pair_once(
                &mut sup_link,
                &mut sup_mux,
                &mut st_link,
                &mut st_mux,
                Duration::from_millis(5),
            );
        }
        svc_thread.join().unwrap();
        let got = caller_thread
            .join()
            .unwrap()
            .expect("normal HalfClose + Close must stay clean EOF");
        assert_eq!(got, expected);
    }

    #[test]
    fn reset_drain_closes_plainly_on_stall_and_at_once_on_hangup() {
        // 1. Stalled TCP peer with `TIOCOUTQ > 0`: `next_timeout` ticks without spinning, further
        // `Data` is refused, and once `stall_deadline` passes the socket closes plainly (no reset)
        // so the kernel keeps delivering.
        {
            let (link_a, link_b) = UnixStream::pair().unwrap();
            let (_side_a, mut side_b) = (
                FrameLink::new(link_a).unwrap(),
                FrameLink::new(link_b).unwrap(),
            );
            let mut mux = PortMux::new();
            let (mux_tcp, mut svc) = capped_tcp_pair(16 * 1024);
            mux.insert_connected(1, mux_tcp.into()).unwrap();
            let payload = vec![b'd'; CHANNEL_WINDOW];
            for chunk in payload.chunks(MAX_FRAME_DATA) {
                mux.handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: chunk.to_vec(),
                    },
                    &mut side_b,
                )
                .unwrap();
            }
            mux.handle_frame(Frame::Close { channel: 1 }, &mut side_b)
                .unwrap();
            assert_eq!(mux.buffered_recv_bytes(1), Some(0));
            assert!(mux.next_timeout().is_some_and(|d| d <= RESET_DRAIN_TICK));
            assert!(
                mux.handle_frame(
                    Frame::Data {
                        channel: 1,
                        data: vec![b'x'; 1],
                    },
                    &mut side_b,
                )
                .is_err()
            );
            let quiet = Instant::now() + Duration::from_millis(80);
            let mut rounds = 0usize;
            while Instant::now() < quiet {
                rounds += 1;
                assert!(rounds < 20, "reset drain busy-looped ({rounds})");
                let mut pfds = Vec::new();
                let watched = mux.push_poll_fds(&mut pfds, side_b.outbound_bytes());
                crate::terminal::wait(&mut pfds, mux.next_timeout(), None).unwrap();
                mux.drive(&watched, &pfds, &mut side_b).unwrap();
            }
            assert!(mux.has_channel(1));

            mux.channels
                .get_mut(&1)
                .unwrap()
                .reset_drain
                .as_mut()
                .unwrap()
                .stall_deadline = Instant::now();
            let mut pfds = Vec::new();
            let watched = mux.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            mux.drive(&watched, &pfds, &mut side_b).unwrap();
            assert!(!mux.is_in_use(1));

            let mut got = Vec::new();
            svc.read_to_end(&mut got)
                .expect("expired reset drain must close plainly so the kernel keeps delivering");
            assert!(!got.is_empty());
        }

        // 2. Peer hang-up ends `reset_drain` immediately without waiting for the 2 s limit.
        {
            let (link_a, link_b) = UnixStream::pair().unwrap();
            let (_side_a, mut side_b) = (
                FrameLink::new(link_a).unwrap(),
                FrameLink::new(link_b).unwrap(),
            );
            let mut mux = PortMux::new();
            let (mux_fd, peer) = UnixStream::pair().unwrap();
            mux.insert_connected(2, mux_fd.into()).unwrap();
            mux.handle_frame(
                Frame::Data {
                    channel: 2,
                    data: b"queued".to_vec(),
                },
                &mut side_b,
            )
            .unwrap();
            mux.handle_frame(Frame::Close { channel: 2 }, &mut side_b)
                .unwrap();
            assert!(mux.has_channel(2));
            peer.shutdown(std::net::Shutdown::Both).unwrap();
            let mut pfds = Vec::new();
            let watched = mux.push_poll_fds(&mut pfds, side_b.outbound_bytes());
            crate::terminal::wait(&mut pfds, Some(Duration::from_millis(50)), None).unwrap();
            mux.drive(&watched, &pfds, &mut side_b).unwrap();
            assert!(!mux.is_in_use(2));
            drop(peer);
        }
    }

    #[test]
    fn abrupt_close_with_empty_outq_resets_tcp_peer() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (_side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux = PortMux::new();
        let (mux_tcp, mut caller) = default_tcp_pair();
        mux.insert_connected(1, mux_tcp.into()).unwrap();

        mux.handle_frame(
            Frame::Data {
                channel: 1,
                data: vec![b'z'; 1_000],
            },
            &mut side_b,
        )
        .unwrap();
        let mut buf = [0u8; 1_000];
        caller.read_exact(&mut buf).unwrap();
        let wait_until = Instant::now() + Duration::from_secs(2);
        while socket_unsent_bytes(&mux.channels[&1].fd) != Some(0) && Instant::now() < wait_until {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(socket_unsent_bytes(&mux.channels[&1].fd), Some(0));

        mux.handle_frame(Frame::Close { channel: 1 }, &mut side_b)
            .unwrap();
        assert!(!mux.is_in_use(1));

        let mut tail = [0u8; 16];
        let err = caller
            .read(&mut tail)
            .expect_err("abrupt Close with empty TIOCOUTQ must reset the TCP peer");
        assert_eq!(err.kind(), ErrorKind::ConnectionReset);
    }

    #[test]
    fn reset_drain_restarts_deadline_on_progress() {
        let (link_a, link_b) = UnixStream::pair().unwrap();
        let (_side_a, mut side_b) = (
            FrameLink::new(link_a).unwrap(),
            FrameLink::new(link_b).unwrap(),
        );
        let mut mux = PortMux::new();
        let (mux_tcp, mut svc) = capped_tcp_pair(16 * 1024);
        set_sock_buf(mux_tcp.as_raw_fd(), libc::SO_SNDBUF, 64 * 1024);
        mux.insert_connected(1, mux_tcp.into()).unwrap();

        for _ in 0..(CHANNEL_WINDOW / MAX_FRAME_DATA) {
            mux.handle_frame(
                Frame::Data {
                    channel: 1,
                    data: vec![b'p'; MAX_FRAME_DATA],
                },
                &mut side_b,
            )
            .unwrap();
        }
        mux.handle_frame(Frame::Close { channel: 1 }, &mut side_b)
            .unwrap();
        let initial_outq = mux.channels[&1].reset_drain.unwrap().last_outq;
        assert!(initial_outq > 0);

        // Read enough that `TIOCOUTQ` strictly shrinks while staying non-zero.
        let mut buf = [0u8; 16 * 1024];
        let mut shrank = false;
        for _ in 0..8 {
            assert!(svc.read(&mut buf).unwrap() > 0);
            let wait_until = Instant::now() + Duration::from_millis(100);
            while Instant::now() < wait_until {
                if let Some(q) = socket_unsent_bytes(&mux.channels[&1].fd)
                    && q > 0
                    && q < initial_outq
                {
                    shrank = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            if shrank {
                break;
            }
        }
        assert!(shrank, "expected TIOCOUTQ to shrink while staying non-zero");

        // Move `stall_deadline` into the past, then drive once: progress must keep the channel
        // open and push `stall_deadline` forward by `RESET_DRAIN_TIMEOUT`.
        mux.channels
            .get_mut(&1)
            .unwrap()
            .reset_drain
            .as_mut()
            .unwrap()
            .stall_deadline = Instant::now() - Duration::from_millis(1);
        let mut pfds = Vec::new();
        let watched = mux.push_poll_fds(&mut pfds, side_b.outbound_bytes());
        mux.drive(&watched, &pfds, &mut side_b).unwrap();
        assert!(mux.has_channel(1), "progress must keep reset_drain open");
        let updated = mux.channels[&1].reset_drain.unwrap();
        assert!(updated.last_outq < initial_outq);
        assert!(
            updated.stall_deadline > Instant::now() + Duration::from_secs(1),
            "progress must move stall_deadline forward"
        );
        drop(svc);
    }
}
