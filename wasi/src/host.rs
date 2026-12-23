//! WASI 0.2's interfaces over this program's capabilities.
//!
//! Each import is one function of WASI 0.2's WIT as the canonical ABI
//! lowers it to a core function: handles are `i32`s into this host's
//! table of resources; strings and lists are a pointer and a length into
//! the program's memory; a result that does not flatten to one value is
//! written where the last argument points, laid out as the canonical ABI
//! lays it out (its discriminant first, its payload at the payload's
//! alignment). A list the host returns is put in memory the program
//! allocates (its `cabi_realloc` export).

use crate::http::{
    BodyBuf, Fields, FutureIncomingResponse, FutureTrailers, HttpError, HttpMethod, HttpScheme, IncomingBody, IncomingResponse,
    MAX_REQUEST_BODY_BYTES, OutgoingBody, OutgoingRequest, RequestOptions, is_valid_path_with_query, parse_authority, perform_outgoing,
};
use crate::sockets::{ResolveStream, TcpConn, TcpPool, TcpSocket, TcpSocketState, UdpBound, UdpSocket, UdpSocketState, net_code};
use alloc::collections::VecDeque;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use silica_idl_rt::{CallError, TransportError};
use silica_protocols::fs::directory::{self as dir, EntryKind, Error as DirError};
use silica_protocols::fs::file::{self as file, Error as FileError};
use silica_protocols::net::tcp::Endpoint as TcpEndpoint;
use silica_protocols::net::udp::Endpoint as UdpEndpoint;
use silica_rt::ipc::{Channel, Handle};
use silica_rt::mem::Lent;
use silica_rt::ring::{Read, STREAM_HEADER, StreamConsumer, StreamProducer};
use silica_rt::slots;
use silica_rt::sys::{self, Cap, ObjectType, Rights, Wait};
use silica_wasm::{ComponentHost, FuncType, Machine, Module, Trap, ValType};

type Dir = dir::Client<Channel, Handle>;
type File = file::Client<Channel, Handle>;
/// A directory, and a name in it.
type Place = (Rc<RefCell<Dir>>, String);
/// A directory, and the flags of the descriptor it is.
type Held = (Rc<RefCell<Dir>>, u8);
/// Shared in-memory stdin buffer `(bytes, read_offset)`.
type StdinBuf = Rc<RefCell<(Vec<u8>, usize)>>;
/// Shared in-memory stdout/stderr capture buffer.
type OutBuf = Rc<RefCell<Vec<u8>>>;

/// Stat metadata returned by [`Host::stat_of`] / [`Host::stat_at`].
struct StatInfo {
    ty: u8,
    size: u64,
    modified: u64,
    id: u64,
}

/// The most a message carries of a file's bytes.
const CHUNK: usize = 4096;
/// Maximum live resource handles a program may hold at once.
const MAX_HANDLES: usize = 4096;
/// Maximum pollables accepted by a single `poll` call.
const MAX_POLL: usize = 1024;
/// The directory service's scopes.
const READ: u32 = 1;
const WRITE: u32 = 2;
const ALL: u32 = 0x1f;

/// `wasi:filesystem/types`' `error-code`.
mod code {
    pub const ACCESS: u8 = 0;
    pub const BAD_DESCRIPTOR: u8 = 3;
    pub const EXIST: u8 = 7;
    pub const INVALID: u8 = 12;
    pub const IO: u8 = 13;
    pub const IS_DIRECTORY: u8 = 14;
    pub const NO_ENTRY: u8 = 20;
    pub const INSUFFICIENT_MEMORY: u8 = 22;
    pub const INSUFFICIENT_SPACE: u8 = 23;
    pub const NOT_DIRECTORY: u8 = 24;
    pub const NOT_EMPTY: u8 = 25;
    pub const NOT_PERMITTED: u8 = 31;
    pub const READ_ONLY: u8 = 33;
}

/// `descriptor-type`.
const TYPE_DIRECTORY: u8 = 3;
const TYPE_REGULAR_FILE: u8 = 6;
/// `descriptor-flags`.
const FLAG_READ: u8 = 1;
const FLAG_WRITE: u8 = 2;
const FLAG_MUTATE_DIRECTORY: u8 = 32;
/// `open-flags`.
const OPEN_CREATE: u32 = 1;
const OPEN_DIRECTORY: u32 = 2;
const OPEN_EXCLUSIVE: u32 = 4;
const OPEN_TRUNCATE: u32 = 8;

/// Why the program is refused, for its log, and the trap that ends it.
fn refuse(said: &mut String, why: &str) -> Trap {
    *said = String::from(why);
    Trap::Host(1)
}

fn dir_code(e: CallError<DirError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            DirError::NotFound => code::NO_ENTRY,
            DirError::AlreadyExists => code::EXIST,
            DirError::NotADirectory => code::NOT_DIRECTORY,
            DirError::NotAFile => code::IS_DIRECTORY,
            DirError::NotEmpty => code::NOT_EMPTY,
            DirError::InvalidName | DirError::Invalid => code::INVALID,
            DirError::NoSpace => code::INSUFFICIENT_SPACE,
            DirError::ReadOnly => code::READ_ONLY,
            DirError::NoRoom => code::INSUFFICIENT_MEMORY,
            DirError::WrongKey => code::ACCESS,
            _ => code::IO,
        },
        CallError::Transport(t) => transport_code(t),
    }
}

fn file_code(e: CallError<FileError>) -> u8 {
    match e {
        CallError::Error(e) => match e {
            FileError::Invalid => code::INVALID,
            FileError::NoSpace => code::INSUFFICIENT_SPACE,
            FileError::ReadOnly => code::READ_ONLY,
            FileError::NoRoom => code::INSUFFICIENT_MEMORY,
            _ => code::IO,
        },
        CallError::Transport(t) => transport_code(t),
    }
}

/// A capability revoked, or one that does not allow the call: no
/// authority (`access`).
fn transport_code(t: TransportError) -> u8 {
    match t {
        TransportError::Revoked | TransportError::PermissionDenied => code::ACCESS,
        _ => code::IO,
    }
}

/// A granted shared-memory `silica_rt::ring` stdin pipe.
struct RingIn {
    _lent: Lent,
    consumer: StreamConsumer,
}

/// A granted shared-memory `silica_rt::ring` stdout/stderr pipe.
struct RingOut {
    _lent: Lent,
    producer: StreamProducer,
    closed: bool,
}

impl RingOut {
    fn close_once(&mut self) {
        if !self.closed {
            self.closed = true;
            self.producer.close(0);
        }
    }
}

impl Drop for RingOut {
    fn drop(&mut self) {
        self.close_once();
    }
}

fn map_ring_in(cap: Cap) -> Option<Rc<RefCell<RingIn>>> {
    let info = sys::inspect_slot(slots::SPACE, cap.0).ok().flatten().filter(|i| i.ty == ObjectType::Frame)?;
    let lent = Lent::map(cap, info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let reg = lent.region();
    let header = reg.part(0, STREAM_HEADER)?;
    let data = reg.part(STREAM_HEADER, reg.len().checked_sub(STREAM_HEADER)?)?;
    let consumer = StreamConsumer::new(header, data)?;
    Some(Rc::new(RefCell::new(RingIn { _lent: lent, consumer })))
}

fn map_ring_out(cap: Cap) -> Option<Rc<RefCell<RingOut>>> {
    let info = sys::inspect_slot(slots::SPACE, cap.0).ok().flatten().filter(|i| i.ty == ObjectType::Frame)?;
    let lent = Lent::map(cap, info.bits, Rights(Rights::READ.0 | Rights::WRITE.0)).ok()?;
    let reg = lent.region();
    let header = reg.part(0, STREAM_HEADER)?;
    let data = reg.part(STREAM_HEADER, reg.len().checked_sub(STREAM_HEADER)?)?;
    let producer = StreamProducer::new(header, data)?;
    Some(Rc::new(RefCell::new(RingOut { _lent: lent, producer, closed: false })))
}

fn grant_cap(s: &str) -> Option<Cap> {
    s.parse::<u64>().ok().filter(|&g| g < 64).map(|g| Cap(slots::FIRST_GRANT + g))
}

fn parse_option<'a>(options: &'a str, key: &str) -> Option<&'a str> {
    options.split_ascii_whitespace().find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
}

/// Extract ONLY explicit `env=<k>=<v>` entries from host options, never
/// leaking internal options (`module=`, `dirs=`, `pages=`, `tcp=`, `dns=`,
/// `stdin=`, `stdout=`, `stderr=`, `args=`, `name=`).
fn parse_env(options: &str) -> Vec<(String, String)> {
    options
        .split_ascii_whitespace()
        .filter_map(|w| w.strip_prefix("env=")?.split_once('='))
        .filter(|(k, _)| !k.is_empty())
        .map(|(k, v)| (String::from(k), String::from(v)))
        .collect()
}

/// What a handle names.
enum Res {
    Dir {
        d: Rc<RefCell<Dir>>,
        flags: u8,
    },
    File {
        f: Rc<RefCell<File>>,
        flags: u8,
    },
    DirStream {
        d: Rc<RefCell<Dir>>,
        cursor: u64,
        done: bool,
        pending: VecDeque<(u8, String)>,
    },
    In(In),
    Out(Out),
    /// `wasi:io/error`: what failed.
    Error(String),
    /// Ready at this monotonic time (0: now).
    Pollable(u64),
    /// `wasi:sockets/network`: capability-checked handle.
    Network,
    TcpSocket(TcpSocket),
    UdpSocket(UdpSocket),
    UdpIn(Rc<RefCell<UdpBound>>),
    UdpOut(Rc<RefCell<UdpBound>>),
    ResolveStream(ResolveStream),
    // wasi:http/types@0.2.*
    HttpFields(Rc<RefCell<Fields>>),
    HttpRequest(OutgoingRequest),
    HttpOutBody(OutgoingBody),
    HttpOptions(RequestOptions),
    HttpFuture(FutureIncomingResponse),
    HttpResponse(IncomingResponse),
    HttpInBody(IncomingBody),
    HttpFutureTrailers(FutureTrailers),
}

enum In {
    /// Standard input: nothing.
    Empty,
    /// In-memory buffer (for tests / embedders).
    Buffer(StdinBuf),
    /// Shared-memory ring frame granted via `stdin=<grant>`.
    Ring(Rc<RefCell<RingIn>>),
    File {
        f: Rc<RefCell<File>>,
        at: u64,
    },
    Tcp(Rc<RefCell<TcpConn>>),
}

enum Out {
    /// Standard output and error: the log, a line at a time.
    Log,
    /// In-memory capture buffer (for tests / embedders).
    Buffer(OutBuf),
    /// Shared-memory ring frame granted via `stdout=<grant>` / `stderr=<grant>`.
    Ring(Rc<RefCell<RingOut>>),
    File {
        f: Rc<RefCell<File>>,
        at: u64,
        append: bool,
    },
    Tcp(Rc<RefCell<TcpConn>>),
    /// Bounded in-memory outgoing HTTP request body buffer.
    HttpBody(BodyBuf),
}

/// One of WASI 0.2's functions, as an import names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum F {
    ReadViaStream,
    WriteViaStream,
    AppendViaStream,
    GetType,
    GetFlags,
    Stat,
    StatAt,
    OpenAt,
    Read,
    Write,
    ReadDirectory,
    CreateDirectoryAt,
    RemoveDirectoryAt,
    UnlinkFileAt,
    RenameAt,
    Sync,
    SetSize,
    IsSameObject,
    MetadataHash,
    MetadataHashAt,
    DropDescriptor,
    ReadDirectoryEntry,
    DropDirStream,
    FilesystemErrorCode,
    GetDirectories,
    InRead,
    InBlockingRead,
    InSkip,
    InBlockingSkip,
    InSubscribe,
    DropIn,
    CheckWrite,
    OutWrite,
    OutBlockingWrite,
    OutFlush,
    OutSubscribe,
    WriteZeroes,
    DropOut,
    ErrorToDebugString,
    DropError,
    PollableReady,
    PollableBlock,
    DropPollable,
    Poll,
    MonotonicNow,
    MonotonicResolution,
    SubscribeInstant,
    SubscribeDuration,
    WallNow,
    WallResolution,
    RandomBytes,
    RandomU64,
    InsecureSeed,
    GetEnvironment,
    GetArguments,
    InitialCwd,
    Exit,
    ExitWithCode,
    GetStdin,
    GetStdout,
    GetStderr,
    NoTerminal,
    DropTerminal,
    // wasi:sockets/*
    InstanceNetwork,
    DropNetwork,
    CreateTcpSocket,
    TcpStartBind,
    TcpFinishBind,
    TcpStartConnect,
    TcpFinishConnect,
    TcpStartListen,
    TcpFinishListen,
    TcpAccept,
    TcpLocalAddress,
    TcpRemoteAddress,
    TcpIsListening,
    TcpAddressFamily,
    TcpSetBacklog,
    TcpKeepAliveEnabled,
    TcpSetKeepAliveEnabled,
    TcpKeepAliveIdle,
    TcpSetKeepAliveIdle,
    TcpKeepAliveInterval,
    TcpSetKeepAliveInterval,
    TcpKeepAliveCount,
    TcpSetKeepAliveCount,
    TcpHopLimit,
    TcpSetHopLimit,
    TcpRecvBufSize,
    TcpSetRecvBufSize,
    TcpSendBufSize,
    TcpSetSendBufSize,
    TcpSubscribe,
    TcpShutdown,
    DropTcpSocket,
    CreateUdpSocket,
    UdpStartBind,
    UdpFinishBind,
    UdpStream,
    UdpLocalAddress,
    UdpRemoteAddress,
    UdpAddressFamily,
    UdpHopLimit,
    UdpSetHopLimit,
    UdpRecvBufSize,
    UdpSetRecvBufSize,
    UdpSendBufSize,
    UdpSetSendBufSize,
    UdpSubscribe,
    DropUdpSocket,
    UdpInReceive,
    UdpInSubscribe,
    DropUdpIn,
    UdpOutCheckSend,
    UdpOutSend,
    UdpOutSubscribe,
    DropUdpOut,
    ResolveAddresses,
    ResolveNextAddress,
    ResolveSubscribe,
    DropResolveStream,
    // wasi:http/*
    HttpErrorCode,
    FieldsNew,
    FieldsFromList,
    FieldsGet,
    FieldsHas,
    FieldsSet,
    FieldsDelete,
    FieldsAppend,
    FieldsEntries,
    FieldsClone,
    DropFields,
    OutReqNew,
    OutReqBody,
    OutReqMethod,
    OutReqSetMethod,
    OutReqPath,
    OutReqSetPath,
    OutReqScheme,
    OutReqSetScheme,
    OutReqAuthority,
    OutReqSetAuthority,
    OutReqHeaders,
    DropOutReq,
    ReqOptsNew,
    ReqOptsConnectTimeout,
    ReqOptsSetConnectTimeout,
    ReqOptsFirstByteTimeout,
    ReqOptsSetFirstByteTimeout,
    ReqOptsBetweenBytesTimeout,
    ReqOptsSetBetweenBytesTimeout,
    DropReqOpts,
    OutBodyWrite,
    OutBodyFinish,
    DropOutBody,
    FutureRespSubscribe,
    FutureRespGet,
    DropFutureResp,
    InRespStatus,
    InRespHeaders,
    InRespConsume,
    DropInResp,
    InBodyStream,
    InBodyFinish,
    DropInBody,
    FutureTrailersSubscribe,
    FutureTrailersGet,
    DropFutureTrailers,
    HttpHandle,
    Missing,
}

/// The function `module`'s `name` is, for a WASI 0.2 interface.
fn function(module: &str, name: &str) -> Result<F, &'static str> {
    let Some((interface, version)) = module.split_once('@') else { return Err("not a WASI 0.2 interface") };
    if !version.starts_with("0.2.") {
        return Err("another version of WASI");
    }
    use F::*;
    Ok(match (interface, name) {
        ("wasi:filesystem/types", n) => match n {
            "[method]descriptor.read-via-stream" => ReadViaStream,
            "[method]descriptor.write-via-stream" => WriteViaStream,
            "[method]descriptor.append-via-stream" => AppendViaStream,
            "[method]descriptor.get-type" => GetType,
            "[method]descriptor.get-flags" => GetFlags,
            "[method]descriptor.stat" => Stat,
            "[method]descriptor.stat-at" => StatAt,
            "[method]descriptor.open-at" => OpenAt,
            "[method]descriptor.read" => Read,
            "[method]descriptor.write" => Write,
            "[method]descriptor.read-directory" => ReadDirectory,
            "[method]descriptor.create-directory-at" => CreateDirectoryAt,
            "[method]descriptor.remove-directory-at" => RemoveDirectoryAt,
            "[method]descriptor.unlink-file-at" => UnlinkFileAt,
            "[method]descriptor.rename-at" => RenameAt,
            "[method]descriptor.sync" | "[method]descriptor.sync-data" => Sync,
            "[method]descriptor.set-size" => SetSize,
            "[method]descriptor.is-same-object" => IsSameObject,
            "[method]descriptor.metadata-hash" => MetadataHash,
            "[method]descriptor.metadata-hash-at" => MetadataHashAt,
            "[resource-drop]descriptor" => DropDescriptor,
            "[method]directory-entry-stream.read-directory-entry" => ReadDirectoryEntry,
            "[resource-drop]directory-entry-stream" => DropDirStream,
            "filesystem-error-code" => FilesystemErrorCode,
            _ => return Err("not provided: links, symbolic links, times and advice have no place here"),
        },
        ("wasi:filesystem/preopens", "get-directories") => GetDirectories,
        ("wasi:io/streams", n) => match n {
            "[method]input-stream.read" => InRead,
            "[method]input-stream.blocking-read" => InBlockingRead,
            "[method]input-stream.skip" => InSkip,
            "[method]input-stream.blocking-skip" => InBlockingSkip,
            "[method]input-stream.subscribe" => InSubscribe,
            "[resource-drop]input-stream" => DropIn,
            "[method]output-stream.check-write" => CheckWrite,
            "[method]output-stream.write" => OutWrite,
            "[method]output-stream.blocking-write-and-flush" => OutBlockingWrite,
            "[method]output-stream.flush" | "[method]output-stream.blocking-flush" => OutFlush,
            "[method]output-stream.subscribe" => OutSubscribe,
            "[method]output-stream.write-zeroes" | "[method]output-stream.blocking-write-zeroes-and-flush" => WriteZeroes,
            "[resource-drop]output-stream" => DropOut,
            _ => return Err("not provided: splice"),
        },
        ("wasi:io/error", "[method]error.to-debug-string") => ErrorToDebugString,
        ("wasi:io/error", "[resource-drop]error") => DropError,
        ("wasi:io/poll", "[method]pollable.ready") => PollableReady,
        ("wasi:io/poll", "[method]pollable.block") => PollableBlock,
        ("wasi:io/poll", "[resource-drop]pollable") => DropPollable,
        ("wasi:io/poll", "poll") => Poll,
        ("wasi:clocks/monotonic-clock", "now") => MonotonicNow,
        ("wasi:clocks/monotonic-clock", "resolution") => MonotonicResolution,
        ("wasi:clocks/monotonic-clock", "subscribe-instant") => SubscribeInstant,
        ("wasi:clocks/monotonic-clock", "subscribe-duration") => SubscribeDuration,
        ("wasi:clocks/wall-clock", "now") => WallNow,
        ("wasi:clocks/wall-clock", "resolution") => WallResolution,
        ("wasi:random/random", "get-random-bytes") | ("wasi:random/insecure", "get-insecure-random-bytes") => RandomBytes,
        ("wasi:random/random", "get-random-u64") | ("wasi:random/insecure", "get-insecure-random-u64") => RandomU64,
        ("wasi:random/insecure-seed", "insecure-seed") => InsecureSeed,
        ("wasi:cli/environment", "get-environment") => GetEnvironment,
        ("wasi:cli/environment", "get-arguments") => GetArguments,
        ("wasi:cli/environment", "initial-cwd") => InitialCwd,
        ("wasi:cli/exit", "exit") => Exit,
        ("wasi:cli/exit", "exit-with-code") => ExitWithCode,
        ("wasi:cli/stdin", "get-stdin") => GetStdin,
        ("wasi:cli/stdout", "get-stdout") => GetStdout,
        ("wasi:cli/stderr", "get-stderr") => GetStderr,
        ("wasi:cli/terminal-stdin", "get-terminal-stdin")
        | ("wasi:cli/terminal-stdout", "get-terminal-stdout")
        | ("wasi:cli/terminal-stderr", "get-terminal-stderr") => NoTerminal,
        ("wasi:cli/terminal-input", "[resource-drop]terminal-input") | ("wasi:cli/terminal-output", "[resource-drop]terminal-output") => {
            DropTerminal
        }
        ("wasi:sockets/instance-network", "instance-network") => InstanceNetwork,
        ("wasi:sockets/network", "[resource-drop]network") => DropNetwork,
        ("wasi:sockets/tcp-create-socket", "create-tcp-socket") => CreateTcpSocket,
        ("wasi:sockets/tcp", n) => match n {
            "[method]tcp-socket.start-bind" => TcpStartBind,
            "[method]tcp-socket.finish-bind" => TcpFinishBind,
            "[method]tcp-socket.start-connect" => TcpStartConnect,
            "[method]tcp-socket.finish-connect" => TcpFinishConnect,
            "[method]tcp-socket.start-listen" => TcpStartListen,
            "[method]tcp-socket.finish-listen" => TcpFinishListen,
            "[method]tcp-socket.accept" => TcpAccept,
            "[method]tcp-socket.local-address" => TcpLocalAddress,
            "[method]tcp-socket.remote-address" => TcpRemoteAddress,
            "[method]tcp-socket.is-listening" => TcpIsListening,
            "[method]tcp-socket.address-family" => TcpAddressFamily,
            "[method]tcp-socket.set-listen-backlog-size" => TcpSetBacklog,
            "[method]tcp-socket.keep-alive-enabled" => TcpKeepAliveEnabled,
            "[method]tcp-socket.set-keep-alive-enabled" => TcpSetKeepAliveEnabled,
            "[method]tcp-socket.keep-alive-idle-time" => TcpKeepAliveIdle,
            "[method]tcp-socket.set-keep-alive-idle-time" => TcpSetKeepAliveIdle,
            "[method]tcp-socket.keep-alive-interval" => TcpKeepAliveInterval,
            "[method]tcp-socket.set-keep-alive-interval" => TcpSetKeepAliveInterval,
            "[method]tcp-socket.keep-alive-count" => TcpKeepAliveCount,
            "[method]tcp-socket.set-keep-alive-count" => TcpSetKeepAliveCount,
            "[method]tcp-socket.hop-limit" => TcpHopLimit,
            "[method]tcp-socket.set-hop-limit" => TcpSetHopLimit,
            "[method]tcp-socket.receive-buffer-size" => TcpRecvBufSize,
            "[method]tcp-socket.set-receive-buffer-size" => TcpSetRecvBufSize,
            "[method]tcp-socket.send-buffer-size" => TcpSendBufSize,
            "[method]tcp-socket.set-send-buffer-size" => TcpSetSendBufSize,
            "[method]tcp-socket.subscribe" => TcpSubscribe,
            "[method]tcp-socket.shutdown" => TcpShutdown,
            "[resource-drop]tcp-socket" => DropTcpSocket,
            _ => return Err("unknown tcp socket method"),
        },
        ("wasi:sockets/udp-create-socket", "create-udp-socket") => CreateUdpSocket,
        ("wasi:sockets/udp", n) => match n {
            "[method]udp-socket.start-bind" => UdpStartBind,
            "[method]udp-socket.finish-bind" => UdpFinishBind,
            "[method]udp-socket.stream" => UdpStream,
            "[method]udp-socket.local-address" => UdpLocalAddress,
            "[method]udp-socket.remote-address" => UdpRemoteAddress,
            "[method]udp-socket.address-family" => UdpAddressFamily,
            "[method]udp-socket.unicast-hop-limit" => UdpHopLimit,
            "[method]udp-socket.set-unicast-hop-limit" => UdpSetHopLimit,
            "[method]udp-socket.receive-buffer-size" => UdpRecvBufSize,
            "[method]udp-socket.set-receive-buffer-size" => UdpSetRecvBufSize,
            "[method]udp-socket.send-buffer-size" => UdpSendBufSize,
            "[method]udp-socket.set-send-buffer-size" => UdpSetSendBufSize,
            "[method]udp-socket.subscribe" => UdpSubscribe,
            "[resource-drop]udp-socket" => DropUdpSocket,
            "[method]incoming-datagram-stream.receive" => UdpInReceive,
            "[method]incoming-datagram-stream.subscribe" => UdpInSubscribe,
            "[resource-drop]incoming-datagram-stream" => DropUdpIn,
            "[method]outgoing-datagram-stream.check-send" => UdpOutCheckSend,
            "[method]outgoing-datagram-stream.send" => UdpOutSend,
            "[method]outgoing-datagram-stream.subscribe" => UdpOutSubscribe,
            "[resource-drop]outgoing-datagram-stream" => DropUdpOut,
            _ => return Err("unknown udp socket method"),
        },
        ("wasi:sockets/ip-name-lookup", n) => match n {
            "resolve-addresses" | "start-resolve-addresses" => ResolveAddresses,
            "[method]resolve-address-stream.resolve-next-address" => ResolveNextAddress,
            "[method]resolve-address-stream.subscribe" => ResolveSubscribe,
            "[resource-drop]resolve-address-stream" => DropResolveStream,
            _ => return Err("unknown ip-name-lookup function"),
        },
        ("wasi:http/types", n) => match n {
            "http-error-code" => HttpErrorCode,
            "[constructor]fields" => FieldsNew,
            "[static]fields.from-list" => FieldsFromList,
            "[method]fields.get" => FieldsGet,
            "[method]fields.has" => FieldsHas,
            "[method]fields.set" => FieldsSet,
            "[method]fields.delete" => FieldsDelete,
            "[method]fields.append" => FieldsAppend,
            "[method]fields.entries" => FieldsEntries,
            "[method]fields.clone" => FieldsClone,
            "[resource-drop]fields" => DropFields,
            "[constructor]outgoing-request" => OutReqNew,
            "[method]outgoing-request.body" => OutReqBody,
            "[method]outgoing-request.method" => OutReqMethod,
            "[method]outgoing-request.set-method" => OutReqSetMethod,
            "[method]outgoing-request.path-with-query" => OutReqPath,
            "[method]outgoing-request.set-path-with-query" => OutReqSetPath,
            "[method]outgoing-request.scheme" => OutReqScheme,
            "[method]outgoing-request.set-scheme" => OutReqSetScheme,
            "[method]outgoing-request.authority" => OutReqAuthority,
            "[method]outgoing-request.set-authority" => OutReqSetAuthority,
            "[method]outgoing-request.headers" => OutReqHeaders,
            "[resource-drop]outgoing-request" => DropOutReq,
            "[constructor]request-options" => ReqOptsNew,
            "[method]request-options.connect-timeout" => ReqOptsConnectTimeout,
            "[method]request-options.set-connect-timeout" => ReqOptsSetConnectTimeout,
            "[method]request-options.first-byte-timeout" => ReqOptsFirstByteTimeout,
            "[method]request-options.set-first-byte-timeout" => ReqOptsSetFirstByteTimeout,
            "[method]request-options.between-bytes-timeout" => ReqOptsBetweenBytesTimeout,
            "[method]request-options.set-between-bytes-timeout" => ReqOptsSetBetweenBytesTimeout,
            "[resource-drop]request-options" => DropReqOpts,
            "[method]outgoing-body.write" => OutBodyWrite,
            "[static]outgoing-body.finish" => OutBodyFinish,
            "[resource-drop]outgoing-body" => DropOutBody,
            "[method]future-incoming-response.subscribe" => FutureRespSubscribe,
            "[method]future-incoming-response.get" => FutureRespGet,
            "[resource-drop]future-incoming-response" => DropFutureResp,
            "[method]incoming-response.status" => InRespStatus,
            "[method]incoming-response.headers" => InRespHeaders,
            "[method]incoming-response.consume" => InRespConsume,
            "[resource-drop]incoming-response" => DropInResp,
            "[method]incoming-body.stream" => InBodyStream,
            "[static]incoming-body.finish" => InBodyFinish,
            "[resource-drop]incoming-body" => DropInBody,
            "[method]future-trailers.subscribe" => FutureTrailersSubscribe,
            "[method]future-trailers.get" => FutureTrailersGet,
            "[resource-drop]future-trailers" => DropFutureTrailers,
            _ => return Err("unknown wasi:http/types function"),
        },
        ("wasi:http/outgoing-handler", "handle") => HttpHandle,
        _ => return Err("not an interface or function this host provides"),
    })
}

/// The exact core WebAssembly signature `(params, results)` that the
/// canonical ABI lowers each WASI 0.2 function to.
fn signature(f: F) -> (&'static [ValType], &'static [ValType]) {
    use F::*;
    use ValType::{I32, I64};
    const I32_15: &[ValType] = &[I32; 15];
    match f {
        ReadViaStream | WriteViaStream => (&[I32, I64, I32], &[]),
        AppendViaStream
        | GetType
        | GetFlags
        | Stat
        | ReadDirectory
        | ReadDirectoryEntry
        | Sync
        | MetadataHash
        | FilesystemErrorCode
        | CheckWrite
        | OutFlush
        | ErrorToDebugString
        | CreateTcpSocket
        | TcpFinishBind
        | TcpFinishConnect
        | TcpStartListen
        | TcpFinishListen
        | TcpAccept
        | TcpLocalAddress
        | TcpRemoteAddress
        | TcpKeepAliveEnabled
        | TcpKeepAliveIdle
        | TcpKeepAliveInterval
        | TcpKeepAliveCount
        | TcpHopLimit
        | TcpRecvBufSize
        | TcpSendBufSize
        | CreateUdpSocket
        | UdpFinishBind
        | UdpLocalAddress
        | UdpRemoteAddress
        | UdpHopLimit
        | UdpRecvBufSize
        | UdpSendBufSize
        | UdpOutCheckSend
        | ResolveNextAddress
        | HttpErrorCode
        | FieldsEntries
        | OutReqBody
        | OutReqMethod
        | OutReqPath
        | OutReqScheme
        | OutReqAuthority
        | ReqOptsConnectTimeout
        | ReqOptsFirstByteTimeout
        | ReqOptsBetweenBytesTimeout
        | OutBodyWrite
        | FutureRespGet
        | InRespConsume
        | InBodyStream
        | FutureTrailersGet => (&[I32, I32], &[]),
        StatAt | MetadataHashAt => (&[I32, I32, I32, I32, I32], &[]),
        OpenAt => (&[I32, I32, I32, I32, I32, I32, I32], &[]),
        Read => (&[I32, I64, I64, I32], &[]),
        Write => (&[I32, I32, I32, I64, I32], &[]),
        CreateDirectoryAt | RemoveDirectoryAt | UnlinkFileAt | ResolveAddresses | UdpOutSend | FieldsGet | FieldsDelete | OutBodyFinish
        | HttpHandle => (&[I32, I32, I32, I32], &[]),
        RenameAt => (&[I32, I32, I32, I32, I32, I32, I32], &[]),
        SetSize
        | TcpSetBacklog
        | TcpSetKeepAliveIdle
        | TcpSetKeepAliveInterval
        | TcpSetRecvBufSize
        | TcpSetSendBufSize
        | UdpSetRecvBufSize
        | UdpSetSendBufSize
        | UdpInReceive => (&[I32, I64, I32], &[]),
        IsSameObject => (&[I32, I32], &[I32]),
        DropDescriptor | DropDirStream | DropIn | DropOut | DropError | DropPollable | PollableBlock | Exit | ExitWithCode
        | DropTerminal | DropNetwork | DropTcpSocket | DropUdpSocket | DropUdpIn | DropUdpOut | DropResolveStream | DropFields
        | DropOutReq | DropReqOpts | DropOutBody | DropFutureResp | DropInResp | DropInBody | DropFutureTrailers => (&[I32], &[]),
        GetDirectories | WallNow | WallResolution | InsecureSeed | GetEnvironment | GetArguments | InitialCwd | NoTerminal => (&[I32], &[]),
        InRead | InBlockingRead | InSkip | InBlockingSkip | WriteZeroes => (&[I32, I64, I32], &[]),
        InSubscribe
        | OutSubscribe
        | PollableReady
        | TcpIsListening
        | TcpAddressFamily
        | TcpSubscribe
        | UdpAddressFamily
        | UdpSubscribe
        | UdpInSubscribe
        | UdpOutSubscribe
        | ResolveSubscribe
        | FieldsClone
        | OutReqNew
        | OutReqHeaders
        | FutureRespSubscribe
        | InRespStatus
        | InRespHeaders
        | InBodyFinish
        | FutureTrailersSubscribe => (&[I32], &[I32]),
        OutWrite | OutBlockingWrite => (&[I32, I32, I32, I32], &[]),
        Poll | TcpSetKeepAliveEnabled | TcpSetKeepAliveCount | TcpSetHopLimit | TcpShutdown | UdpSetHopLimit | FieldsFromList => {
            (&[I32, I32, I32], &[])
        }
        FieldsHas => (&[I32, I32, I32], &[I32]),
        FieldsSet | FieldsAppend => (&[I32, I32, I32, I32, I32, I32], &[]),
        OutReqSetMethod | OutReqSetPath | OutReqSetAuthority => (&[I32, I32, I32, I32], &[I32]),
        OutReqSetScheme => (&[I32, I32, I32, I32, I32], &[I32]),
        ReqOptsSetConnectTimeout | ReqOptsSetFirstByteTimeout | ReqOptsSetBetweenBytesTimeout => (&[I32, I32, I64], &[I32]),
        MonotonicNow | MonotonicResolution | RandomU64 => (&[], &[I64]),
        SubscribeInstant | SubscribeDuration => (&[I64], &[I32]),
        RandomBytes => (&[I64, I32], &[]),
        GetStdin | GetStdout | GetStderr | InstanceNetwork | FieldsNew | ReqOptsNew => (&[], &[I32]),
        TcpStartBind | TcpStartConnect | UdpStartBind | UdpStream => (I32_15, &[]),
        Missing => (&[], &[]),
    }
}

/// A path's names, walked from a directory: never above it, never from
/// anywhere else.
fn names(path: &str) -> Result<Vec<&str>, u8> {
    if path.starts_with('/') {
        return Err(code::NOT_PERMITTED);
    }
    let mut names = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                names.pop().ok_or(code::NOT_PERMITTED)?;
            }
            n => names.push(n),
        }
    }
    Ok(names)
}

pub struct Host {
    funcs: Vec<F>,
    missing: Vec<(String, &'static str)>,
    res: Vec<Option<Res>>,
    preopens: Vec<(u32, String)>,
    args: Vec<String>,
    env: Vec<(String, String)>,
    realloc: Option<u32>,
    active_mem: u32,
    /// True while invoking the program's `cabi_realloc`: reentrant WASI
    /// host calls are forbidden by the canonical ABI.
    in_alloc: bool,
    /// What standard output and error hold of a line not yet ended.
    line: Vec<u8>,
    /// Optional capability-scoped stdin/stdout/stderr rings or test buffers.
    stdin_ring: Option<Rc<RefCell<RingIn>>>,
    stdout_ring: Option<Rc<RefCell<RingOut>>>,
    stderr_ring: Option<Rc<RefCell<RingOut>>>,
    stdin_buf: Option<StdinBuf>,
    stdout_buf: Option<OutBuf>,
    stderr_buf: Option<OutBuf>,
    /// Optional explicit network capabilities (`tcp=`, `dns=`, `http=1`, `ca=`).
    tcp_cap: Option<Cap>,
    dns_cap: Option<Cap>,
    http_enabled: bool,
    ca_cap: Option<Cap>,
    tcp_pool: Option<Rc<RefCell<TcpPool>>>,
    /// What failed last, for a trap's message.
    why: String,
    /// What a timer waits on.
    note: Option<silica_rt::mem::Object>,
}

impl Host {
    pub fn new(module: &Module, name: &str) -> Host {
        Self::new_with_options(module, name, silica_rt::options())
    }

    pub fn new_with_options(module: &Module, name: &str, options: &str) -> Host {
        let mut funcs = Vec::new();
        let mut missing = Vec::new();
        for (idx, i) in module.imports.iter().enumerate() {
            match function(&i.module, &i.name) {
                Ok(f) => {
                    let (params, results) = signature(f);
                    let ty = module.func_type(idx as u32);
                    if ty.params.as_slice() == params && ty.results.as_slice() == results {
                        funcs.push(f);
                    } else {
                        funcs.push(F::Missing);
                        missing.push((format!("{}#{}", i.module, i.name), "import signature does not match WASI 0.2"));
                    }
                }
                Err(why) => {
                    funcs.push(F::Missing);
                    missing.push((format!("{}#{}", i.module, i.name), why));
                }
            }
        }
        let realloc = module.export_func("cabi_realloc").filter(|&f| {
            let ty = module.func_type(f);
            ty.params.as_slice() == [ValType::I32; 4] && ty.results.as_slice() == [ValType::I32]
        });
        let mut h = Self::base(name, options);
        h.funcs = funcs;
        h.missing = missing;
        h.realloc = realloc;
        h
    }

    /// Create a WASI 0.2 host for executing a Component Model binary
    /// ([`silica_wasm::ComponentInstance`]) using the same capability-scoped
    /// grants and options as core modules.
    pub fn new_for_component(name: &str) -> Host {
        Self::new_for_component_with_options(name, silica_rt::options())
    }

    pub fn new_for_component_with_options(name: &str, options: &str) -> Host {
        Self::base(name, options)
    }

    fn base(name: &str, options: &str) -> Host {
        let mut h = Host {
            funcs: Vec::new(),
            missing: Vec::new(),
            res: Vec::new(),
            preopens: Vec::new(),
            args: Vec::new(),
            env: parse_env(options),
            realloc: None,
            active_mem: 0,
            in_alloc: false,
            line: Vec::new(),
            stdin_ring: parse_option(options, "stdin").and_then(grant_cap).and_then(map_ring_in),
            stdout_ring: parse_option(options, "stdout").and_then(grant_cap).and_then(map_ring_out),
            stderr_ring: parse_option(options, "stderr").and_then(grant_cap).and_then(map_ring_out),
            stdin_buf: None,
            stdout_buf: None,
            stderr_buf: None,
            tcp_cap: parse_option(options, "tcp").and_then(grant_cap),
            dns_cap: parse_option(options, "dns").and_then(grant_cap),
            http_enabled: parse_option(options, "http") == Some("1"),
            ca_cap: parse_option(options, "ca").and_then(grant_cap),
            tcp_pool: None,
            why: String::new(),
            note: None,
        };
        h.args.push(String::from(name));
        if let Some(a) = parse_option(options, "args") {
            h.args.extend(a.split(',').filter(|s| !s.is_empty()).map(String::from));
        }
        if let Some(list) = parse_option(options, "dirs") {
            for item in list.split(',') {
                let mut parts = item.split(':');
                let (Some(n), Some(g)) = (parts.next(), parts.next()) else { continue };
                let Some(g) = g.parse::<u64>().ok().filter(|&g| g < 64) else { continue };
                if n.is_empty() {
                    continue;
                }
                let flags = if parts.next() == Some("r") { FLAG_READ } else { FLAG_READ | FLAG_WRITE | FLAG_MUTATE_DIRECTORY };
                let d = Dir::from(Channel::new(Cap(slots::FIRST_GRANT + g)));
                if let Ok(handle) = h.add(Res::Dir { d: Rc::new(RefCell::new(d)), flags }) {
                    h.preopens.push((handle, String::from(n)));
                }
            }
        }
        h
    }

    /// Provide in-memory `stdin` bytes (used by host tests and embedders when
    /// no shared-memory `stdin=` ring frame is granted).
    pub fn set_stdin_data(&mut self, data: Vec<u8>) {
        self.stdin_buf = Some(Rc::new(RefCell::new((data, 0))));
    }

    /// Capture `stdout` into an in-memory buffer when no `stdout=` ring is granted.
    pub fn set_stdout_buffer(&mut self, buf: Rc<RefCell<Vec<u8>>>) {
        self.stdout_buf = Some(buf);
    }

    /// Capture `stderr` into an in-memory buffer when no `stderr=` ring is granted.
    pub fn set_stderr_buffer(&mut self, buf: Rc<RefCell<Vec<u8>>>) {
        self.stderr_buf = Some(buf);
    }

    /// The imports this host does not provide, and why.
    pub fn missing(&self) -> impl Iterator<Item = &(String, &'static str)> {
        self.missing.iter()
    }

    /// Why the last trap the host made happened (empty: not the host's).
    pub fn why(&self) -> String {
        if self.why.is_empty() { String::new() } else { format!(" ({})", self.why) }
    }

    /// Put out what standard output holds of a line, and close granted stdio
    /// ring producers cleanly at program exit.
    pub fn flush(&mut self) {
        if !self.line.is_empty() {
            let mut line = core::mem::take(&mut self.line);
            line.push(b'\n');
            print(&line);
        }
    }

    /// Flush logs and send EOF on any granted `stdout=`/`stderr=` ring frames.
    pub fn finish(&mut self) {
        self.flush();
        if let Some(r) = &self.stdout_ring {
            r.borrow_mut().close_once();
        }
        if let Some(r) = &self.stderr_ring {
            r.borrow_mut().close_once();
        }
    }

    fn ensure_tcp_pool(&mut self) -> Result<Rc<RefCell<TcpPool>>, u8> {
        let Some(cap) = self.tcp_cap else { return Err(net_code::ACCESS_DENIED) };
        if let Some(p) = &self.tcp_pool {
            return Ok(p.clone());
        }
        let pool = Rc::new(RefCell::new(TcpPool::new(cap)?));
        self.tcp_pool = Some(pool.clone());
        Ok(pool)
    }

    fn add(&mut self, r: Res) -> Result<u32, Trap> {
        if let Some(i) = self.res.iter().position(Option::is_none) {
            self.res[i] = Some(r);
            return Ok(i as u32 + 1);
        }
        if self.res.len() >= MAX_HANDLES {
            return Err(self.refuse("too many open handles"));
        }
        self.res.try_reserve(1).map_err(|_| self.refuse("too many open handles"))?;
        self.res.push(Some(r));
        Ok(self.res.len() as u32)
    }

    fn get(&mut self, h: u64) -> Result<&mut Res, Trap> {
        let i = (h as u32 as usize).wrapping_sub(1);
        match self.res.get_mut(i) {
            Some(Some(r)) => Ok(r),
            _ => Err(refuse(&mut self.why, "a handle that names nothing")),
        }
    }

    fn take(&mut self, h: u64) -> Result<Res, Trap> {
        let i = (h as u32 as usize).wrapping_sub(1);
        match self.res.get_mut(i).and_then(Option::take) {
            Some(r) => Ok(r),
            None => Err(self.refuse("dropping a handle that names nothing")),
        }
    }

    fn refuse(&mut self, why: &str) -> Trap {
        refuse(&mut self.why, why)
    }

    /// `n` bytes of the program's active linear memory, aligned to `align`
    /// (via `cabi_realloc`).
    fn alloc(&mut self, m: &mut Machine, n: u32, align: u32) -> Result<u32, Trap> {
        if n == 0 {
            return Ok(align);
        }
        let Some(f) = self.realloc else { return Err(self.refuse("the program exports no cabi_realloc to return a list in")) };
        if self.in_alloc {
            self.why = String::from("reentrant host call inside cabi_realloc");
            return Err(Trap::StackExhausted);
        }
        self.in_alloc = true;
        let r = m.invoke(self, f, &[0, 0, align as u64, n as u64]);
        self.in_alloc = false;
        let r = r?;
        let p = r.first().copied().unwrap_or(0) as u32;
        m.bytes_in(self.active_mem, p, n)?;
        Ok(p)
    }

    /// `bytes`, put in the program's active memory: where, and how many.
    fn list(&mut self, m: &mut Machine, bytes: &[u8]) -> Result<(u32, u32), Trap> {
        let p = self.alloc(m, bytes.len() as u32, 1)?;
        m.bytes_mut_in(self.active_mem, p, bytes.len() as u32)?.copy_from_slice(bytes);
        Ok((p, bytes.len() as u32))
    }

    fn string<'m>(&mut self, m: &'m Machine, p: u64, n: u64) -> Result<&'m str, Trap> {
        let b = m.bytes_in(self.active_mem, p as u32, n as u32)?;
        match core::str::from_utf8(b) {
            Ok(s) => Ok(s),
            Err(_) => Err(self.refuse("a string that is not UTF-8")),
        }
    }

    fn dir(&mut self, h: u64) -> Result<Result<Rc<RefCell<Dir>>, u8>, Trap> {
        self.dir_flags(h).map(|r| r.map(|(d, _)| d))
    }

    /// Descriptor `h`'s directory and its flags.
    fn dir_flags(&mut self, h: u64) -> Result<Result<Held, u8>, Trap> {
        Ok(match self.get(h)? {
            Res::Dir { d, flags } => Ok((d.clone(), *flags)),
            Res::File { .. } => Err(code::NOT_DIRECTORY),
            _ => return Err(self.refuse("a handle that is not a descriptor")),
        })
    }

    fn file(&mut self, h: u64, want: u8) -> Result<Result<Rc<RefCell<File>>, u8>, Trap> {
        Ok(match self.get(h)? {
            Res::File { f, flags } if *flags & want == want => Ok(f.clone()),
            Res::File { .. } => Err(code::BAD_DESCRIPTOR),
            Res::Dir { .. } => Err(code::IS_DIRECTORY),
            _ => return Err(self.refuse("a handle that is not a descriptor")),
        })
    }

    /// Walk `names` but the last from `d`: the directory the last is in.
    fn walk(d: &Rc<RefCell<Dir>>, names: &[&str]) -> Result<Rc<RefCell<Dir>>, u8> {
        let mut cur = d.clone();
        for n in names {
            let h = cur.borrow_mut().open_dir(n, ALL).map_err(dir_code)?.dir;
            cur = Rc::new(RefCell::new(Dir::from(Channel::owned(h))));
        }
        Ok(cur)
    }

    /// The directory `path` is in, from descriptor `h`, and its last name.
    fn at(&mut self, m: &Machine, h: u64, p: u64, n: u64) -> Result<Result<Place, u8>, Trap> {
        let path = self.string(m, p, n)?;
        let d = match self.dir(h)? {
            Ok(d) => d,
            Err(e) => return Ok(Err(e)),
        };
        Ok((|| {
            let names = names(path)?;
            let Some((last, parents)) = names.split_last() else { return Err(code::INVALID) };
            Ok((Self::walk(&d, parents)?, String::from(*last)))
        })())
    }

    /// As [`Host::at`], for a change to the directory: refused where the
    /// descriptor may not change it.
    fn mutable(&mut self, m: &Machine, h: u64, p: u64, n: u64) -> Result<Result<Place, u8>, Trap> {
        match self.dir_flags(h)? {
            Ok((_, flags)) if flags & FLAG_MUTATE_DIRECTORY == 0 => Ok(Err(code::NOT_PERMITTED)),
            _ => self.at(m, h, p, n),
        }
    }

    fn open_at(&mut self, m: &Machine, h: u64, p: u64, n: u64, open: u32, flags: u8) -> Result<Result<u32, u8>, Trap> {
        let path = self.string(m, p, n)?;
        let (d, held) = match self.dir_flags(h)? {
            Ok(d) => d,
            Err(e) => return Ok(Err(e)),
        };
        if flags & !held & (FLAG_WRITE | FLAG_MUTATE_DIRECTORY) != 0
            || (open & (OPEN_CREATE | OPEN_TRUNCATE) != 0 && held & FLAG_MUTATE_DIRECTORY == 0)
        {
            return Ok(Err(code::NOT_PERMITTED));
        }
        let flags = flags & held;
        let r = (|| -> Result<Res, u8> {
            let names = names(path)?;
            let Some((last, parents)) = names.split_last() else {
                if open & (OPEN_CREATE | OPEN_EXCLUSIVE) != 0 {
                    return Err(code::EXIST);
                }
                let h = d.borrow_mut().restrict(ALL).map_err(dir_code)?.dir;
                return Ok(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(h)))), flags });
            };
            let parent = Self::walk(&d, parents)?;
            let mut parent = parent.borrow_mut();
            if open & OPEN_DIRECTORY != 0 {
                if open & OPEN_CREATE != 0 {
                    return Err(code::INVALID);
                }
                let h = parent.open_dir(last, ALL).map_err(dir_code)?.dir;
                return Ok(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(h)))), flags });
            }
            let rights = if flags & FLAG_WRITE != 0 { READ | WRITE } else { READ };
            let opened = if open & OPEN_CREATE != 0 && open & OPEN_EXCLUSIVE != 0 {
                parent.create_file(last).map(|r| r.file)
            } else {
                match parent.open_file(last, rights) {
                    Err(CallError::Error(DirError::NotFound)) if open & OPEN_CREATE != 0 => parent.create_file(last).map(|r| r.file),
                    Err(CallError::Error(DirError::NotAFile)) if flags & FLAG_WRITE == 0 => {
                        let h = parent.open_dir(last, ALL).map_err(dir_code)?.dir;
                        return Ok(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(h)))), flags });
                    }
                    r => r.map(|r| r.file),
                }
            };
            let mut f = File::from(Channel::owned(opened.map_err(dir_code)?));
            if open & OPEN_TRUNCATE != 0 {
                if flags & FLAG_WRITE == 0 {
                    return Err(code::NOT_PERMITTED);
                }
                f.truncate(0).map_err(file_code)?;
            }
            Ok(Res::File { f: Rc::new(RefCell::new(f)), flags })
        })();
        match r {
            Ok(res) => Ok(Ok(self.add(res)?)),
            Err(e) => Ok(Err(e)),
        }
    }

    /// `descriptor-stat` for descriptor `r`.
    fn stat_of(r: &Res) -> Result<StatInfo, u8> {
        match r {
            Res::Dir { d, .. } => {
                let s = d.borrow_mut().stat().map_err(dir_code)?.stat;
                Ok(StatInfo { ty: TYPE_DIRECTORY, size: s.size, modified: s.modified_ns, id: s.id })
            }
            Res::File { f, .. } => {
                let s = f.borrow_mut().stat().map_err(file_code)?.stat;
                Ok(StatInfo { ty: TYPE_REGULAR_FILE, size: s.size, modified: s.modified_ns, id: s.id ^ (1 << 63) })
            }
            _ => Err(code::BAD_DESCRIPTOR),
        }
    }

    fn stat_at(&mut self, m: &Machine, h: u64, p: u64, n: u64) -> Result<Result<StatInfo, u8>, Trap> {
        let (parent, last) = match self.at(m, h, p, n)? {
            Ok(x) => x,
            Err(e) => return Ok(Err(e)),
        };
        let mut parent = parent.borrow_mut();
        Ok(match parent.open_file(&last, READ) {
            Ok(r) => Self::stat_of(&Res::File { f: Rc::new(RefCell::new(File::from(Channel::owned(r.file)))), flags: FLAG_READ }),
            Err(CallError::Error(DirError::NotAFile)) => match parent.open_dir(&last, READ) {
                Ok(r) => Self::stat_of(&Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::owned(r.dir)))), flags: FLAG_READ }),
                Err(e) => Err(dir_code(e)),
            },
            Err(e) => Err(dir_code(e)),
        })
    }

    /// The next entry of a directory stream, `None` past the last.
    fn next_entry(&mut self, h: u64) -> Result<Result<Option<(u8, String)>, u8>, Trap> {
        let Res::DirStream { d, cursor, done, pending } = self.get(h)? else {
            return Err(self.refuse("a handle that is not a directory-entry-stream"));
        };
        if pending.is_empty() && !*done {
            let mut d = d.borrow_mut();
            let page = match d.entries(*cursor) {
                Ok(p) => p,
                Err(e) => return Ok(Err(dir_code(e))),
            };
            for e in page.entries.iter() {
                let t = if matches!(e.kind, EntryKind::Directory) { TYPE_DIRECTORY } else { TYPE_REGULAR_FILE };
                pending.push_back((t, String::from(e.name)));
            }
            *done = page.next == 0 || pending.is_empty();
            *cursor = page.next;
        }
        Ok(Ok(pending.pop_front()))
    }

    /// Up to `len` bytes of input stream `h`; `None` at its end.
    fn read_in(&mut self, h: u64, len: u64, blocking: bool) -> Result<Result<Option<Vec<u8>>, String>, Trap> {
        let Res::In(i) = self.get(h)? else { return Err(self.refuse("a handle that is not an input-stream")) };
        let want = len.min(CHUNK as u64) as usize;
        Ok(match i {
            In::Empty => Ok(None),
            In::Buffer(buf) => {
                let mut b = buf.borrow_mut();
                let rem = b.0.len().saturating_sub(b.1);
                if rem == 0 {
                    Ok(None)
                } else {
                    let take = want.min(rem);
                    let start = b.1;
                    b.1 += take;
                    Ok(Some(b.0[start..start + take].to_vec()))
                }
            }
            In::Ring(ring) => {
                let mut r = ring.borrow_mut();
                let mut out = alloc::vec![0u8; want];
                loop {
                    match r.consumer.read(&mut out) {
                        Ok(Read::Bytes(n)) => {
                            out.truncate(n);
                            break Ok(Some(out));
                        }
                        Ok(Read::Closed(0)) => break Ok(None),
                        Ok(Read::Closed(c)) => break Err(format!("stdin ring closed ({c})")),
                        Ok(Read::Empty) => {
                            if !blocking || want == 0 {
                                break Ok(Some(Vec::new()));
                            }
                            sys::yield_now();
                        }
                        Err(_) => break Err(String::from("stdin ring broken")),
                    }
                }
            }
            In::File { f, at } => match f.borrow_mut().read(*at, want as u32) {
                Ok(r) if r.data.is_empty() && len > 0 => Ok(None),
                Ok(r) => {
                    *at = at.saturating_add(r.data.len() as u64);
                    Ok(Some(r.data.to_vec()))
                }
                Err(e) => Err(format!("reading a file: error-code {}", file_code(e))),
            },
            In::Tcp(conn) => conn.borrow_mut().read(want, blocking).map_err(String::from),
        })
    }

    /// Write `bytes` to output stream `h`.
    fn write_out(&mut self, h: u64, bytes: &[u8], blocking: bool) -> Result<Result<(), String>, Trap> {
        let Res::Out(o) = self.get(h)? else { return Err(self.refuse("a handle that is not an output-stream")) };
        match o {
            Out::Log => {
                for chunk in bytes.chunks(CHUNK) {
                    self.line.extend_from_slice(chunk);
                    while let Some(i) = self.line.iter().position(|&b| b == b'\n') {
                        let rest = self.line.split_off(i + 1);
                        let line = core::mem::replace(&mut self.line, rest);
                        print(&line);
                    }
                    if self.line.len() > CHUNK {
                        self.flush();
                    }
                }
                Ok(Ok(()))
            }
            Out::Buffer(buf) => {
                buf.borrow_mut().extend_from_slice(bytes);
                Ok(Ok(()))
            }
            Out::Ring(ring) => {
                let mut r = ring.borrow_mut();
                let mut rem = bytes;
                while !rem.is_empty() {
                    let n = r.producer.write(rem);
                    if n > 0 {
                        rem = &rem[n..];
                    } else if blocking {
                        sys::yield_now();
                    } else {
                        return Ok(Err(String::from("stdout ring full")));
                    }
                }
                Ok(Ok(()))
            }
            Out::File { f, at, append } => {
                let mut f = f.borrow_mut();
                if *append {
                    match f.stat() {
                        Ok(s) => *at = s.stat.size,
                        Err(e) => return Ok(Err(format!("appending to a file: error-code {}", file_code(e)))),
                    }
                }
                for chunk in bytes.chunks(CHUNK) {
                    match f.write(*at, chunk) {
                        Ok(r) if r.written as usize == chunk.len() => *at = at.saturating_add(chunk.len() as u64),
                        Ok(_) => return Ok(Err(String::from("writing a file: a short write"))),
                        Err(e) => return Ok(Err(format!("writing a file: error-code {}", file_code(e)))),
                    }
                }
                Ok(Ok(()))
            }
            Out::Tcp(conn) => Ok(conn.borrow_mut().write(bytes, blocking).map_err(String::from)),
            Out::HttpBody(buf) => {
                let mut b = buf.borrow_mut();
                if b.len().saturating_add(bytes.len()) > MAX_REQUEST_BODY_BYTES {
                    return Ok(Err(String::from("http outgoing body exceeded maximum size")));
                }
                b.extend_from_slice(bytes);
                Ok(Ok(()))
            }
        }
    }

    fn sleep_until(&mut self, t: u64) {
        if monotonic() >= t {
            return;
        }
        if self.note.is_none() {
            self.note = silica_rt::mem::Object::new(silica_rt::sys::ObjectType::Notification, 0).ok();
        }
        let Some(note) = &self.note else { return };
        while monotonic() < t {
            let _ = sys::recv(note.cap(), Wait::Until(t.max(2)));
        }
    }

    /// A list of `n` records of `size` bytes, aligned to `align`, made by
    /// `put(i, at)`: where it is.
    fn records(
        &mut self,
        m: &mut Machine,
        n: usize,
        size: u32,
        align: u32,
        mut put: impl FnMut(&mut Self, &mut Machine, usize, u32) -> Result<(), Trap>,
    ) -> Result<u32, Trap> {
        let count = u32::try_from(n).map_err(|_| Trap::MemoryOutOfBounds)?;
        let total = count.checked_mul(size).ok_or(Trap::MemoryOutOfBounds)?;
        let base = self.alloc(m, total, align)?;
        for i in 0..n {
            let off = (i as u32).checked_mul(size).and_then(|o| base.checked_add(o)).ok_or(Trap::MemoryOutOfBounds)?;
            put(self, m, i, off)?;
        }
        Ok(base)
    }

    fn require_network(&mut self, h: u64) -> Result<(), Trap> {
        match self.get(h)? {
            Res::Network => Ok(()),
            _ => Err(self.refuse("a handle that is not a network")),
        }
    }

    fn dispatch(&mut self, m: &mut Machine, f: F, a: &[u64], out: &mut [u64]) -> Result<(), Trap> {
        if self.in_alloc {
            self.why = String::from("reentrant host call inside cabi_realloc");
            return Err(Trap::StackExhausted);
        }
        let mem = self.active_mem;
        let arg = |i: usize| a.get(i).copied().unwrap_or(0);
        let ret = a.last().copied().unwrap_or(0) as u32;
        use F::*;
        match f {
            Missing => return Err(self.refuse("called an unimplemented WASI function")),
            GetDirectories => {
                let pre = self.preopens.clone();
                let base = self.records(m, pre.len(), 12, 4, |h, m, i, at| {
                    let (s, n) = h.list(m, pre[i].1.as_bytes())?;
                    let mut p = Put::at(m, mem, at, 12)?;
                    p.u32(0, pre[i].0);
                    p.u32(4, s);
                    p.u32(8, n);
                    Ok(())
                })?;
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, base);
                p.u32(4, pre.len() as u32);
            }
            OpenAt => {
                let r = self.open_at(m, arg(0), arg(2), arg(3), arg(4) as u32, arg(5) as u8)?;
                put_u32(m, mem, ret, r)?;
            }
            ReadViaStream | WriteViaStream | AppendViaStream => {
                let want = if f == ReadViaStream { FLAG_READ } else { FLAG_WRITE };
                let r = match self.file(arg(0), want)? {
                    Ok(file) => Ok(self.add(match f {
                        ReadViaStream => Res::In(In::File { f: file, at: arg(1) }),
                        WriteViaStream => Res::Out(Out::File { f: file, at: arg(1), append: false }),
                        _ => Res::Out(Out::File { f: file, at: 0, append: true }),
                    })?),
                    Err(e) => Err(e),
                };
                put_u32(m, mem, ret, r)?;
            }
            GetType => {
                let r = match self.get(arg(0))? {
                    Res::Dir { .. } => Ok(TYPE_DIRECTORY),
                    Res::File { .. } => Ok(TYPE_REGULAR_FILE),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_byte(m, mem, ret, r)?;
            }
            GetFlags => {
                let r = match self.get(arg(0))? {
                    Res::Dir { flags, .. } | Res::File { flags, .. } => Ok(*flags),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_byte(m, mem, ret, r)?;
            }
            Stat => {
                let r = Self::stat_of(self.get(arg(0))?).map(|s| (s.ty, s.size, s.modified));
                put_stat(m, mem, ret, r)?;
            }
            StatAt => {
                let r = self.stat_at(m, arg(0), arg(2), arg(3))?.map(|s| (s.ty, s.size, s.modified));
                put_stat(m, mem, ret, r)?;
            }
            Read => {
                let r = match self.file(arg(0), FLAG_READ)? {
                    Ok(f) => {
                        let want = arg(1).min(CHUNK as u64) as u32;
                        f.borrow_mut().read(arg(2), want).map(|r| r.data.to_vec()).map_err(file_code)
                    }
                    Err(e) => Err(e),
                };
                match r {
                    Ok(data) => {
                        let (ptr, n) = self.list(m, &data)?;
                        let mut p = Put::at(m, mem, ret, 16)?;
                        p.u8(0, 0);
                        p.u32(4, ptr);
                        p.u32(8, n);
                        p.u8(12, ((n as u64) < arg(1).min(CHUNK as u64)) as u8);
                    }
                    Err(e) => {
                        let mut p = Put::at(m, mem, ret, 16)?;
                        p.u8(0, 1);
                        p.u8(4, e);
                    }
                }
            }
            Write => {
                let r = {
                    let data = m.bytes_in(mem, arg(1) as u32, arg(2) as u32)?;
                    match self.file(arg(0), FLAG_WRITE)? {
                        Ok(f) => {
                            let mut f = f.borrow_mut();
                            let mut done = 0u64;
                            let mut r = Ok(0);
                            for chunk in data.chunks(CHUNK) {
                                let Some(off) = arg(3).checked_add(done) else {
                                    r = if done > 0 { Ok(done) } else { Err(code::INVALID) };
                                    break;
                                };
                                match f.write(off, chunk) {
                                    Ok(w) => {
                                        done += w.written as u64;
                                        r = Ok(done);
                                        if (w.written as usize) < chunk.len() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        r = if done > 0 { Ok(done) } else { Err(file_code(e)) };
                                        break;
                                    }
                                }
                            }
                            r
                        }
                        Err(e) => Err(e),
                    }
                };
                put_u64(m, mem, ret, r)?;
            }
            ReadDirectory => {
                let r = match self.dir(arg(0))? {
                    Ok(d) => Ok(self.add(Res::DirStream { d, cursor: 0, done: false, pending: VecDeque::new() })?),
                    Err(e) => Err(e),
                };
                put_u32(m, mem, ret, r)?;
            }
            ReadDirectoryEntry => match self.next_entry(arg(0))? {
                Ok(Some((t, name))) => {
                    let (ptr, n) = self.list(m, name.as_bytes())?;
                    let mut p = Put::at(m, mem, ret, 20)?;
                    p.u8(0, 0);
                    p.u8(4, 1);
                    p.u8(8, t);
                    p.u32(12, ptr);
                    p.u32(16, n);
                }
                Ok(None) => {
                    let mut p = Put::at(m, mem, ret, 20)?;
                    p.u8(0, 0);
                    p.u8(4, 0);
                }
                Err(e) => {
                    let mut p = Put::at(m, mem, ret, 20)?;
                    p.u8(0, 1);
                    p.u8(4, e);
                }
            },
            CreateDirectoryAt | RemoveDirectoryAt | UnlinkFileAt => {
                let r = match self.mutable(m, arg(0), arg(1), arg(2))? {
                    Ok((d, name)) => {
                        let mut d = d.borrow_mut();
                        match f {
                            CreateDirectoryAt => d.create_dir(&name).map(drop).map_err(dir_code),
                            RemoveDirectoryAt => match d.open_dir(&name, READ) {
                                Ok(_) => d.unlink(&name).map(drop).map_err(dir_code),
                                Err(e) => Err(dir_code(e)),
                            },
                            _ => match d.open_file(&name, READ) {
                                Ok(_) => d.unlink(&name).map(drop).map_err(dir_code),
                                Err(e) => Err(dir_code(e)),
                            },
                        }
                    }
                    Err(e) => Err(e),
                };
                put_unit(m, mem, ret, r)?;
            }
            RenameAt => {
                let from = self.mutable(m, arg(0), arg(1), arg(2))?;
                let to = self.mutable(m, arg(3), arg(4), arg(5))?;
                let r = match (from, to) {
                    (Ok((d1, n1)), Ok((d2, n2))) => {
                        if Rc::ptr_eq(&d1, &d2) {
                            d1.borrow_mut().rename(&n1, &n2).map(drop).map_err(dir_code)
                        } else {
                            match d2.borrow_mut().restrict(ALL) {
                                Ok(r) => d1.borrow_mut().rename_to(&n1, r.dir, &n2).map(drop).map_err(dir_code),
                                Err(e) => Err(dir_code(e)),
                            }
                        }
                    }
                    (Err(e), _) | (_, Err(e)) => Err(e),
                };
                put_unit(m, mem, ret, r)?;
            }
            Sync => {
                let r = match self.get(arg(0))? {
                    Res::File { f, .. } => f.borrow_mut().sync().map(drop).map_err(file_code),
                    Res::Dir { d, .. } => d.borrow_mut().sync().map(drop).map_err(dir_code),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_unit(m, mem, ret, r)?;
            }
            SetSize => {
                let r = match self.file(arg(0), FLAG_WRITE)? {
                    Ok(f) => f.borrow_mut().truncate(arg(1)).map(drop).map_err(file_code),
                    Err(e) => Err(e),
                };
                put_unit(m, mem, ret, r)?;
            }
            IsSameObject => {
                let a0 = match self.get(arg(0))? {
                    r @ (Res::Dir { .. } | Res::File { .. }) => Self::stat_of(r).ok().map(|s| s.id),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                let a1 = match self.get(arg(1))? {
                    r @ (Res::Dir { .. } | Res::File { .. }) => Self::stat_of(r).ok().map(|s| s.id),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                out[0] = (a0.is_some() && a0 == a1) as u64;
            }
            MetadataHash => {
                let r = match self.get(arg(0))? {
                    r @ (Res::Dir { .. } | Res::File { .. }) => Self::stat_of(r).map(|s| s.id),
                    _ => return Err(self.refuse("a handle that is not a descriptor")),
                };
                put_hash(m, mem, ret, r)?;
            }
            MetadataHashAt => {
                let r = self.stat_at(m, arg(0), arg(2), arg(3))?.map(|s| s.id);
                put_hash(m, mem, ret, r)?;
            }
            DropDescriptor | DropDirStream | DropIn | DropOut | DropError | DropPollable | DropNetwork | DropTcpSocket | DropUdpSocket
            | DropUdpIn | DropUdpOut | DropResolveStream | DropFields | DropOutReq | DropReqOpts | DropOutBody | DropFutureResp
            | DropInResp | DropInBody | DropFutureTrailers => {
                let r = self.take(arg(0))?;
                let ok = matches!(
                    (f, &r),
                    (DropDescriptor, Res::Dir { .. } | Res::File { .. })
                        | (DropDirStream, Res::DirStream { .. })
                        | (DropIn, Res::In(_))
                        | (DropOut, Res::Out(_))
                        | (DropError, Res::Error(_))
                        | (DropPollable, Res::Pollable(_))
                        | (DropNetwork, Res::Network)
                        | (DropTcpSocket, Res::TcpSocket(_))
                        | (DropUdpSocket, Res::UdpSocket(_))
                        | (DropUdpIn, Res::UdpIn(_))
                        | (DropUdpOut, Res::UdpOut(_))
                        | (DropResolveStream, Res::ResolveStream(_))
                        | (DropFields, Res::HttpFields(_))
                        | (DropOutReq, Res::HttpRequest(_))
                        | (DropReqOpts, Res::HttpOptions(_))
                        | (DropOutBody, Res::HttpOutBody(_))
                        | (DropFutureResp, Res::HttpFuture(_))
                        | (DropInResp, Res::HttpResponse(_))
                        | (DropInBody, Res::HttpInBody(_))
                        | (DropFutureTrailers, Res::HttpFutureTrailers(_))
                );
                if matches!(r, Res::Out(Out::Log)) {
                    self.flush();
                }
                if !ok {
                    return Err(self.refuse("dropping a handle as a resource it is not"));
                }
            }
            DropTerminal => {}
            FilesystemErrorCode => {
                let Res::Error(w) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not an error")) };
                let c = w.rsplit_once("error-code ").and_then(|(_, n)| n.parse::<u8>().ok());
                let mut p = Put::at(m, mem, ret, 2)?;
                match c {
                    Some(c) => {
                        p.u8(0, 1);
                        p.u8(1, c);
                    }
                    None => p.u8(0, 0),
                }
            }
            InRead | InBlockingRead => match self.read_in(arg(0), arg(1), f == InBlockingRead)? {
                Ok(Some(data)) => {
                    let (ptr, n) = self.list(m, &data)?;
                    let mut p = Put::at(m, mem, ret, 12)?;
                    p.u8(0, 0);
                    p.u32(4, ptr);
                    p.u32(8, n);
                }
                Ok(None) => {
                    let mut p = Put::at(m, mem, ret, 12)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 4, None);
                }
                Err(w) => {
                    let e = self.add(Res::Error(w))?;
                    let mut p = Put::at(m, mem, ret, 12)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 4, Some(e));
                }
            },
            InSkip | InBlockingSkip => match self.read_in(arg(0), arg(1), f == InBlockingSkip)? {
                Ok(Some(data)) => {
                    let mut p = Put::at(m, mem, ret, 16)?;
                    p.u8(0, 0);
                    p.u64(8, data.len() as u64);
                }
                Ok(None) => {
                    let mut p = Put::at(m, mem, ret, 16)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 8, None);
                }
                Err(w) => {
                    let e = self.add(Res::Error(w))?;
                    let mut p = Put::at(m, mem, ret, 16)?;
                    p.u8(0, 1);
                    put_stream_error(&mut p, 8, Some(e));
                }
            },
            InSubscribe | OutSubscribe => {
                self.get(arg(0))?;
                out[0] = self.add(Res::Pollable(0))? as u64;
            }
            CheckWrite => {
                let res = match self.get(arg(0))? {
                    Res::Out(Out::Tcp(conn)) => conn.borrow().check_write().map_err(String::from),
                    Res::Out(Out::Ring(ring)) => Ok(ring.borrow().producer.room() as u64),
                    Res::Out(Out::HttpBody(buf)) => Ok(MAX_REQUEST_BODY_BYTES.saturating_sub(buf.borrow().len()) as u64),
                    Res::Out(_) => Ok(1 << 20),
                    _ => return Err(self.refuse("a handle that is not an output-stream")),
                };
                match res {
                    Ok(avail) => {
                        let mut p = Put::at(m, mem, ret, 16)?;
                        p.u8(0, 0);
                        p.u64(8, avail);
                    }
                    Err(w) => {
                        let e = self.add(Res::Error(w))?;
                        let mut p = Put::at(m, mem, ret, 16)?;
                        p.u8(0, 1);
                        put_stream_error(&mut p, 8, Some(e));
                    }
                }
            }
            OutWrite | OutBlockingWrite => {
                let res = {
                    let data = m.bytes_in(mem, arg(1) as u32, arg(2) as u32)?;
                    self.write_out(arg(0), data, f == OutBlockingWrite)?
                };
                match res {
                    Ok(()) => {
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 0);
                    }
                    Err(w) => {
                        let e = self.add(Res::Error(w))?;
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 1);
                        put_stream_error(&mut p, 4, Some(e));
                    }
                }
            }
            WriteZeroes => {
                static ZEROES: [u8; CHUNK] = [0; CHUNK];
                let mut left = arg(1).min(1 << 24) as usize;
                let mut res = if left == 0 { self.write_out(arg(0), &[], true)? } else { Ok(()) };
                while left > 0 {
                    let n = left.min(CHUNK);
                    match self.write_out(arg(0), &ZEROES[..n], true)? {
                        Ok(()) => left -= n,
                        Err(w) => {
                            res = Err(w);
                            break;
                        }
                    }
                }
                match res {
                    Ok(()) => {
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 0);
                    }
                    Err(w) => {
                        let e = self.add(Res::Error(w))?;
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 1);
                        put_stream_error(&mut p, 4, Some(e));
                    }
                }
            }
            OutFlush => {
                self.get(arg(0))?;
                let mut p = Put::at(m, mem, ret, 12)?;
                p.u8(0, 0);
            }
            ErrorToDebugString => {
                let Res::Error(w) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not an error")) };
                let w = w.clone();
                let (ptr, n) = self.list(m, w.as_bytes())?;
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, ptr);
                p.u32(4, n);
            }
            PollableReady => {
                let Res::Pollable(t) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not a pollable")) };
                out[0] = (monotonic() >= *t) as u64;
            }
            PollableBlock => {
                let Res::Pollable(t) = self.get(arg(0))? else { return Err(self.refuse("a handle that is not a pollable")) };
                let t = *t;
                self.sleep_until(t);
            }
            Poll => {
                let (p, n) = (arg(0) as u32, arg(1) as u32);
                if n == 0 {
                    return Err(self.refuse("poll of nothing"));
                }
                if n as usize > MAX_POLL {
                    return Err(self.refuse("poll list too large"));
                }
                let byte_len = n.checked_mul(4).ok_or(Trap::MemoryOutOfBounds)?;
                let mut until = Vec::new();
                until.try_reserve_exact(n as usize).map_err(|_| self.refuse("out of memory in poll"))?;
                {
                    let raw = m.bytes_in(mem, p, byte_len)?;
                    for chunk in raw.as_chunks::<4>().0 {
                        let h = u32::from_le_bytes(*chunk);
                        let Res::Pollable(t) = self.get(h as u64)? else { return Err(self.refuse("a handle that is not a pollable")) };
                        until.push(*t);
                    }
                }
                let first = until.iter().copied().min().unwrap_or(0);
                self.sleep_until(first);
                let now = monotonic();
                let mut ready = Vec::new();
                ready.try_reserve_exact(until.len()).map_err(|_| self.refuse("out of memory in poll"))?;
                for (i, &t) in until.iter().enumerate() {
                    if t <= now {
                        ready.push(i as u32);
                    }
                }
                let base = self.records(m, ready.len(), 4, 4, |_, m, i, at| {
                    m.bytes_mut_in(mem, at, 4)?.copy_from_slice(&ready[i].to_le_bytes());
                    Ok(())
                })?;
                let mut r = Put::at(m, mem, ret, 8)?;
                r.u32(0, base);
                r.u32(4, ready.len() as u32);
            }
            MonotonicNow => out[0] = monotonic(),
            MonotonicResolution => out[0] = 1,
            SubscribeInstant => out[0] = self.add(Res::Pollable(arg(0)))? as u64,
            SubscribeDuration => out[0] = self.add(Res::Pollable(monotonic().saturating_add(arg(0))))? as u64,
            WallNow | WallResolution => {
                let ns = if f == WallNow { silica_rt::time::now().map_or(0, |w| w.ns) } else { 1 };
                let mut p = Put::at(m, mem, ret, 16)?;
                p.u64(0, ns / 1_000_000_000);
                p.u32(8, (ns % 1_000_000_000) as u32);
            }
            RandomBytes => {
                let n = arg(0).min(1 << 20) as u32;
                let ptr = self.alloc(m, n, 1)?;
                silica_rt::random::fill(m.bytes_mut_in(mem, ptr, n)?);
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, ptr);
                p.u32(4, n);
            }
            RandomU64 => out[0] = silica_rt::random::u64(),
            InsecureSeed => {
                let mut p = Put::at(m, mem, ret, 16)?;
                p.u64(0, silica_rt::random::u64());
                p.u64(8, silica_rt::random::u64());
            }
            GetEnvironment => {
                // Only explicit `env=<k>=<v>` variables: never leak internal host options!
                let env = self.env.clone();
                let base = self.records(m, env.len(), 16, 4, |h, m, i, at| {
                    let (k, kn) = h.list(m, env[i].0.as_bytes())?;
                    let (v, vn) = h.list(m, env[i].1.as_bytes())?;
                    let mut p = Put::at(m, mem, at, 16)?;
                    p.u32(0, k);
                    p.u32(4, kn);
                    p.u32(8, v);
                    p.u32(12, vn);
                    Ok(())
                })?;
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, base);
                p.u32(4, env.len() as u32);
            }
            GetArguments => {
                let args = self.args.clone();
                let base = self.records(m, args.len(), 8, 4, |h, m, i, at| {
                    let (ptr, n) = h.list(m, args[i].as_bytes())?;
                    let mut p = Put::at(m, mem, at, 8)?;
                    p.u32(0, ptr);
                    p.u32(4, n);
                    Ok(())
                })?;
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, base);
                p.u32(4, args.len() as u32);
            }
            InitialCwd => {
                let mut p = Put::at(m, mem, ret, 12)?;
                p.u8(0, 0);
            }
            Exit => {
                self.finish();
                return Err(Trap::Exit(if arg(0) as u32 == 0 { 0 } else { 1 }));
            }
            ExitWithCode => {
                self.finish();
                return Err(Trap::Exit((arg(0) as u8) as u32));
            }
            GetStdin => {
                let inp = if let Some(r) = &self.stdin_ring {
                    In::Ring(r.clone())
                } else if let Some(b) = &self.stdin_buf {
                    In::Buffer(b.clone())
                } else {
                    In::Empty
                };
                out[0] = self.add(Res::In(inp))? as u64;
            }
            GetStdout => {
                let o = if let Some(r) = &self.stdout_ring {
                    Out::Ring(r.clone())
                } else if let Some(b) = &self.stdout_buf {
                    Out::Buffer(b.clone())
                } else {
                    Out::Log
                };
                out[0] = self.add(Res::Out(o))? as u64;
            }
            GetStderr => {
                let o = if let Some(r) = &self.stderr_ring {
                    Out::Ring(r.clone())
                } else if let Some(b) = &self.stderr_buf {
                    Out::Buffer(b.clone())
                } else {
                    Out::Log
                };
                out[0] = self.add(Res::Out(o))? as u64;
            }
            NoTerminal => {
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u8(0, 0);
            }

            // ---- Capability-scoped, default-deny `wasi:sockets/*` ----
            InstanceNetwork => out[0] = self.add(Res::Network)? as u64,
            CreateTcpSocket => {
                let r = if arg(0) as u32 != 0 { Err(net_code::NOT_SUPPORTED) } else { Ok(self.add(Res::TcpSocket(TcpSocket::new()))?) };
                put_u32(m, mem, ret, r)?;
            }
            TcpStartBind => {
                self.require_network(arg(1))?;
                let r = if self.tcp_cap.is_none() {
                    // Validate socket handle even on deny so forged handles trap.
                    if !matches!(self.get(arg(0))?, Res::TcpSocket(_)) {
                        return Err(self.refuse("a handle that is not a tcp-socket"));
                    }
                    Err(net_code::ACCESS_DENIED)
                } else if arg(2) as u32 != 0 {
                    Err(net_code::NOT_SUPPORTED)
                } else {
                    let ep = parse_ipv4_flat(a, 3);
                    let Res::TcpSocket(sock) = self.get(arg(0))? else {
                        return Err(self.refuse("a handle that is not a tcp-socket"));
                    };
                    match sock.state {
                        TcpSocketState::Unbound => {
                            sock.state = TcpSocketState::Binding(ep);
                            Ok(())
                        }
                        _ => Err(net_code::INVALID_STATE),
                    }
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpFinishBind => {
                let Res::TcpSocket(sock) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                let r = match &sock.state {
                    TcpSocketState::Binding(ep) => {
                        sock.state = TcpSocketState::Bound(ep.clone());
                        Ok(())
                    }
                    _ => Err(net_code::NOT_IN_PROGRESS),
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpStartConnect => {
                self.require_network(arg(1))?;
                let r = if self.tcp_cap.is_none() {
                    if !matches!(self.get(arg(0))?, Res::TcpSocket(_)) {
                        return Err(self.refuse("a handle that is not a tcp-socket"));
                    }
                    Err(net_code::ACCESS_DENIED)
                } else if arg(2) as u32 != 0 {
                    Err(net_code::NOT_SUPPORTED)
                } else {
                    let peer = parse_ipv4_flat(a, 3);
                    if peer.address == 0 || peer.port == 0 {
                        Err(net_code::INVALID_ARGUMENT)
                    } else {
                        let ok_state = match self.get(arg(0))? {
                            Res::TcpSocket(sock) => matches!(sock.state, TcpSocketState::Unbound | TcpSocketState::Bound(_)),
                            _ => return Err(self.refuse("a handle that is not a tcp-socket")),
                        };
                        if !ok_state {
                            Err(net_code::INVALID_STATE)
                        } else {
                            match self.ensure_tcp_pool().and_then(|pool| TcpPool::connect(&pool, peer)) {
                                Ok(conn) => {
                                    if let Res::TcpSocket(sock) = self.get(arg(0))? {
                                        sock.state = TcpSocketState::Connecting(Rc::new(RefCell::new(conn)));
                                    }
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        }
                    }
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpFinishConnect => {
                let conn = match self.get(arg(0))? {
                    Res::TcpSocket(sock) => match core::mem::replace(&mut sock.state, TcpSocketState::Unbound) {
                        TcpSocketState::Connecting(c) => {
                            sock.state = TcpSocketState::Connected(c.clone());
                            Ok(c)
                        }
                        other => {
                            sock.state = other;
                            Err(net_code::NOT_IN_PROGRESS)
                        }
                    },
                    _ => return Err(self.refuse("a handle that is not a tcp-socket")),
                };
                match conn {
                    Ok(c) => {
                        let in_h = self.add(Res::In(In::Tcp(c.clone())))?;
                        let out_h = self.add(Res::Out(Out::Tcp(c)))?;
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 0);
                        p.u32(4, in_h);
                        p.u32(8, out_h);
                    }
                    Err(e) => {
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 1);
                        p.u8(4, e);
                    }
                }
            }
            TcpStartListen => {
                let r = if self.tcp_cap.is_none() {
                    if !matches!(self.get(arg(0))?, Res::TcpSocket(_)) {
                        return Err(self.refuse("a handle that is not a tcp-socket"));
                    }
                    Err(net_code::ACCESS_DENIED)
                } else {
                    let ok_state = match self.get(arg(0))? {
                        Res::TcpSocket(sock) => matches!(sock.state, TcpSocketState::Bound(_)),
                        _ => return Err(self.refuse("a handle that is not a tcp-socket")),
                    };
                    if !ok_state {
                        Err(net_code::INVALID_STATE)
                    } else {
                        match self.ensure_tcp_pool().and_then(|pool| {
                            let (listener, port) = pool.borrow_mut().listen()?;
                            Ok((pool, listener, port))
                        }) {
                            Ok((pool, listener, port)) => {
                                if let Res::TcpSocket(sock) = self.get(arg(0))? {
                                    sock.state = TcpSocketState::Listening { pool, listener, port, pending_finish: true };
                                }
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpFinishListen => {
                let Res::TcpSocket(sock) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                let r = match &mut sock.state {
                    TcpSocketState::Listening { pending_finish, .. } if *pending_finish => {
                        *pending_finish = false;
                        Ok(())
                    }
                    _ => Err(net_code::NOT_IN_PROGRESS),
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpAccept => {
                let target = match self.get(arg(0))? {
                    Res::TcpSocket(sock) => match &sock.state {
                        TcpSocketState::Listening { pool, listener, pending_finish: false, .. } => Ok((pool.clone(), *listener)),
                        _ => Err(net_code::INVALID_STATE),
                    },
                    _ => return Err(self.refuse("a handle that is not a tcp-socket")),
                };
                match target.and_then(|(pool, listener)| TcpPool::accept(&pool, listener)) {
                    Ok(conn) => {
                        let c = Rc::new(RefCell::new(conn));
                        let mut new_sock = TcpSocket::new();
                        new_sock.state = TcpSocketState::Connected(c.clone());
                        let sock_h = self.add(Res::TcpSocket(new_sock))?;
                        let in_h = self.add(Res::In(In::Tcp(c.clone())))?;
                        let out_h = self.add(Res::Out(Out::Tcp(c)))?;
                        let mut p = Put::at(m, mem, ret, 16)?;
                        p.u8(0, 0);
                        p.u32(4, sock_h);
                        p.u32(8, in_h);
                        p.u32(12, out_h);
                    }
                    Err(e) => {
                        let mut p = Put::at(m, mem, ret, 16)?;
                        p.u8(0, 1);
                        p.u8(4, e);
                    }
                }
            }
            TcpLocalAddress => {
                let Res::TcpSocket(sock) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                let r = match &sock.state {
                    TcpSocketState::Bound(ep) => Ok((ep.address, ep.port)),
                    TcpSocketState::Listening { port, .. } => Ok((0, *port)),
                    TcpSocketState::Connected(_) => Ok((0, 0)),
                    _ => Err(net_code::INVALID_STATE),
                };
                put_socket_addr(m, mem, ret, r)?;
            }
            TcpRemoteAddress => {
                let Res::TcpSocket(sock) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                let r = match &sock.state {
                    TcpSocketState::Connected(c) => {
                        let c = c.borrow();
                        Ok((c.peer.address, c.peer.port))
                    }
                    _ => Err(net_code::INVALID_STATE),
                };
                put_socket_addr(m, mem, ret, r)?;
            }
            TcpIsListening => {
                let Res::TcpSocket(sock) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                out[0] = matches!(sock.state, TcpSocketState::Listening { pending_finish: false, .. }) as u64;
            }
            TcpAddressFamily => {
                let Res::TcpSocket(_) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                out[0] = 0; // IPv4
            }
            TcpSetBacklog => {
                let Res::TcpSocket(_) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not a tcp-socket"));
                };
                let r = if arg(1) == 0 { Err(net_code::INVALID_ARGUMENT) } else { Ok(()) };
                put_unit(m, mem, ret, r)?;
            }
            TcpKeepAliveEnabled => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.keep_alive as u8;
                put_byte(m, mem, ret, Ok(v))?;
            }
            TcpSetKeepAliveEnabled => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                s.keep_alive = arg(1) != 0;
                put_unit(m, mem, ret, Ok(()))?;
            }
            TcpKeepAliveIdle => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.keep_alive_idle;
                put_u64(m, mem, ret, Ok(v))?;
            }
            TcpSetKeepAliveIdle => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let r = if arg(1) == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    s.keep_alive_idle = arg(1);
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpKeepAliveInterval => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.keep_alive_interval;
                put_u64(m, mem, ret, Ok(v))?;
            }
            TcpSetKeepAliveInterval => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let r = if arg(1) == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    s.keep_alive_interval = arg(1);
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpKeepAliveCount => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.keep_alive_count;
                put_u32(m, mem, ret, Ok(v))?;
            }
            TcpSetKeepAliveCount => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let r = if arg(1) as u32 == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    s.keep_alive_count = arg(1) as u32;
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpHopLimit => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.hop_limit;
                put_byte(m, mem, ret, Ok(v))?;
            }
            TcpSetHopLimit => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = arg(1) as u8;
                let r = if v == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    s.hop_limit = v;
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpRecvBufSize => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.recv_buf;
                put_u64(m, mem, ret, Ok(v))?;
            }
            TcpSetRecvBufSize => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let r = if arg(1) == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    s.recv_buf = arg(1);
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpSendBufSize => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let v = s.send_buf;
                put_u64(m, mem, ret, Ok(v))?;
            }
            TcpSetSendBufSize => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let r = if arg(1) == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    s.send_buf = arg(1);
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            TcpSubscribe => {
                let Res::TcpSocket(_) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                out[0] = self.add(Res::Pollable(0))? as u64;
            }
            TcpShutdown => {
                let Res::TcpSocket(s) = self.get(arg(0))? else { return Err(self.refuse("not a tcp-socket")) };
                let kind = arg(1) as u8; // 0: receive, 1: send, 2: both
                let r = match &s.state {
                    TcpSocketState::Connected(c) => {
                        c.borrow_mut().shutdown(kind == 1 || kind == 2);
                        Ok(())
                    }
                    _ => Err(net_code::INVALID_STATE),
                };
                put_unit(m, mem, ret, r)?;
            }

            // ---- UDP sockets ----
            CreateUdpSocket => {
                let r = if arg(0) as u32 != 0 { Err(net_code::NOT_SUPPORTED) } else { Ok(self.add(Res::UdpSocket(UdpSocket::new()))?) };
                put_u32(m, mem, ret, r)?;
            }
            UdpStartBind => {
                self.require_network(arg(1))?;
                let r = if let Some(tcp_cap) = self.tcp_cap {
                    if arg(2) as u32 != 0 {
                        Err(net_code::NOT_SUPPORTED)
                    } else {
                        let port = arg(3) as u16;
                        let ok = match self.get(arg(0))? {
                            Res::UdpSocket(u) => matches!(u.state, UdpSocketState::Unbound),
                            _ => return Err(self.refuse("not a udp-socket")),
                        };
                        if !ok {
                            Err(net_code::INVALID_STATE)
                        } else {
                            match UdpSocket::open_udp(tcp_cap, port) {
                                Ok(bound) => {
                                    if let Res::UdpSocket(u) = self.get(arg(0))? {
                                        u.state = UdpSocketState::Binding(Rc::new(RefCell::new(bound)));
                                    }
                                    Ok(())
                                }
                                Err(e) => Err(e),
                            }
                        }
                    }
                } else {
                    if !matches!(self.get(arg(0))?, Res::UdpSocket(_)) {
                        return Err(self.refuse("not a udp-socket"));
                    }
                    Err(net_code::ACCESS_DENIED)
                };
                put_unit(m, mem, ret, r)?;
            }
            UdpFinishBind => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let r = match core::mem::replace(&mut u.state, UdpSocketState::Unbound) {
                    UdpSocketState::Binding(b) => {
                        u.state = UdpSocketState::Bound(b);
                        Ok(())
                    }
                    other => {
                        u.state = other;
                        Err(net_code::NOT_IN_PROGRESS)
                    }
                };
                put_unit(m, mem, ret, r)?;
            }
            UdpStream => {
                let remote = if arg(1) as u32 == 1 {
                    if arg(2) as u32 != 0 {
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 1);
                        p.u8(4, net_code::NOT_SUPPORTED);
                        return Ok(());
                    }
                    let ep = parse_ipv4_flat(a, 3);
                    Some(UdpEndpoint { address: ep.address, port: ep.port })
                } else {
                    None
                };
                let bound = match self.get(arg(0))? {
                    Res::UdpSocket(u) => match &u.state {
                        UdpSocketState::Bound(b) => {
                            b.borrow_mut().remote = remote;
                            Ok(b.clone())
                        }
                        _ => Err(net_code::INVALID_STATE),
                    },
                    _ => return Err(self.refuse("not a udp-socket")),
                };
                match bound {
                    Ok(b) => {
                        let in_h = self.add(Res::UdpIn(b.clone()))?;
                        let out_h = self.add(Res::UdpOut(b))?;
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 0);
                        p.u32(4, in_h);
                        p.u32(8, out_h);
                    }
                    Err(e) => {
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 1);
                        p.u8(4, e);
                    }
                }
            }
            UdpLocalAddress => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let r = match &u.state {
                    UdpSocketState::Bound(b) => {
                        let b = b.borrow();
                        Ok((b.local.address, b.local.port))
                    }
                    _ => Err(net_code::INVALID_STATE),
                };
                put_socket_addr(m, mem, ret, r)?;
            }
            UdpRemoteAddress => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let r = match &u.state {
                    UdpSocketState::Bound(b) => match &b.borrow().remote {
                        Some(rem) => Ok((rem.address, rem.port)),
                        None => Err(net_code::INVALID_STATE),
                    },
                    _ => Err(net_code::INVALID_STATE),
                };
                put_socket_addr(m, mem, ret, r)?;
            }
            UdpAddressFamily => {
                let Res::UdpSocket(_) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                out[0] = 0;
            }
            UdpHopLimit => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let v = u.hop_limit;
                put_byte(m, mem, ret, Ok(v))?;
            }
            UdpSetHopLimit => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let v = arg(1) as u8;
                let r = if v == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    u.hop_limit = v;
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            UdpRecvBufSize => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let v = u.recv_buf;
                put_u64(m, mem, ret, Ok(v))?;
            }
            UdpSetRecvBufSize => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let r = if arg(1) == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    u.recv_buf = arg(1);
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            UdpSendBufSize => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let v = u.send_buf;
                put_u64(m, mem, ret, Ok(v))?;
            }
            UdpSetSendBufSize => {
                let Res::UdpSocket(u) = self.get(arg(0))? else { return Err(self.refuse("not a udp-socket")) };
                let r = if arg(1) == 0 {
                    Err(net_code::INVALID_ARGUMENT)
                } else {
                    u.send_buf = arg(1);
                    Ok(())
                };
                put_unit(m, mem, ret, r)?;
            }
            UdpSubscribe | UdpInSubscribe | UdpOutSubscribe => {
                self.get(arg(0))?;
                out[0] = self.add(Res::Pollable(0))? as u64;
            }
            UdpInReceive => {
                let bound = match self.get(arg(0))? {
                    Res::UdpIn(b) => b.clone(),
                    _ => return Err(self.refuse("not an incoming-datagram-stream")),
                };
                let max = arg(1).min(16) as usize;
                let mut grams: Vec<(Vec<u8>, UdpEndpoint)> = Vec::new();
                let mut err = None;
                let mut tmp = [0u8; silica_net::udp::MAX_DATAGRAM];
                for _ in 0..max {
                    match bound.borrow_mut().recv_from(&mut tmp) {
                        Ok((n, peer)) => grams.push((tmp[..n].to_vec(), peer)),
                        Err(e) if e == net_code::WOULD_BLOCK => break,
                        Err(e) => {
                            if grams.is_empty() {
                                err = Some(e);
                            }
                            break;
                        }
                    }
                }
                match err {
                    Some(e) => {
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 1);
                        p.u8(4, e);
                    }
                    None => {
                        let base = self.records(m, grams.len(), 40, 4, |h, m, i, at| {
                            let (ptr, len) = h.list(m, &grams[i].0)?;
                            let ep = &grams[i].1;
                            let mut p = Put::at(m, mem, at, 40)?;
                            p.zero();
                            p.u32(0, ptr);
                            p.u32(4, len);
                            // ip-socket-address at +8: tag=0 @8, port @12, ipv4 @14..18
                            p.u8(8, 0);
                            p.u16(12, ep.port);
                            let ip = ep.address.to_be_bytes();
                            p.0[14..18].copy_from_slice(&ip);
                            Ok(())
                        })?;
                        let mut p = Put::at(m, mem, ret, 12)?;
                        p.u8(0, 0);
                        p.u32(4, base);
                        p.u32(8, grams.len() as u32);
                    }
                }
            }
            UdpOutCheckSend => {
                let Res::UdpOut(_) = self.get(arg(0))? else { return Err(self.refuse("not an outgoing-datagram-stream")) };
                put_u64(m, mem, ret, Ok(16))?;
            }
            UdpOutSend => {
                let bound = match self.get(arg(0))? {
                    Res::UdpOut(b) => b.clone(),
                    _ => return Err(self.refuse("not an outgoing-datagram-stream")),
                };
                let (list_ptr, list_len) = (arg(1) as u32, arg(2) as u32);
                let byte_len = list_len.checked_mul(44).ok_or(Trap::MemoryOutOfBounds)?;
                let mut sent = 0u64;
                let mut res = Ok(0u64);
                let default_remote = bound.borrow().remote.clone();
                let mut parsed: Vec<(Vec<u8>, Option<UdpEndpoint>)> = Vec::new();
                {
                    let raw = m.bytes_in(mem, list_ptr, byte_len)?;
                    for i in 0..list_len as usize {
                        let rec = &raw[i * 44..(i + 1) * 44];
                        let d_ptr = u32::from_le_bytes(rec[0..4].try_into().unwrap_or([0; 4]));
                        let d_len = u32::from_le_bytes(rec[4..8].try_into().unwrap_or([0; 4]));
                        let has_remote = rec[8] != 0;
                        let peer = if has_remote {
                            let fam = rec[12];
                            if fam != 0 {
                                res = Err(net_code::NOT_SUPPORTED);
                                break;
                            }
                            let port = u16::from_le_bytes([rec[16], rec[17]]);
                            let addr = u32::from_be_bytes([rec[18], rec[19], rec[20], rec[21]]);
                            Some(UdpEndpoint { address: addr, port })
                        } else {
                            default_remote.clone()
                        };
                        let data = m.bytes_in(mem, d_ptr, d_len)?.to_vec();
                        parsed.push((data, peer));
                    }
                }
                if res.is_ok() {
                    for (data, peer) in parsed {
                        let Some(peer) = peer else {
                            res = if sent > 0 { Ok(sent) } else { Err(net_code::INVALID_ARGUMENT) };
                            break;
                        };
                        match bound.borrow_mut().send_to(peer, &data) {
                            Ok(_) => {
                                sent += 1;
                                res = Ok(sent);
                            }
                            Err(e) => {
                                res = if sent > 0 { Ok(sent) } else { Err(e) };
                                break;
                            }
                        }
                    }
                }
                put_u64(m, mem, ret, res)?;
            }

            // ---- DNS (`wasi:sockets/ip-name-lookup`) ----
            ResolveAddresses => {
                self.require_network(arg(0))?;
                let hostname = String::from(self.string(m, arg(1), arg(2))?);
                let r = match self.dns_cap {
                    None => Err(net_code::ACCESS_DENIED),
                    Some(dns_cap) => match ResolveStream::start(dns_cap, &hostname) {
                        Ok(stream) => Ok(self.add(Res::ResolveStream(stream))?),
                        Err(e) => Err(e),
                    },
                };
                put_u32(m, mem, ret, r)?;
            }
            ResolveNextAddress => {
                let Res::ResolveStream(rs) = self.get(arg(0))? else {
                    return Err(self.refuse("not a resolve-address-stream"));
                };
                let r = rs.next_addr();
                let mut p = Put::at(m, mem, ret, 22)?;
                p.zero();
                match r {
                    Ok(Some(ip)) => {
                        p.u8(0, 0); // Result::Ok
                        p.u8(2, 1); // Option::Some
                        p.u8(4, 0); // IpAddress::Ipv4
                        p.0[6..10].copy_from_slice(&ip.to_be_bytes());
                    }
                    Ok(None) => {
                        p.u8(0, 0); // Result::Ok
                        p.u8(2, 0); // Option::None
                    }
                    Err(e) => {
                        p.u8(0, 1); // Result::Err
                        p.u8(2, e);
                    }
                }
            }
            ResolveSubscribe => {
                let Res::ResolveStream(_) = self.get(arg(0))? else {
                    return Err(self.refuse("not a resolve-address-stream"));
                };
                out[0] = self.add(Res::Pollable(0))? as u64;
            }

            // ---- Capability-scoped, default-deny `wasi:http/*` ----
            HttpErrorCode => {
                let Res::Error(_) = self.get(arg(0))? else {
                    return Err(self.refuse("a handle that is not an error"));
                };
                let mut p = Put::at(m, mem, ret, 40)?;
                p.zero();
            }
            FieldsNew => {
                out[0] = self.add(Res::HttpFields(Rc::new(RefCell::new(Fields::new()))))? as u64;
            }
            FieldsFromList => {
                let (list_ptr, list_len) = (arg(0) as u32, arg(1) as u32);
                let byte_len = list_len.checked_mul(16).ok_or(Trap::MemoryOutOfBounds)?;
                let mut pairs = Vec::new();
                if list_len > 0 {
                    let raw = m.bytes_in(mem, list_ptr, byte_len)?.to_vec();
                    for chunk in raw.as_chunks::<16>().0 {
                        let kp = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        let kn = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                        let vp = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                        let vn = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
                        let k = String::from(self.string(m, kp as u64, kn as u64)?);
                        let v = m.bytes_in(mem, vp, vn)?.to_vec();
                        pairs.push((k, v));
                    }
                }
                let r = match Fields::from_list(pairs) {
                    Ok(f) => Ok(self.add(Res::HttpFields(Rc::new(RefCell::new(f))))?),
                    Err(e) => Err(e),
                };
                put_u32(m, mem, ret, r)?;
            }
            FieldsGet => {
                let name = String::from(self.string(m, arg(1), arg(2))?);
                let vals = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow().get(&name),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                let base = self.records(m, vals.len(), 8, 4, |h, m, i, at| {
                    let (vp, vn) = h.list(m, &vals[i])?;
                    let mut p = Put::at(m, mem, at, 8)?;
                    p.u32(0, vp);
                    p.u32(4, vn);
                    Ok(())
                })?;
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, base);
                p.u32(4, vals.len() as u32);
            }
            FieldsHas => {
                let name = String::from(self.string(m, arg(1), arg(2))?);
                let has = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow().has(&name),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                out[0] = u64::from(has);
            }
            FieldsSet => {
                let name = String::from(self.string(m, arg(1), arg(2))?);
                let (vals_ptr, vals_len) = (arg(3) as u32, arg(4) as u32);
                let byte_len = vals_len.checked_mul(8).ok_or(Trap::MemoryOutOfBounds)?;
                let mut vals = Vec::new();
                if vals_len > 0 {
                    let raw = m.bytes_in(mem, vals_ptr, byte_len)?.to_vec();
                    for chunk in raw.as_chunks::<8>().0 {
                        let vp = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                        let vn = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                        vals.push(m.bytes_in(mem, vp, vn)?.to_vec());
                    }
                }
                let r = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow_mut().set(&name, vals),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                put_unit(m, mem, ret, r)?;
            }
            FieldsDelete => {
                let name = String::from(self.string(m, arg(1), arg(2))?);
                let r = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow_mut().delete(&name),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                put_unit(m, mem, ret, r)?;
            }
            FieldsAppend => {
                let name = String::from(self.string(m, arg(1), arg(2))?);
                let val = m.bytes_in(mem, arg(3) as u32, arg(4) as u32)?.to_vec();
                let r = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow_mut().append(&name, val),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                put_unit(m, mem, ret, r)?;
            }
            FieldsEntries => {
                let entries = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow().entries().to_vec(),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                let base = self.records(m, entries.len(), 16, 4, |h, m, i, at| {
                    let (kp, kn) = h.list(m, entries[i].0.as_bytes())?;
                    let (vp, vn) = h.list(m, &entries[i].1)?;
                    let mut p = Put::at(m, mem, at, 16)?;
                    p.u32(0, kp);
                    p.u32(4, kn);
                    p.u32(8, vp);
                    p.u32(12, vn);
                    Ok(())
                })?;
                let mut p = Put::at(m, mem, ret, 8)?;
                p.u32(0, base);
                p.u32(4, entries.len() as u32);
            }
            FieldsClone => {
                let cloned = match self.get(arg(0))? {
                    Res::HttpFields(f) => f.borrow().clone_mutable(),
                    _ => return Err(self.refuse("not a fields handle")),
                };
                out[0] = self.add(Res::HttpFields(Rc::new(RefCell::new(cloned))))? as u64;
            }
            OutReqNew => {
                let Res::HttpFields(f) = self.take(arg(0))? else {
                    return Err(self.refuse("outgoing-request requires a fields handle"));
                };
                let mut headers = f.borrow().clone_mutable();
                headers.immutable = false;
                out[0] = self.add(Res::HttpRequest(OutgoingRequest::new(headers)))? as u64;
            }
            OutReqBody => {
                let buf = match self.get(arg(0))? {
                    Res::HttpRequest(r) => {
                        if r.body_taken {
                            None
                        } else {
                            r.body_taken = true;
                            Some(r.body_buf.clone())
                        }
                    }
                    _ => return Err(self.refuse("not an outgoing-request")),
                };
                let res = match buf {
                    Some(b) => Ok(self.add(Res::HttpOutBody(OutgoingBody { buf: b, stream_taken: false }))?),
                    None => Err(0u8),
                };
                put_u32(m, mem, ret, res)?;
            }
            OutReqMethod => {
                let method = match self.get(arg(0))? {
                    Res::HttpRequest(r) => r.method.clone(),
                    _ => return Err(self.refuse("not an outgoing-request")),
                };
                let other = match &method {
                    HttpMethod::Other(s) => Some(self.list(m, s.as_bytes())?),
                    _ => None,
                };
                let mut p = Put::at(m, mem, ret, 12)?;
                p.zero();
                p.u8(0, method.disc());
                if let Some((ptr, len)) = other {
                    p.u32(4, ptr);
                    p.u32(8, len);
                }
            }
            OutReqSetMethod => {
                let disc = arg(1) as u32;
                let other = if disc == 9 { Some(String::from(self.string(m, arg(2), arg(3))?)) } else { None };
                let parsed = HttpMethod::from_abi(disc, other.as_deref());
                let Res::HttpRequest(r) = self.get(arg(0))? else {
                    return Err(self.refuse("not an outgoing-request"));
                };
                match parsed {
                    Some(meth) => {
                        r.method = meth;
                        out[0] = 0;
                    }
                    None => out[0] = 1,
                }
            }
            OutReqPath => {
                let path = match self.get(arg(0))? {
                    Res::HttpRequest(r) => r.path_with_query.clone(),
                    _ => return Err(self.refuse("not an outgoing-request")),
                };
                let allocated = match &path {
                    Some(s) => Some(self.list(m, s.as_bytes())?),
                    None => None,
                };
                let mut p = Put::at(m, mem, ret, 12)?;
                p.zero();
                if let Some((ptr, len)) = allocated {
                    p.u8(0, 1);
                    p.u32(4, ptr);
                    p.u32(8, len);
                }
            }
            OutReqSetPath => {
                let new_path = if arg(1) != 0 { Some(String::from(self.string(m, arg(2), arg(3))?)) } else { None };
                let valid = new_path.as_deref().is_none_or(is_valid_path_with_query);
                let Res::HttpRequest(r) = self.get(arg(0))? else {
                    return Err(self.refuse("not an outgoing-request"));
                };
                if valid {
                    r.path_with_query = new_path;
                    out[0] = 0;
                } else {
                    out[0] = 1;
                }
            }
            OutReqScheme => {
                let scheme = match self.get(arg(0))? {
                    Res::HttpRequest(r) => r.scheme.clone(),
                    _ => return Err(self.refuse("not an outgoing-request")),
                };
                let other = match &scheme {
                    Some(HttpScheme::Other(s)) => Some(self.list(m, s.as_bytes())?),
                    _ => None,
                };
                let mut p = Put::at(m, mem, ret, 16)?;
                p.zero();
                if let Some(sc) = scheme {
                    p.u8(0, 1);
                    p.u8(4, sc.disc());
                    if let Some((ptr, len)) = other {
                        p.u32(8, ptr);
                        p.u32(12, len);
                    }
                }
            }
            OutReqSetScheme => {
                let parsed = if arg(1) == 0 {
                    Some(None)
                } else {
                    let disc = arg(2) as u32;
                    let other = if disc == 2 { Some(String::from(self.string(m, arg(3), arg(4))?)) } else { None };
                    HttpScheme::from_abi(disc, other.as_deref()).map(Some)
                };
                let Res::HttpRequest(r) = self.get(arg(0))? else {
                    return Err(self.refuse("not an outgoing-request"));
                };
                match parsed {
                    Some(sc) => {
                        r.scheme = sc;
                        out[0] = 0;
                    }
                    None => out[0] = 1,
                }
            }
            OutReqAuthority => {
                let auth = match self.get(arg(0))? {
                    Res::HttpRequest(r) => r.authority.clone(),
                    _ => return Err(self.refuse("not an outgoing-request")),
                };
                let allocated = match &auth {
                    Some(s) => Some(self.list(m, s.as_bytes())?),
                    None => None,
                };
                let mut p = Put::at(m, mem, ret, 12)?;
                p.zero();
                if let Some((ptr, len)) = allocated {
                    p.u8(0, 1);
                    p.u32(4, ptr);
                    p.u32(8, len);
                }
            }
            OutReqSetAuthority => {
                let new_auth = if arg(1) != 0 { Some(String::from(self.string(m, arg(2), arg(3))?)) } else { None };
                let valid = new_auth.as_deref().is_none_or(|a| parse_authority(a, 80).is_ok());
                let Res::HttpRequest(r) = self.get(arg(0))? else {
                    return Err(self.refuse("not an outgoing-request"));
                };
                if valid {
                    r.authority = new_auth;
                    out[0] = 0;
                } else {
                    out[0] = 1;
                }
            }
            OutReqHeaders => {
                let headers = match self.get(arg(0))? {
                    Res::HttpRequest(r) => r.headers.clone(),
                    _ => return Err(self.refuse("not an outgoing-request")),
                };
                out[0] = self.add(Res::HttpFields(headers))? as u64;
            }
            ReqOptsNew => {
                out[0] = self.add(Res::HttpOptions(RequestOptions::default()))? as u64;
            }
            ReqOptsConnectTimeout | ReqOptsFirstByteTimeout | ReqOptsBetweenBytesTimeout => {
                let Res::HttpOptions(o) = self.get(arg(0))? else {
                    return Err(self.refuse("not a request-options handle"));
                };
                let val = match f {
                    ReqOptsConnectTimeout => o.connect_timeout,
                    ReqOptsFirstByteTimeout => o.first_byte_timeout,
                    _ => o.between_bytes_timeout,
                };
                let mut p = Put::at(m, mem, ret, 16)?;
                p.zero();
                if let Some(d) = val {
                    p.u8(0, 1);
                    p.u64(8, d);
                }
            }
            ReqOptsSetConnectTimeout | ReqOptsSetFirstByteTimeout | ReqOptsSetBetweenBytesTimeout => {
                let Res::HttpOptions(o) = self.get(arg(0))? else {
                    return Err(self.refuse("not a request-options handle"));
                };
                let val = if arg(1) != 0 { Some(arg(2)) } else { None };
                match f {
                    ReqOptsSetConnectTimeout => o.connect_timeout = val,
                    ReqOptsSetFirstByteTimeout => o.first_byte_timeout = val,
                    _ => o.between_bytes_timeout = val,
                }
                out[0] = 0;
            }
            OutBodyWrite => {
                let buf = match self.get(arg(0))? {
                    Res::HttpOutBody(b) => {
                        if b.stream_taken {
                            None
                        } else {
                            b.stream_taken = true;
                            Some(b.buf.clone())
                        }
                    }
                    _ => return Err(self.refuse("not an outgoing-body")),
                };
                let res = match buf {
                    Some(b) => Ok(self.add(Res::Out(Out::HttpBody(b)))?),
                    None => Err(0u8),
                };
                put_u32(m, mem, ret, res)?;
            }
            OutBodyFinish => {
                let Res::HttpOutBody(_) = self.take(arg(0))? else {
                    return Err(self.refuse("not an outgoing-body"));
                };
                if arg(1) != 0 {
                    let Res::HttpFields(_) = self.take(arg(2))? else {
                        return Err(self.refuse("trailers must be a fields handle"));
                    };
                }
                let mut p = Put::at(m, mem, ret, 40)?;
                p.zero();
            }
            HttpHandle => {
                let Res::HttpRequest(req) = self.take(arg(0))? else {
                    return Err(self.refuse("handle requires an outgoing-request"));
                };
                let opts = if arg(1) != 0 {
                    let Res::HttpOptions(o) = self.take(arg(2))? else {
                        return Err(self.refuse("handle options must be request-options"));
                    };
                    o
                } else {
                    RequestOptions::default()
                };

                // Default-deny capability isolation: without BOTH `http=1` AND `tcp=<grant>`,
                // fail closed immediately with `HTTP-request-denied` — ZERO network access!
                if !self.http_enabled || self.tcp_cap.is_none() {
                    let mut p = Put::at(m, mem, ret, 40)?;
                    p.zero();
                    p.u8(0, 1); // Result::Err
                    write_http_error(&mut p, 8, &HttpError::HttpRequestDenied, None);
                } else {
                    let result = perform_outgoing(self.http_enabled, self.tcp_cap, self.dns_cap, self.ca_cap, &req, &opts);
                    let fut_h = self.add(Res::HttpFuture(FutureIncomingResponse { result: Some(result) }))?;
                    let mut p = Put::at(m, mem, ret, 40)?;
                    p.zero();
                    p.u8(0, 0); // Result::Ok
                    p.u32(8, fut_h);
                }
            }
            FutureRespSubscribe => {
                let Res::HttpFuture(_) = self.get(arg(0))? else {
                    return Err(self.refuse("not a future-incoming-response"));
                };
                out[0] = self.add(Res::Pollable(0))? as u64;
            }
            FutureRespGet => {
                let taken = match self.get(arg(0))? {
                    Res::HttpFuture(f) => f.result.take(),
                    _ => return Err(self.refuse("not a future-incoming-response")),
                };
                match taken {
                    None => {
                        // Already consumed -> Some(Err(()))
                        let mut p = Put::at(m, mem, ret, 56)?;
                        p.zero();
                        p.u8(0, 1); // Some
                        p.u8(8, 1); // outer Err (already taken)
                    }
                    Some(Ok(resp)) => {
                        let resp_h = self.add(Res::HttpResponse(resp))?;
                        let mut p = Put::at(m, mem, ret, 56)?;
                        p.zero();
                        p.u8(0, 1); // Some
                        p.u8(8, 0); // outer Ok
                        p.u8(16, 0); // inner Ok
                        p.u32(24, resp_h);
                    }
                    Some(Err(err)) => {
                        let msg = match &err {
                            HttpError::InternalError(s) if !s.is_empty() => Some(self.list(m, s.as_bytes())?),
                            _ => None,
                        };
                        let mut p = Put::at(m, mem, ret, 56)?;
                        p.zero();
                        p.u8(0, 1); // Some
                        p.u8(8, 0); // outer Ok
                        p.u8(16, 1); // inner Err
                        write_http_error(&mut p, 24, &err, msg);
                    }
                }
            }
            InRespStatus => {
                let Res::HttpResponse(r) = self.get(arg(0))? else {
                    return Err(self.refuse("not an incoming-response"));
                };
                out[0] = u64::from(r.status);
            }
            InRespHeaders => {
                let mut h = match self.get(arg(0))? {
                    Res::HttpResponse(r) => r.headers.clone(),
                    _ => return Err(self.refuse("not an incoming-response")),
                };
                h.immutable = true;
                out[0] = self.add(Res::HttpFields(Rc::new(RefCell::new(h))))? as u64;
            }
            InRespConsume => {
                let body = match self.get(arg(0))? {
                    Res::HttpResponse(r) => r.body.take(),
                    _ => return Err(self.refuse("not an incoming-response")),
                };
                let res = match body {
                    Some(b) => Ok(self.add(Res::HttpInBody(IncomingBody { body: Some(b) }))?),
                    None => Err(0u8),
                };
                put_u32(m, mem, ret, res)?;
            }
            InBodyStream => {
                let body = match self.get(arg(0))? {
                    Res::HttpInBody(b) => b.body.take(),
                    _ => return Err(self.refuse("not an incoming-body")),
                };
                let res = match body {
                    Some(b) => Ok(self.add(Res::In(In::Buffer(Rc::new(RefCell::new((b, 0))))))?),
                    None => Err(0u8),
                };
                put_u32(m, mem, ret, res)?;
            }
            InBodyFinish => {
                let Res::HttpInBody(_) = self.take(arg(0))? else {
                    return Err(self.refuse("not an incoming-body"));
                };
                out[0] = self.add(Res::HttpFutureTrailers(FutureTrailers { consumed: false }))? as u64;
            }
            FutureTrailersSubscribe => {
                let Res::HttpFutureTrailers(_) = self.get(arg(0))? else {
                    return Err(self.refuse("not a future-trailers"));
                };
                out[0] = self.add(Res::Pollable(0))? as u64;
            }
            FutureTrailersGet => {
                let Res::HttpFutureTrailers(ft) = self.get(arg(0))? else {
                    return Err(self.refuse("not a future-trailers"));
                };
                let mut p = Put::at(m, mem, ret, 56)?;
                p.zero();
                p.u8(0, 1); // Some
                if ft.consumed {
                    p.u8(8, 1); // outer Err (already taken)
                } else {
                    ft.consumed = true;
                    p.u8(8, 0); // outer Ok
                    p.u8(16, 0); // inner Ok
                    p.u8(24, 0); // option<trailers>::None
                }
            }
        }
        Ok(())
    }
}

fn parse_ipv4_flat(a: &[u64], start: usize) -> TcpEndpoint {
    let port = a.get(start).copied().unwrap_or(0) as u16;
    let b0 = a.get(start + 1).copied().unwrap_or(0) as u8;
    let b1 = a.get(start + 2).copied().unwrap_or(0) as u8;
    let b2 = a.get(start + 3).copied().unwrap_or(0) as u8;
    let b3 = a.get(start + 4).copied().unwrap_or(0) as u8;
    TcpEndpoint { address: u32::from_be_bytes([b0, b1, b2, b3]), port }
}

/// A bounds-checked slice of guest linear memory for writing a lowered ABI
/// return or record struct without `u32` offset overflow.
struct Put<'a>(&'a mut [u8]);

impl<'a> Put<'a> {
    fn at(m: &'a mut Machine, mem: u32, base: u32, size: u32) -> Result<Self, Trap> {
        Ok(Self(m.bytes_mut_in(mem, base, size)?))
    }

    fn zero(&mut self) {
        self.0.fill(0);
    }

    fn u8(&mut self, off: usize, v: u8) {
        self.0[off] = v;
    }

    fn u16(&mut self, off: usize, v: u16) {
        self.0[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, off: usize, v: u32) {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, off: usize, v: u64) {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

fn put_stream_error(p: &mut Put<'_>, off: usize, err: Option<u32>) {
    match err {
        Some(e) => {
            p.u8(off, 0);
            p.u32(off + 4, e);
        }
        None => p.u8(off, 1),
    }
}

fn put_unit(m: &mut Machine, mem: u32, at: u32, r: Result<(), u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 2)?;
    match r {
        Ok(()) => p.u8(0, 0),
        Err(e) => {
            p.u8(0, 1);
            p.u8(1, e);
        }
    }
    Ok(())
}

fn put_u32(m: &mut Machine, mem: u32, at: u32, r: Result<u32, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 8)?;
    match r {
        Ok(v) => {
            p.u8(0, 0);
            p.u32(4, v);
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(4, e);
        }
    }
    Ok(())
}

fn put_u64(m: &mut Machine, mem: u32, at: u32, r: Result<u64, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 16)?;
    match r {
        Ok(v) => {
            p.u8(0, 0);
            p.u64(8, v);
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(8, e);
        }
    }
    Ok(())
}

fn put_byte(m: &mut Machine, mem: u32, at: u32, r: Result<u8, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 2)?;
    let (d, v) = match r {
        Ok(v) => (0, v),
        Err(e) => (1, e),
    };
    p.u8(0, d);
    p.u8(1, v);
    Ok(())
}

fn put_stat(m: &mut Machine, mem: u32, at: u32, r: Result<(u8, u64, u64), u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 104)?;
    match r {
        Ok((t, size, modified)) => {
            p.zero();
            p.u8(0, 0);
            p.u8(8, t);
            p.u64(16, 1);
            p.u64(24, size);
            p.u8(56, 1);
            p.u64(64, modified / 1_000_000_000);
            p.u32(72, (modified % 1_000_000_000) as u32);
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(8, e);
        }
    }
    Ok(())
}

fn put_hash(m: &mut Machine, mem: u32, at: u32, r: Result<u64, u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 24)?;
    match r {
        Ok(h) => {
            p.u8(0, 0);
            p.u64(8, h);
            p.u64(16, h.rotate_left(32));
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(8, e);
        }
    }
    Ok(())
}

fn put_socket_addr(m: &mut Machine, mem: u32, at: u32, r: Result<(u32, u16), u8>) -> Result<(), Trap> {
    let mut p = Put::at(m, mem, at, 36)?;
    p.zero();
    match r {
        Ok((addr, port)) => {
            p.u8(0, 0); // Result::Ok
            p.u8(4, 0); // IpSocketAddress::Ipv4
            p.u16(8, port);
            p.0[10..14].copy_from_slice(&addr.to_be_bytes());
        }
        Err(e) => {
            p.u8(0, 1);
            p.u8(4, e);
        }
    }
    Ok(())
}

/// Write a 32-byte canonical ABI `wasi:http/types::error-code` at `off` inside
/// a zero-initialized [`Put`] slice.
fn write_http_error(p: &mut Put<'_>, off: usize, err: &HttpError, internal_msg: Option<(u32, u32)>) {
    p.u8(off, err.tag());
    match err {
        HttpError::TlsAlertReceived(id) => {
            p.u8(off + 8, 1); // alert-id: Some
            p.u8(off + 9, *id);
        }
        HttpError::HttpResponseHeaderSectionSize(sz) => {
            p.u8(off + 8, 1); // option<u32>::Some
            p.u32(off + 12, *sz);
        }
        HttpError::HttpResponseBodySize(sz) => {
            p.u8(off + 8, 1); // option<u64>::Some
            p.u64(off + 16, *sz);
        }
        HttpError::InternalError(_) => {
            if let Some((ptr, len)) = internal_msg {
                p.u8(off + 8, 1); // option<string>::Some
                p.u32(off + 12, ptr);
                p.u32(off + 16, len);
            }
        }
        _ => {}
    }
}

/// A line, its end with it, to the log.
fn print(line: &[u8]) {
    if !silica_rt::log::write(line) {
        silica_rt::print!("{}", String::from_utf8_lossy(line));
    }
}

/// Monotonic time.
fn monotonic() -> u64 {
    silica_rt::clock().now()
}

impl silica_wasm::Host for Host {
    fn call(&mut self, m: &mut Machine, import: u32, a: &[u64], out: &mut [u64]) -> Result<(), Trap> {
        let f = self.funcs.get(import as usize).copied().unwrap_or(F::Missing);
        if f == F::Missing {
            if let Some(i) = m.module.imports.get(import as usize) {
                let w = format!("called {}#{}, which this host does not provide", i.module, i.name);
                return Err(self.refuse(&w));
            }
            return Err(self.refuse("called an unimplemented WASI function"));
        }
        self.dispatch(m, f, a, out)
    }
}

impl ComponentHost for Host {
    fn resolve(&mut self, interface: &str, name: &str, ty: &FuncType) -> Result<u32, &'static str> {
        let f = function(interface, name)?;
        let (params, results) = signature(f);
        if ty.params.as_slice() != params || ty.results.as_slice() != results {
            return Err("import signature does not match WASI 0.2");
        }
        let id = self.funcs.len() as u32;
        self.funcs.push(f);
        Ok(id)
    }

    fn call(
        &mut self,
        m: &mut Machine,
        id: u32,
        memory_idx: u32,
        realloc: Option<u32>,
        args: &[u64],
        results: &mut [u64],
    ) -> Result<(), Trap> {
        let Some(&f) = self.funcs.get(id as usize) else {
            return Err(self.refuse("unknown WASI component import"));
        };
        let prev_mem = self.active_mem;
        let prev_realloc = self.realloc;
        self.active_mem = memory_idx;
        self.realloc = realloc.or_else(|| {
            m.module.export_func("cabi_realloc").filter(|&rf| {
                let ty = m.module.func_type(rf);
                ty.params.as_slice() == [ValType::I32; 4] && ty.results.as_slice() == [ValType::I32]
            })
        });
        let r = self.dispatch(m, f, args, results);
        self.active_mem = prev_mem;
        self.realloc = prev_realloc;
        r
    }

    fn missing_call(&mut self, interface: &str, name: &str) -> Trap {
        let w = format!("called {interface}#{name}, which this host does not provide");
        self.refuse(&w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use alloc::vec;
    use silica_wasm::{Component, ComponentInstance, Limits};

    fn leb_u32(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn leb_s32(out: &mut Vec<u8>, mut v: i32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && b & 0x40 == 0) || (v == -1 && b & 0x40 != 0);
            if !done {
                b |= 0x80;
            }
            out.push(b);
            if done {
                break;
            }
        }
    }

    fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
        out.push(id);
        leb_u32(out, body.len() as u32);
        out.extend_from_slice(body);
    }

    fn name(out: &mut Vec<u8>, s: &str) {
        leb_u32(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    #[test]
    fn wrong_signature_wasi_import_is_rejected() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        section(&mut w, 1, &[1, 0x60, 0, 0]);
        let mut imp = vec![1];
        name(&mut imp, "wasi:clocks/monotonic-clock@0.2.0");
        name(&mut imp, "now");
        imp.extend([0, 0]);
        section(&mut w, 2, &imp);
        section(&mut w, 3, &[1, 0]);
        let mut exp = vec![1];
        name(&mut exp, "run");
        exp.extend([0, 1]);
        section(&mut w, 7, &exp);
        section(&mut w, 10, &[1, 4, 0, 0x10, 0, 0x0b]);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "test");
        let missing: Vec<_> = host.missing().collect();
        assert_eq!(missing.len(), 1);
        assert!(missing[0].0.contains("monotonic-clock@0.2.0#now"));
        assert!(missing[0].1.contains("signature"));

        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let run = module.export_func("run").unwrap();
        assert_eq!(mach.invoke(&mut host, run, &[]), Err(Trap::Host(1)));
        assert!(host.why().contains("does not provide"));
    }

    #[test]
    fn ret_pointer_overflow_traps_memory_out_of_bounds() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![7];
        tys.extend([0x60, 1, 0x7f, 0]);
        tys.extend([0x60, 3, 0x7f, 0x7f, 0x7f, 0]);
        tys.extend([0x60, 1, 0x7e, 1, 0x7f]);
        tys.extend([0x60, 0, 1, 0x7f]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        tys.extend([0x60, 2, 0x7f, 0x7f, 0]);
        section(&mut w, 1, &tys);

        let mut imp = vec![7];
        for (m, n, ty) in [
            ("wasi:clocks/wall-clock@0.2.0", "resolution", 0u8),
            ("wasi:cli/environment@0.2.0", "get-arguments", 0),
            ("wasi:io/poll@0.2.0", "poll", 1),
            ("wasi:clocks/monotonic-clock@0.2.0", "subscribe-instant", 2),
            ("wasi:cli/stdout@0.2.0", "get-stdout", 3),
            ("wasi:io/streams@0.2.0", "[method]output-stream.write", 4),
            ("wasi:io/streams@0.2.0", "[method]output-stream.check-write", 6),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);
        section(&mut w, 3, &[1, 5]);
        section(&mut w, 5, &[1, 0x00, 1]);

        let mut exp = vec![8];
        for (idx, ename) in
            [(0u8, "wall"), (1, "args"), (2, "poll"), (3, "sub"), (4, "stdout"), (5, "write"), (6, "check_write"), (7, "cabi_realloc")]
        {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);
        let mut realloc_body = vec![0, 0x41];
        leb_s32(&mut realloc_body, 128);
        realloc_body.push(0x0b);
        let mut code = vec![1];
        leb_u32(&mut code, realloc_body.len() as u32);
        code.extend(realloc_body);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "test");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();

        let wall = module.export_func("wall").unwrap();
        let args = module.export_func("args").unwrap();
        let poll = module.export_func("poll").unwrap();
        let sub = module.export_func("sub").unwrap();
        let stdout = module.export_func("stdout").unwrap();
        let write = module.export_func("write").unwrap();
        let check_write = module.export_func("check_write").unwrap();
        let out_h = mach.invoke(&mut host, stdout, &[]).unwrap()[0];

        for bad_ret in [u32::MAX, u32::MAX - 2, u32::MAX - 4, u32::MAX - 8, 65532, 65536] {
            assert_eq!(mach.invoke(&mut host, wall, &[bad_ret as u64]), Err(Trap::MemoryOutOfBounds), "wall ret={bad_ret:#x}");
            assert_eq!(mach.invoke(&mut host, args, &[bad_ret as u64]), Err(Trap::MemoryOutOfBounds), "args ret={bad_ret:#x}");
            assert_eq!(
                mach.invoke(&mut host, check_write, &[out_h, bad_ret as u64]),
                Err(Trap::MemoryOutOfBounds),
                "check_write ret={bad_ret:#x}"
            );
        }
        assert_eq!(mach.invoke(&mut host, wall, &[0]), Ok(vec![]));
        assert_eq!(mach.invoke(&mut host, args, &[16]), Ok(vec![]));
        assert!(mach.invoke(&mut host, check_write, &[32, 32]).is_err());
        assert_eq!(mach.invoke(&mut host, check_write, &[out_h, 32]), Ok(vec![]));

        assert_eq!(mach.invoke(&mut host, poll, &[(u32::MAX - 2) as u64, 2, 0]), Err(Trap::MemoryOutOfBounds));
        let p_handle = mach.invoke(&mut host, sub, &[0]).unwrap()[0] as u32;
        mach.write_u32(64, p_handle).unwrap();
        assert_eq!(mach.invoke(&mut host, poll, &[64, 1, (u32::MAX - 2) as u64]), Err(Trap::MemoryOutOfBounds));
        assert_eq!(mach.invoke(&mut host, write, &[out_h, 0, 4, (u32::MAX - 2) as u64]), Err(Trap::MemoryOutOfBounds));
    }

    #[test]
    fn reentrant_cabi_realloc_traps_cleanly() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![3];
        tys.extend([0x60, 1, 0x7f, 0]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]);
        tys.extend([0x60, 0, 0]);
        section(&mut w, 1, &tys);

        let mut imp = vec![1];
        name(&mut imp, "wasi:cli/environment@0.2.0");
        name(&mut imp, "get-arguments");
        imp.extend([0, 0]);
        section(&mut w, 2, &imp);

        section(&mut w, 3, &[2, 1, 2]);
        section(&mut w, 5, &[1, 0x00, 1]);

        let mut exp = vec![2];
        name(&mut exp, "cabi_realloc");
        exp.extend([0, 1]);
        name(&mut exp, "run");
        exp.extend([0, 2]);
        section(&mut w, 7, &exp);

        let b_realloc = [0, 0x41, 0, 0x10, 0, 0x41, 64, 0x0b];
        let b_run = [0, 0x41, 0, 0x10, 0, 0x0b];
        let mut code = vec![2];
        code.push(b_realloc.len() as u8);
        code.extend(b_realloc);
        code.push(b_run.len() as u8);
        code.extend(b_run);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "reenter");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let run = module.export_func("run").unwrap();

        assert_eq!(mach.invoke(&mut host, run, &[]), Err(Trap::StackExhausted));
        assert!(host.why().contains("reentrant"), "why={}", host.why());
        assert!(!host.in_alloc);
    }

    #[test]
    fn handle_table_flood_traps_cleanly() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![3];
        tys.extend([0x60, 1, 0x7e, 1, 0x7f]);
        tys.extend([0x60, 1, 0x7f, 0]);
        tys.extend([0x60, 0, 0]);
        section(&mut w, 1, &tys);

        let mut imp = vec![2];
        name(&mut imp, "wasi:clocks/monotonic-clock@0.2.0");
        name(&mut imp, "subscribe-duration");
        imp.extend([0, 0]);
        name(&mut imp, "wasi:io/poll@0.2.0");
        name(&mut imp, "[resource-drop]pollable");
        imp.extend([0, 1]);
        section(&mut w, 2, &imp);

        section(&mut w, 3, &[1, 2]);
        let mut exp = vec![3];
        name(&mut exp, "sub");
        exp.extend([0, 0]);
        name(&mut exp, "drop");
        exp.extend([0, 1]);
        name(&mut exp, "flood");
        exp.extend([0, 2]);
        section(&mut w, 7, &exp);

        let mut body = Vec::new();
        body.extend([1, 1, 0x7f]);
        body.push(0x41);
        leb_s32(&mut body, (MAX_HANDLES + 100) as i32);
        body.extend([0x21, 0]);
        body.extend([0x03, 0x40]);
        body.extend([0x42, 0, 0x10, 0, 0x1a]);
        body.extend([0x20, 0, 0x41, 1, 0x6b, 0x22, 0]);
        body.extend([0x0d, 0]);
        body.extend([0x0b, 0x0b]);
        let mut code = vec![1];
        leb_u32(&mut code, body.len() as u32);
        code.extend(body);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "flood");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let flood = module.export_func("flood").unwrap();
        let sub = module.export_func("sub").unwrap();
        let drop_p = module.export_func("drop").unwrap();

        assert_eq!(mach.invoke(&mut host, flood, &[]), Err(Trap::Host(1)));
        assert!(host.why().contains("too many open handles"), "why={}", host.why());
        assert_eq!(host.res.len(), MAX_HANDLES);

        assert_eq!(mach.invoke(&mut host, drop_p, &[1]), Ok(vec![]));
        assert_eq!(mach.invoke(&mut host, sub, &[0]), Ok(vec![1]));
    }

    #[test]
    fn poll_limit_and_streaming_write_zeroes_hold() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![4];
        tys.extend([0x60, 3, 0x7f, 0x7f, 0x7f, 0]);
        tys.extend([0x60, 0, 1, 0x7f]);
        tys.extend([0x60, 3, 0x7f, 0x7e, 0x7f, 0]);
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]);
        section(&mut w, 1, &tys);

        let mut imp = vec![4];
        for (m, n, ty) in [
            ("wasi:io/poll@0.2.0", "poll", 0u8),
            ("wasi:cli/stdout@0.2.0", "get-stdout", 1),
            ("wasi:io/streams@0.2.0", "[method]output-stream.write-zeroes", 2),
            ("wasi:io/streams@0.2.0", "[method]output-stream.write", 3),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);
        section(&mut w, 5, &[1, 0x00, 1]);

        let mut exp = vec![4];
        for (idx, ename) in [(0u8, "poll"), (1, "stdout"), (2, "zeroes"), (3, "write")] {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new(&module, "stream");
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();

        let poll = module.export_func("poll").unwrap();
        let stdout = module.export_func("stdout").unwrap();
        let zeroes = module.export_func("zeroes").unwrap();
        let write = module.export_func("write").unwrap();

        assert_eq!(mach.invoke(&mut host, poll, &[0, (MAX_POLL + 1) as u64, 0]), Err(Trap::Host(1)));
        assert!(host.why().contains("poll list too large"));
        assert_eq!(mach.invoke(&mut host, poll, &[0, 0, 0]), Err(Trap::Host(1)));

        let out_h = mach.invoke(&mut host, stdout, &[]).unwrap()[0];
        assert_eq!(mach.invoke(&mut host, zeroes, &[out_h, 65536, 0]), Ok(vec![]));
        assert!(host.line.len() <= CHUNK);
        assert_eq!(mach.invoke(&mut host, write, &[out_h, 0, 65536, 0]), Ok(vec![]));
        assert!(host.line.len() <= CHUNK);
    }

    #[test]
    fn attack_environment_never_leaks_host_options() {
        // Build a module with a bump-allocating cabi_realloc and get-environment import.
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![2];
        tys.extend([0x60, 1, 0x7f, 0]); // 0: get-environment (i32) -> ()
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 1: cabi_realloc
        section(&mut w, 1, &tys);
        let mut imp = vec![1];
        name(&mut imp, "wasi:cli/environment@0.2.0");
        name(&mut imp, "get-environment");
        imp.extend([0, 0]);
        section(&mut w, 2, &imp);
        section(&mut w, 3, &[1, 1]); // func 1: cabi_realloc
        section(&mut w, 5, &[1, 0x00, 1]);
        // Global 0 (mut i32) = 1024 bump pointer
        let mut gl = vec![1, 0x7f, 1, 0x41];
        leb_s32(&mut gl, 1024);
        gl.push(0x0b);
        section(&mut w, 6, &gl);
        let mut exp = vec![2];
        name(&mut exp, "get_env");
        exp.extend([0, 0]);
        name(&mut exp, "cabi_realloc");
        exp.extend([0, 1]);
        section(&mut w, 7, &exp);
        // cabi_realloc(_, _, align, size): p = (g0 + align - 1) & ~(align - 1); g0 = p + size; return p
        let body = [
            1, 1, 0x7f, // local 4: p
            0x23, 0, 0x20, 2, 0x6a, 0x41, 1, 0x6b, // g0 + align - 1
            0x20, 2, 0x41, 1, 0x6b, 0x41, 0x7f, 0x73, // ~(align - 1)
            0x71, 0x22, 4, // local.tee 4
            0x20, 3, 0x6a, 0x24, 0, // g0 = p + size
            0x20, 4, 0x0b,
        ];
        let mut code = vec![1];
        leb_u32(&mut code, body.len() as u32);
        code.extend(body);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let opts = "module=0 name=app dirs=work:1,ro:2:r pages=16 tcp=3 dns=4 http=1 ca=8 stdin=5 stdout=6 stderr=7 args=a,b env=FOO=bar env=URL=http://x?a=1 env==bad";
        let mut host = Host::new_with_options(&module, "app", opts);
        assert!(host.missing().next().is_none());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        mach.invoke(&mut host, module.export_func("get_env").unwrap(), &[0]).unwrap();

        let base = mach.read_u32(0).unwrap();
        let count = mach.read_u32(4).unwrap();
        assert_eq!(count, 2, "must expose ONLY the 2 valid env= entries");
        let mut got = Vec::new();
        for i in 0..count {
            let off = base + i * 16;
            let kp = mach.read_u32(off).unwrap();
            let kn = mach.read_u32(off + 4).unwrap();
            let vp = mach.read_u32(off + 8).unwrap();
            let vn = mach.read_u32(off + 12).unwrap();
            let k = core::str::from_utf8(mach.bytes(kp, kn).unwrap()).unwrap().into();
            let v = core::str::from_utf8(mach.bytes(vp, vn).unwrap()).unwrap().into();
            got.push((k, v));
        }
        assert_eq!(got, vec![(String::from("FOO"), String::from("bar")), (String::from("URL"), String::from("http://x?a=1"))]);
    }

    #[test]
    fn attack_ungranted_sockets_must_return_access_denied() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![4];
        tys.extend([0x60, 0, 1, 0x7f]); // 0: () -> (i32)
        tys.extend([0x60, 2, 0x7f, 0x7f, 0]); // 1: (i32, i32) -> ()
        tys.push(0x60);
        tys.push(15);
        tys.extend([0x7f; 15]);
        tys.push(0); // 2: 15 x i32 -> ()
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 3: resolve-addresses
        section(&mut w, 1, &tys);

        let mut imp = vec![9];
        for (m, n, ty) in [
            ("wasi:sockets/instance-network@0.2.0", "instance-network", 0u8),
            ("wasi:sockets/tcp-create-socket@0.2.0", "create-tcp-socket", 1),
            ("wasi:sockets/tcp@0.2.0", "[method]tcp-socket.start-connect", 2),
            ("wasi:sockets/tcp@0.2.0", "[method]tcp-socket.start-bind", 2),
            ("wasi:sockets/tcp@0.2.0", "[method]tcp-socket.start-listen", 1),
            ("wasi:sockets/udp-create-socket@0.2.0", "create-udp-socket", 1),
            ("wasi:sockets/udp@0.2.0", "[method]udp-socket.start-bind", 2),
            ("wasi:sockets/ip-name-lookup@0.2.0", "resolve-addresses", 3),
            ("wasi:sockets/ip-name-lookup@0.2.0", "start-resolve-addresses", 3),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);
        section(&mut w, 5, &[1, 0x00, 1]);
        let mut exp = vec![9];
        for (idx, ename) in [
            (0u8, "net"),
            (1, "mk_tcp"),
            (2, "connect"),
            (3, "tcp_bind"),
            (4, "listen"),
            (5, "mk_udp"),
            (6, "udp_bind"),
            (7, "resolve"),
            (8, "start_resolve"),
        ] {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new_with_options(&module, "nettest", "pages=4");
        assert!(host.missing().next().is_none(), "missing: {:?}", host.missing().collect::<Vec<_>>());
        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();

        let net_h = mach.invoke(&mut host, module.export_func("net").unwrap(), &[]).unwrap()[0];
        mach.invoke(&mut host, module.export_func("mk_tcp").unwrap(), &[0, 0]).unwrap();
        assert_eq!(mach.bytes(0, 1).unwrap()[0], 0);
        let tcp_h = mach.read_u32(4).unwrap() as u64;

        mach.invoke(&mut host, module.export_func("mk_udp").unwrap(), &[0, 8]).unwrap();
        assert_eq!(mach.bytes(8, 1).unwrap()[0], 0);
        let udp_h = mach.read_u32(12).unwrap() as u64;

        // Every TCP/UDP/DNS operation without tcp=/dns= grants MUST return access-denied (1).
        mach.invoke(&mut host, module.export_func("connect").unwrap(), &[tcp_h, net_h, 0, 80, 10, 0, 2, 2, 0, 0, 0, 0, 0, 0, 16]).unwrap();
        assert_eq!(mach.bytes(16, 2).unwrap(), &[1, net_code::ACCESS_DENIED]);

        mach.invoke(&mut host, module.export_func("tcp_bind").unwrap(), &[tcp_h, net_h, 0, 8080, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20])
            .unwrap();
        assert_eq!(mach.bytes(20, 2).unwrap(), &[1, net_code::ACCESS_DENIED]);

        mach.invoke(&mut host, module.export_func("listen").unwrap(), &[tcp_h, 24]).unwrap();
        assert_eq!(mach.bytes(24, 2).unwrap(), &[1, net_code::ACCESS_DENIED]);

        mach.invoke(&mut host, module.export_func("udp_bind").unwrap(), &[udp_h, net_h, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 28]).unwrap();
        assert_eq!(mach.bytes(28, 2).unwrap(), &[1, net_code::ACCESS_DENIED]);

        mach.bytes_mut(64, 11).unwrap().copy_from_slice(b"example.com");
        for fn_name in ["resolve", "start_resolve"] {
            mach.invoke(&mut host, module.export_func(fn_name).unwrap(), &[net_h, 64, 11, 32]).unwrap();
            assert_eq!(mach.bytes(32, 1).unwrap()[0], 1);
            assert_eq!(mach.bytes(36, 1).unwrap()[0], net_code::ACCESS_DENIED);
        }
    }

    #[test]
    fn attack_rename_at_and_metadata_hash_at_block_escape_and_readonly() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![2];
        tys.extend([0x60, 7, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 0: rename-at
        tys.extend([0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 1: metadata-hash-at
        section(&mut w, 1, &tys);
        let mut imp = vec![2];
        name(&mut imp, "wasi:filesystem/types@0.2.0");
        name(&mut imp, "[method]descriptor.rename-at");
        imp.extend([0, 0]);
        name(&mut imp, "wasi:filesystem/types@0.2.0");
        name(&mut imp, "[method]descriptor.metadata-hash-at");
        imp.extend([0, 1]);
        section(&mut w, 2, &imp);
        section(&mut w, 5, &[1, 0x00, 1]);
        let mut exp = vec![2];
        name(&mut exp, "rename_at");
        exp.extend([0, 0]);
        name(&mut exp, "hash_at");
        exp.extend([0, 1]);
        section(&mut w, 7, &exp);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new_with_options(&module, "fs", "");
        let rw_h = host
            .add(Res::Dir {
                d: Rc::new(RefCell::new(Dir::from(Channel::new(Cap(0))))),
                flags: FLAG_READ | FLAG_WRITE | FLAG_MUTATE_DIRECTORY,
            })
            .unwrap() as u64;
        let ro_h = host.add(Res::Dir { d: Rc::new(RefCell::new(Dir::from(Channel::new(Cap(0))))), flags: FLAG_READ }).unwrap() as u64;

        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        let rename = module.export_func("rename_at").unwrap();
        let hash_at = module.export_func("hash_at").unwrap();

        // 1. rename-at attempting `..` escape on rw preopen -> NOT_PERMITTED.
        for bad in [&b"../escape"[..], b"/abs", b"a/../../escape"] {
            mach.bytes_mut(0, bad.len() as u32).unwrap().copy_from_slice(bad);
            mach.bytes_mut(32, 3).unwrap().copy_from_slice(b"dst");
            mach.invoke(&mut host, rename, &[rw_h, 0, bad.len() as u64, rw_h, 32, 3, 64]).unwrap();
            assert_eq!(mach.bytes(64, 2).unwrap(), &[1, code::NOT_PERMITTED]);
            mach.invoke(&mut host, rename, &[rw_h, 32, 3, rw_h, 0, bad.len() as u64, 64]).unwrap();
            assert_eq!(mach.bytes(64, 2).unwrap(), &[1, code::NOT_PERMITTED]);
        }

        // 2. rename-at on `:r` read-only preopen (either source or destination) -> NOT_PERMITTED.
        mach.bytes_mut(0, 3).unwrap().copy_from_slice(b"src");
        mach.bytes_mut(32, 3).unwrap().copy_from_slice(b"dst");
        mach.invoke(&mut host, rename, &[ro_h, 0, 3, rw_h, 32, 3, 64]).unwrap();
        assert_eq!(mach.bytes(64, 2).unwrap(), &[1, code::NOT_PERMITTED]);
        mach.invoke(&mut host, rename, &[rw_h, 0, 3, ro_h, 32, 3, 64]).unwrap();
        assert_eq!(mach.bytes(64, 2).unwrap(), &[1, code::NOT_PERMITTED]);

        // 3. metadata-hash-at attempting `..` escape propagates NOT_PERMITTED (not IO).
        mach.bytes_mut(0, 9).unwrap().copy_from_slice(b"../secret");
        mach.invoke(&mut host, hash_at, &[ro_h, 0, 0, 9, 64]).unwrap();
        assert_eq!(mach.bytes(64, 1).unwrap()[0], 1);
        assert_eq!(mach.bytes(72, 1).unwrap()[0], code::NOT_PERMITTED);
    }

    #[test]
    fn component_and_stdio_buffers_run_through_wasi_host() {
        // Synthetic WASI 0.2 component that reads stdin_data and echoes it to stdout_buf!
        let mut comp = b"\0asm\x0d\x00\x01\x00".to_vec();
        // types: 0 = instance {}, 1 = func () -> ()
        section(&mut comp, 7, &[2, 0x42, 0, 0x40, 0, 0x01, 0]);
        // imports: 0=stdin, 1=stdout, 2=streams
        let mut imps = vec![3];
        for iface in ["wasi:cli/stdin@0.2.0", "wasi:cli/stdout@0.2.0", "wasi:io/streams@0.2.0"] {
            imps.push(0x00);
            name(&mut imps, iface);
            imps.extend([0x05, 0]);
        }
        section(&mut comp, 10, &imps);
        // aliases: func 0=get-stdin, 1=get-stdout, 2=in.read, 3=out.write
        let mut als = vec![4];
        als.extend([0x01, 0x00, 0]);
        name(&mut als, "get-stdin");
        als.extend([0x01, 0x00, 1]);
        name(&mut als, "get-stdout");
        als.extend([0x01, 0x00, 2]);
        name(&mut als, "[method]input-stream.read");
        als.extend([0x01, 0x00, 2]);
        name(&mut als, "[method]output-stream.write");
        section(&mut comp, 6, &als);
        // canon lower all 4 without explicit memory (falls back to caller memory 0 + cabi_realloc export)
        section(&mut comp, 8, &[4, 0x01, 0x00, 0, 0, 0x01, 0x00, 1, 0, 0x01, 0x00, 2, 0, 0x01, 0x00, 3, 0]);

        // core module 0: calls get_stdin, in.read(h, 32, ret=0), get_stdout, out.write(out_h, ptr, len, ret=32)
        let mut core = b"\0asm\x01\0\0\0".to_vec();
        let mut ctys = vec![4];
        ctys.extend([0x60, 0, 1, 0x7f]); // 0: () -> (i32)
        ctys.extend([0x60, 3, 0x7f, 0x7e, 0x7f, 0]); // 1: in.read (i32, i64, i32) -> ()
        ctys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 2: out.write
        ctys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 3: cabi_realloc
        section(&mut core, 1, &ctys);
        let mut cimp = vec![4];
        for (n, ty) in [("in", 0u8), ("out", 0), ("read", 1), ("write", 2)] {
            name(&mut cimp, "env");
            name(&mut cimp, n);
            cimp.extend([0, ty]);
        }
        section(&mut core, 2, &cimp);
        section(&mut core, 3, &[2, 3, 0]); // func 4: cabi_realloc, func 5: run
        section(&mut core, 5, &[1, 0x00, 1]);
        let mut cexp = vec![2];
        name(&mut cexp, "cabi_realloc");
        cexp.extend([0, 4]);
        name(&mut cexp, "run");
        cexp.extend([0, 5]);
        section(&mut core, 7, &cexp);
        let b_realloc = [0, 0x41, 0x80, 0x02, 0x0b]; // returns 256
        // run:
        //   call 0 (get_stdin); i64.const 32; i32.const 0; call 2 (read -> ret @0: ok, ptr @4, len @8)
        //   call 1 (get_stdout); i32.load 4; i32.load 8; i32.const 32; call 3 (write)
        //   i32.const 0; end
        let b_run =
            [0, 0x10, 0, 0x42, 32, 0x41, 0, 0x10, 2, 0x10, 1, 0x41, 0, 0x28, 2, 4, 0x41, 0, 0x28, 2, 8, 0x41, 32, 0x10, 3, 0x41, 0, 0x0b];
        let mut ccode = vec![2];
        ccode.push(b_realloc.len() as u8);
        ccode.extend(b_realloc);
        ccode.push(b_run.len() as u8);
        ccode.extend(b_run);
        section(&mut core, 10, &ccode);
        section(&mut comp, 1, &core);

        // core inst 0: from_exports env; core inst 1: instantiate core 0
        let mut ci = vec![2, 0x01, 4];
        for (i, n) in ["in", "out", "read", "write"].iter().enumerate() {
            name(&mut ci, n);
            ci.extend([0x00, i as u8]);
        }
        ci.extend([0x00, 0, 1]);
        name(&mut ci, "env");
        ci.extend([0x12, 0]);
        section(&mut comp, 2, &ci);
        // alias core_export 1 "run" -> core func 4
        let mut al_run = vec![1, 0x00, 0x00, 0x01, 1];
        name(&mut al_run, "run");
        section(&mut comp, 6, &al_run);
        // canon lift core func 4 -> comp func 4
        section(&mut comp, 8, &[1, 0x00, 0x00, 4, 0, 1]);
        // comp inst 3: from_exports { "run": comp func 4 }
        let mut cinst = vec![1, 0x01, 1, 0x00];
        name(&mut cinst, "run");
        cinst.extend([0x01, 4]);
        section(&mut comp, 5, &cinst);
        // export "wasi:cli/run@0.2.0" -> comp inst 3
        let mut cexp_sec = vec![1, 0x00];
        name(&mut cexp_sec, "wasi:cli/run@0.2.0");
        cexp_sec.extend([0x05, 3, 0x00]);
        section(&mut comp, 11, &cexp_sec);

        let parsed = Component::parse(&comp).expect("valid component");
        let mut host = Host::new_for_component_with_options("echo", "");
        host.set_stdin_data(b"from stdin pipe!".to_vec());
        let captured = Rc::new(RefCell::new(Vec::new()));
        host.set_stdout_buffer(captured.clone());

        let mut inst = ComponentInstance::new(&parsed, Limits::default(), &mut host).expect("instantiate");
        assert!(inst.missing().next().is_none());
        inst.start(&mut host).expect("start");
        let run = inst.find_wasi_run().expect("run export");
        assert_eq!(inst.invoke(&mut host, run, &[]), Ok(vec![0]));
        assert_eq!(*captured.borrow(), b"from stdin pipe!");
    }

    #[test]
    fn attack_ungranted_http_outgoing_handler_and_crlf_headers_via_wasi_abi() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![6];
        tys.extend([0x60, 0, 1, 0x7f]); // 0: () -> (i32)
        tys.extend([0x60, 6, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 1: fields.append
        tys.extend([0x60, 1, 0x7f, 1, 0x7f]); // 2: outgoing-request constructor
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 3: set-authority / set-path
        tys.extend([0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 4: set-scheme
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 0]); // 5: outgoing-handler.handle
        section(&mut w, 1, &tys);

        let mut imp = vec![7];
        for (m, n, ty) in [
            ("wasi:http/types@0.2.0", "[constructor]fields", 0u8),
            ("wasi:http/types@0.2.0", "[method]fields.append", 1),
            ("wasi:http/types@0.2.0", "[constructor]outgoing-request", 2),
            ("wasi:http/types@0.2.0", "[method]outgoing-request.set-authority", 3),
            ("wasi:http/types@0.2.0", "[method]outgoing-request.set-path-with-query", 3),
            ("wasi:http/types@0.2.0", "[method]outgoing-request.set-scheme", 4),
            ("wasi:http/outgoing-handler@0.2.0", "handle", 5),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);
        section(&mut w, 5, &[1, 0x00, 1]);

        let mut exp = vec![7];
        for (idx, ename) in
            [(0u8, "mk_fields"), (1, "append"), (2, "mk_req"), (3, "set_auth"), (4, "set_path"), (5, "set_scheme"), (6, "handle")]
        {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));

        // Verify default-deny across all three ungranted combinations:
        // neither granted, tcp-only, and http-only.
        for opts in ["pages=4", "pages=4 tcp=3 dns=4", "pages=4 http=1"] {
            let mut host = Host::new_with_options(&module, "httptest", opts);
            assert!(host.missing().next().is_none(), "missing: {:?}", host.missing().collect::<Vec<_>>());
            let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();

            let fh = mach.invoke(&mut host, module.export_func("mk_fields").unwrap(), &[]).unwrap()[0];
            // CRLF injection attempt MUST return Err(header_error::INVALID_SYNTAX = 0).
            mach.bytes_mut(0, 6).unwrap().copy_from_slice(b"x-evil");
            mach.bytes_mut(16, 11).unwrap().copy_from_slice(b"ok\r\nEvil: 1");
            mach.invoke(&mut host, module.export_func("append").unwrap(), &[fh, 0, 6, 16, 11, 64]).unwrap();
            assert_eq!(mach.bytes(64, 2).unwrap(), &[1, crate::http::header_error::INVALID_SYNTAX]);

            // Valid header succeeds.
            mach.bytes_mut(32, 4).unwrap().copy_from_slice(b"good");
            mach.invoke(&mut host, module.export_func("append").unwrap(), &[fh, 0, 6, 32, 4, 64]).unwrap();
            assert_eq!(mach.bytes(64, 1).unwrap(), &[0]);

            let req_h = mach.invoke(&mut host, module.export_func("mk_req").unwrap(), &[fh]).unwrap()[0];
            // CRLF injection in path rejected (returns 1 = Err).
            mach.bytes_mut(80, 12).unwrap().copy_from_slice(b"/bad\r\nX: 1\r\n");
            assert_eq!(mach.invoke(&mut host, module.export_func("set_path").unwrap(), &[req_h, 1, 80, 12]).unwrap(), vec![1]);

            // Valid scheme, authority, and path succeed.
            assert_eq!(mach.invoke(&mut host, module.export_func("set_scheme").unwrap(), &[req_h, 1, 0, 0, 0]).unwrap(), vec![0]);
            mach.bytes_mut(100, 12).unwrap().copy_from_slice(b"127.0.0.1:80");
            assert_eq!(mach.invoke(&mut host, module.export_func("set_auth").unwrap(), &[req_h, 1, 100, 12]).unwrap(), vec![0]);
            mach.bytes_mut(120, 4).unwrap().copy_from_slice(b"/api");
            assert_eq!(mach.invoke(&mut host, module.export_func("set_path").unwrap(), &[req_h, 1, 120, 4]).unwrap(), vec![0]);

            // outgoing-handler::handle MUST fail closed immediately with HTTP_REQUEST_DENIED (15).
            mach.invoke(&mut host, module.export_func("handle").unwrap(), &[req_h, 0, 0, 256]).unwrap();
            assert_eq!(mach.bytes(256, 1).unwrap()[0], 1, "opts={opts}");
            assert_eq!(mach.bytes(264, 1).unwrap()[0], crate::http::error_code::HTTP_REQUEST_DENIED, "opts={opts}");
        }
    }

    #[test]
    fn http_future_response_and_body_stream_canonical_abi() {
        let mut w = b"\0asm\x01\0\0\0".to_vec();
        let mut tys = vec![5];
        tys.extend([0x60, 2, 0x7f, 0x7f, 0]); // 0: (i32, i32) -> ()
        tys.extend([0x60, 1, 0x7f, 1, 0x7f]); // 1: (i32) -> (i32)
        tys.extend([0x60, 3, 0x7f, 0x7e, 0x7f, 0]); // 2: input-stream.read
        tys.extend([0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f]); // 3: cabi_realloc
        tys.extend([0x60, 1, 0x7f, 0]); // 4: (i32) -> ()
        section(&mut w, 1, &tys);

        let mut imp = vec![6];
        for (m, n, ty) in [
            ("wasi:http/types@0.2.0", "[method]future-incoming-response.get", 0u8),
            ("wasi:http/types@0.2.0", "[method]incoming-response.status", 1),
            ("wasi:http/types@0.2.0", "[method]incoming-response.consume", 0),
            ("wasi:http/types@0.2.0", "[method]incoming-body.stream", 0),
            ("wasi:io/streams@0.2.0", "[method]input-stream.read", 2),
            ("wasi:http/types@0.2.0", "[resource-drop]future-incoming-response", 4),
        ] {
            name(&mut imp, m);
            name(&mut imp, n);
            imp.extend([0, ty]);
        }
        section(&mut w, 2, &imp);
        section(&mut w, 3, &[1, 3]); // func 6: cabi_realloc
        section(&mut w, 5, &[1, 0x00, 1]);
        let mut exp = vec![7];
        for (idx, ename) in
            [(0u8, "fut_get"), (1, "status"), (2, "consume"), (3, "stream"), (4, "read"), (5, "drop_fut"), (6, "cabi_realloc")]
        {
            name(&mut exp, ename);
            exp.extend([0, idx]);
        }
        section(&mut w, 7, &exp);
        let realloc_body = [0, 0x41, 0x80, 0x04, 0x0b]; // returns 512
        let mut code = vec![1];
        leb_u32(&mut code, realloc_body.len() as u32);
        code.extend(realloc_body);
        section(&mut w, 10, &code);

        let module = Arc::new(Module::parse(&w).expect("valid wasm"));
        let mut host = Host::new_with_options(&module, "httpresp", "");
        assert!(host.missing().next().is_none());

        let fut_h = host
            .add(Res::HttpFuture(FutureIncomingResponse {
                result: Some(Ok(IncomingResponse { status: 200, headers: Fields::new(), body: Some(b"hello-http-stream".to_vec()) })),
            }))
            .unwrap() as u64;

        let mut mach = Machine::new(module.clone(), Limits::default()).unwrap();
        // First future.get -> Some(Ok(Ok(resp_h)))
        mach.invoke(&mut host, module.export_func("fut_get").unwrap(), &[fut_h, 0]).unwrap();
        assert_eq!(mach.bytes(0, 1).unwrap()[0], 1); // Some
        assert_eq!(mach.bytes(8, 1).unwrap()[0], 0); // outer Ok
        assert_eq!(mach.bytes(16, 1).unwrap()[0], 0); // inner Ok
        let resp_h = mach.read_u32(24).unwrap() as u64;

        // Second future.get -> Some(Err(())) (already consumed)
        mach.invoke(&mut host, module.export_func("fut_get").unwrap(), &[fut_h, 64]).unwrap();
        assert_eq!(mach.bytes(64, 1).unwrap()[0], 1);
        assert_eq!(mach.bytes(72, 1).unwrap()[0], 1);

        // status == 200
        assert_eq!(mach.invoke(&mut host, module.export_func("status").unwrap(), &[resp_h]).unwrap(), vec![200]);

        // consume -> incoming-body -> stream -> input-stream.read
        mach.invoke(&mut host, module.export_func("consume").unwrap(), &[resp_h, 128]).unwrap();
        assert_eq!(mach.bytes(128, 1).unwrap()[0], 0);
        let body_h = mach.read_u32(132).unwrap() as u64;

        mach.invoke(&mut host, module.export_func("stream").unwrap(), &[body_h, 144]).unwrap();
        assert_eq!(mach.bytes(144, 1).unwrap()[0], 0);
        let stream_h = mach.read_u32(148).unwrap() as u64;

        mach.invoke(&mut host, module.export_func("read").unwrap(), &[stream_h, 64, 160]).unwrap();
        assert_eq!(mach.bytes(160, 1).unwrap()[0], 0);
        let ptr = mach.read_u32(164).unwrap();
        let len = mach.read_u32(168).unwrap();
        assert_eq!(mach.bytes(ptr, len).unwrap(), b"hello-http-stream");

        mach.invoke(&mut host, module.export_func("drop_fut").unwrap(), &[fut_h]).unwrap();
    }
}
