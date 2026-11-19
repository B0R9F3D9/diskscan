//! Minimal FSEvents replay used to validate the persistent scan cache.
//!
//! Event IDs are system-wide and monotonically increasing. A cached tree is
//! valid when no event under the scan root occurred after the cached ID. The
//! per-device FSEvents UUID guards against a purged or replaced event stream.

use std::ffi::{CStr, CString, OsStr, c_char, c_void};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

const CREATE_NO_DEFER: u32 = 0x0000_0002;
const CREATE_WATCH_ROOT: u32 = 0x0000_0004;
const CREATE_FILE_EVENTS: u32 = 0x0000_0010;

const EVENT_MUST_SCAN_SUBDIRS: u32 = 0x0000_0001;
const EVENT_USER_DROPPED: u32 = 0x0000_0002;
const EVENT_KERNEL_DROPPED: u32 = 0x0000_0004;
const EVENT_IDS_WRAPPED: u32 = 0x0000_0008;
const EVENT_HISTORY_DONE: u32 = 0x0000_0010;
const EVENT_ROOT_CHANGED: u32 = 0x0000_0020;

const FATAL_FLAGS: u32 = EVENT_MUST_SCAN_SUBDIRS
    | EVENT_USER_DROPPED
    | EVENT_KERNEL_DROPPED
    | EVENT_IDS_WRAPPED
    | EVENT_ROOT_CHANGED;

const RUN_LOOP_FINISHED: i32 = 1;

type CFAllocatorRef = *const c_void;
type CFArrayRef = *const c_void;
type CFRunLoopRef = *const c_void;
type CFRunLoopMode = *const c_void;
type CFStringRef = *const c_void;
type CFTimeInterval = f64;
type CFIndex = isize;
type CFTypeRef = *const c_void;
type CFUUIDRef = *const c_void;

type FSEventStreamRef = *const c_void;
type FSEventStreamEventId = u64;
type FSEventStreamCreateFlags = u32;
type FSEventStreamEventFlags = u32;

/// How much of the historical event stream to collect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayMode {
    /// Stop after the first relevant event. Used when any change forces a
    /// full rescan and collecting the rest would only add latency.
    First,
    /// Collect every relevant event until `HistoryDone`. More events than
    /// `max_events` are reported as [`Replay::TooManyEvents`].
    Collect { max_events: usize },
}

/// Result of replaying historical events for a cached root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Replay {
    /// The event stream is complete and nothing under the root changed.
    Clean,
    /// Relevant events, in the order FSEvents reported them.
    Events(Vec<PathBuf>),
    /// More events were observed than the caller is prepared to apply.
    TooManyEvents,
    /// FSEvents reported a condition that requires a full scan.
    MustRescan,
    /// History was not fully replayed before the timeout.
    TimedOut,
}

#[repr(C)]
struct FSEventStreamContext {
    version: CFIndex,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
}

type FSEventStreamCallback = unsafe extern "C" fn(
    stream: FSEventStreamRef,
    client_callback_info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const FSEventStreamEventFlags,
    event_ids: *const FSEventStreamEventId,
);

#[repr(C)]
#[derive(Clone, Copy)]
struct CFUUIDBytes {
    byte0: u8,
    byte1: u8,
    byte2: u8,
    byte3: u8,
    byte4: u8,
    byte5: u8,
    byte6: u8,
    byte7: u8,
    byte8: u8,
    byte9: u8,
    byte10: u8,
    byte11: u8,
    byte12: u8,
    byte13: u8,
    byte14: u8,
    byte15: u8,
}

impl CFUUIDBytes {
    fn to_array(self) -> [u8; 16] {
        [
            self.byte0,
            self.byte1,
            self.byte2,
            self.byte3,
            self.byte4,
            self.byte5,
            self.byte6,
            self.byte7,
            self.byte8,
            self.byte9,
            self.byte10,
            self.byte11,
            self.byte12,
            self.byte13,
            self.byte14,
            self.byte15,
        ]
    }
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayCreate(
        allocator: CFAllocatorRef,
        values: *const *const c_void,
        num_values: CFIndex,
        callbacks: *const c_void,
    ) -> CFArrayRef;
    fn CFStringCreateWithFileSystemRepresentation(
        allocator: CFAllocatorRef,
        buffer: *const c_char,
    ) -> CFStringRef;
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRunInMode(
        mode: CFRunLoopMode,
        seconds: CFTimeInterval,
        return_after_source_handled: u8,
    ) -> i32;
    fn CFUUIDGetUUIDBytes(uuid: CFUUIDRef) -> CFUUIDBytes;
    fn CFRelease(value: CFTypeRef);

    static kCFRunLoopDefaultMode: CFStringRef;
}

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn FSEventStreamCreate(
        allocator: CFAllocatorRef,
        callback: FSEventStreamCallback,
        context: *mut FSEventStreamContext,
        paths_to_watch: CFArrayRef,
        since_when: FSEventStreamEventId,
        latency: CFTimeInterval,
        flags: FSEventStreamCreateFlags,
    ) -> FSEventStreamRef;
    fn FSEventStreamScheduleWithRunLoop(
        stream: FSEventStreamRef,
        run_loop: CFRunLoopRef,
        mode: CFRunLoopMode,
    );
    fn FSEventStreamStart(stream: FSEventStreamRef) -> u8;
    fn FSEventStreamStop(stream: FSEventStreamRef);
    fn FSEventStreamInvalidate(stream: FSEventStreamRef);
    fn FSEventStreamRelease(stream: FSEventStreamRef);
    fn FSEventsGetCurrentEventId() -> FSEventStreamEventId;
    fn FSEventsCopyUUIDForDevice(dev: libc::dev_t) -> CFUUIDRef;
}

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

/// The most recently generated system-wide FSEvents ID.
///
/// Returns `0` when the service cannot provide an ID; callers should treat
/// that as "historical replay is unavailable".
pub(crate) fn current_event_id() -> u64 {
    // SAFETY: no arguments and no borrowed data.
    unsafe { FSEventsGetCurrentEventId() }
}

/// Per-device FSEvents UUID, or `None` when historical events are unavailable.
pub(crate) fn device_uuid(dev: u64) -> Option<[u8; 16]> {
    let dev = libc::dev_t::try_from(dev).ok()?;
    // SAFETY: `FSEventsCopyUUIDForDevice` has no borrowed arguments.
    let uuid = unsafe { FSEventsCopyUUIDForDevice(dev) };
    if uuid.is_null() {
        return None;
    }
    // SAFETY: `uuid` is a valid CFUUIDRef returned with the Copy rule.
    let bytes = unsafe { CFUUIDGetUUIDBytes(uuid) };
    // SAFETY: `uuid` is owned by this function and released exactly once.
    unsafe { CFRelease(uuid) };
    let bytes = bytes.to_array();
    if bytes == [0_u8; 16] {
        None
    } else {
        Some(bytes)
    }
}

/// Replays events under `root` since `since`.
///
/// `ignore` contains cache paths that must not invalidate the scan (the cache
/// writer lives there). [`ReplayMode::First`] returns as soon as a relevant
/// event is seen; [`ReplayMode::Collect`] waits for `HistoryDone` and returns
/// the complete set of paths.
pub(crate) fn replay(
    root: &Path,
    since: u64,
    ignore: &[PathBuf],
    timeout: Duration,
    mode: ReplayMode,
) -> io::Result<Replay> {
    if since == 0 || since == u64::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid FSEvents event id",
        ));
    }

    let _pool = AutoreleasePool::new();

    let c_path = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root path contains NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated filesystem path.
    let string =
        unsafe { CFStringCreateWithFileSystemRepresentation(ptr::null(), c_path.as_ptr()) };
    if string.is_null() {
        return Err(io::Error::other("cannot create CFString for the scan root"));
    }
    let string = CfRef(string);

    let values = [string.0];
    // SAFETY: `values` contains one live CFString, and the default callbacks
    // are null so the array only stores the pointer. The string outlives the
    // array and the stream.
    let array = unsafe { CFArrayCreate(ptr::null(), values.as_ptr(), 1, ptr::null()) };
    if array.is_null() {
        return Err(io::Error::other("cannot create FSEvents path array"));
    }
    let array = CfRef(array);

    let mut collector = Collector {
        root: root.to_path_buf(),
        ignore: ignore.to_vec(),
        history_done: false,
        must_rescan: false,
        events: Vec::new(),
        mode,
        stop: false,
        too_many: false,
    };
    let mut context = FSEventStreamContext {
        version: 0,
        info: (&raw mut collector).cast::<c_void>(),
        retain: None,
        release: None,
        copy_description: None,
    };

    // SAFETY: the context is copied into the stream, and `collector` outlives
    // every callback because the stream is stopped before this function
    // returns. The CFArray is kept alive by the guard below.
    let raw = unsafe {
        FSEventStreamCreate(
            ptr::null(),
            event_callback,
            &raw mut context,
            array.0,
            since,
            0.0,
            CREATE_FILE_EVENTS | CREATE_WATCH_ROOT | CREATE_NO_DEFER,
        )
    };
    if raw.is_null() {
        return Err(io::Error::other("FSEventStreamCreate failed"));
    }
    let mut stream = Stream::new(raw);

    // SAFETY: `kCFRunLoopDefaultMode` is an immortal CFString constant.
    let run_loop_mode = unsafe { kCFRunLoopDefaultMode };
    // SAFETY: `raw` is a live stream and the current thread has a run loop.
    unsafe { FSEventStreamScheduleWithRunLoop(raw, CFRunLoopGetCurrent(), run_loop_mode) };
    stream.scheduled = true;

    // SAFETY: `raw` was scheduled above.
    if unsafe { FSEventStreamStart(raw) } == 0 {
        return Err(io::Error::other("FSEventStreamStart failed"));
    }
    stream.started = true;

    let deadline = Instant::now() + timeout;
    loop {
        if collector.history_done || collector.must_rescan || collector.stop {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline
            .saturating_duration_since(now)
            .as_secs_f64()
            .min(0.05);
        // SAFETY: `mode` is a valid run-loop mode and the stream is active on
        // this run loop.
        let result = unsafe { CFRunLoopRunInMode(run_loop_mode, remaining, 1) };
        if result == RUN_LOOP_FINISHED {
            break;
        }
    }

    let outcome = if collector.must_rescan {
        Replay::MustRescan
    } else if collector.too_many {
        Replay::TooManyEvents
    } else if !collector.events.is_empty() {
        if collector.history_done || matches!(mode, ReplayMode::First) {
            Replay::Events(collector.events)
        } else {
            // A partial event list cannot be applied safely.
            Replay::TimedOut
        }
    } else if collector.history_done {
        Replay::Clean
    } else {
        Replay::TimedOut
    };
    Ok(outcome)
}

struct Collector {
    root: PathBuf,
    ignore: Vec<PathBuf>,
    history_done: bool,
    must_rescan: bool,
    events: Vec<PathBuf>,
    mode: ReplayMode,
    stop: bool,
    too_many: bool,
}

impl Collector {
    fn is_ignored(&self, path: &Path) -> bool {
        self.ignore.iter().any(|ignored| path.starts_with(ignored))
    }

    /// Records a relevant path and returns `true` when replay can stop early.
    fn record(&mut self, path: &Path) -> bool {
        if self.is_ignored(path) {
            return false;
        }

        // A coalesced event can be reported at an ancestor of the watched
        // root; it is still relevant because a full scan is required.
        if !path.starts_with(&self.root) && !(self.must_rescan && self.root.starts_with(path)) {
            return false;
        }

        match self.mode {
            ReplayMode::First => {
                self.events.push(path.to_path_buf());
                self.stop = true;
                true
            }
            ReplayMode::Collect { max_events } => {
                if self.events.len() >= max_events {
                    self.too_many = true;
                    self.stop = true;
                    true
                } else {
                    self.events.push(path.to_path_buf());
                    false
                }
            }
        }
    }
}

unsafe extern "C" fn event_callback(
    _stream: FSEventStreamRef,
    info: *mut c_void,
    num_events: usize,
    event_paths: *mut c_void,
    event_flags: *const FSEventStreamEventFlags,
    _event_ids: *const FSEventStreamEventId,
) {
    if info.is_null() || event_paths.is_null() || event_flags.is_null() {
        return;
    }

    // SAFETY: `info` points to the `Collector` in `replay`, which outlives the
    // stream and is only mutated on this run-loop thread.
    let collector = unsafe { &mut *info.cast::<Collector>() };
    let paths = event_paths.cast::<*const c_char>();

    for index in 0..num_events {
        // SAFETY: FSEvents guarantees arrays of `num_events` elements.
        let flags = unsafe { *event_flags.add(index) };

        if flags & EVENT_HISTORY_DONE != 0 {
            collector.history_done = true;
            continue;
        }

        if flags & FATAL_FLAGS != 0 {
            collector.must_rescan = true;
        }

        // SAFETY: FSEvents supplies one path pointer per event.
        let path_ptr = unsafe { *paths.add(index) };
        if path_ptr.is_null() {
            continue;
        }
        // SAFETY: the path pointer is a NUL-terminated string valid for the
        // duration of the callback.
        let path_bytes = unsafe { CStr::from_ptr(path_ptr) }.to_bytes();
        let path = Path::new(OsStr::from_bytes(path_bytes));

        if collector.record(path) {
            break;
        }
    }
}

struct CfRef(*const c_void);

impl Drop for CfRef {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a CF object owned by this guard.
            unsafe { CFRelease(self.0) };
        }
    }
}

struct AutoreleasePool(*mut c_void);

impl AutoreleasePool {
    fn new() -> Self {
        // SAFETY: any thread may create an Objective-C autorelease pool.
        Self(unsafe { objc_autoreleasePoolPush() })
    }
}

impl Drop for AutoreleasePool {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is the token returned by the matching push.
            unsafe { objc_autoreleasePoolPop(self.0) };
        }
    }
}

struct Stream {
    raw: FSEventStreamRef,
    scheduled: bool,
    started: bool,
}

impl Stream {
    fn new(raw: FSEventStreamRef) -> Self {
        debug_assert!(!raw.is_null());
        Self {
            raw,
            scheduled: false,
            started: false,
        }
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        // SAFETY: stop/invalidate are called only in the states required by
        // the FSEvents API, and the stream is released exactly once.
        unsafe {
            if self.started {
                FSEventStreamStop(self.raw);
            }
            if self.scheduled {
                FSEventStreamInvalidate(self.raw);
            }
            FSEventStreamRelease(self.raw);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    use super::*;

    #[test]
    fn device_uuid_is_stable() {
        let metadata = fs::metadata(".").expect("stat current directory");
        let first = device_uuid(metadata.dev()).expect("FSEvents device UUID");
        let second = device_uuid(metadata.dev()).expect("FSEvents device UUID");
        assert_eq!(first, second);
        assert_ne!(first, [0_u8; 16]);
    }

    #[test]
    fn replay_without_changes_is_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize tempdir");

        let mut last = None;
        for _ in 0..5 {
            let since = current_event_id();
            assert_ne!(since, 0, "FSEvents event id");
            let outcome = replay(
                &root,
                since,
                &[],
                Duration::from_secs(2),
                ReplayMode::Collect { max_events: 64 },
            )
            .expect("replay");
            if outcome == Replay::Clean {
                return;
            }
            last = Some(outcome);
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("FSEvents replay never became clean: {last:?}");
    }

    #[test]
    fn replay_detects_a_new_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let since = current_event_id();
        assert_ne!(since, 0, "FSEvents event id");
        fs::write(root.join("new.txt"), b"hello").expect("write fixture file");

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let outcome = replay(
                &root,
                since,
                &[],
                Duration::from_secs(2),
                ReplayMode::Collect { max_events: 64 },
            )
            .expect("replay");
            if outcome != Replay::Clean {
                match outcome {
                    Replay::Events(events) => {
                        assert!(
                            events.iter().any(|path| path.ends_with("new.txt")),
                            "change was not reported: {events:?}"
                        );
                    }
                    Replay::MustRescan | Replay::TimedOut | Replay::TooManyEvents => {}
                    Replay::Clean => unreachable!(),
                }
                return;
            }
            assert!(
                Instant::now() < deadline,
                "FSEvents did not report the change"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn ignored_paths_do_not_invalidate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
        let cache = root.join("cache");
        fs::create_dir(&cache).expect("cache dir");
        std::thread::sleep(Duration::from_millis(100));
        let since = current_event_id();
        fs::write(cache.join("file"), b"cache").expect("write cache file");

        let outcome = replay(
            &root,
            since,
            std::slice::from_ref(&cache),
            Duration::from_secs(2),
            ReplayMode::Collect { max_events: 64 },
        )
        .expect("replay");
        assert_eq!(outcome, Replay::Clean);
    }
}
