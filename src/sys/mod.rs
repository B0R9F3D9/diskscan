//! Narrow wrappers around the macOS directory-scanning syscalls.
//!
//! All `unsafe` FFI lives in this module. Callers work with [`DirEntryInfo`]
//! (owned data) or [`read_dir`]; the zero-copy parser is internal.

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

mod parse;

pub(crate) use parse::{Entry, parse_entries};

/// `ATTR_CMN_ERROR` is missing from the `libc` crate, but is documented in
/// `<sys/attr.h>`.
pub(crate) const ATTR_CMN_ERROR: u32 = 0x2000_0000;

/// File-system entry flags from `<sys/stat.h>`.
pub(crate) const SF_FIRMLINK: u32 = 0x0080_0000;
pub(crate) const SF_DATALESS: u32 = 0x4000_0000;

/// `vnode` types from `<sys/vnode.h>`.
pub(crate) const VREG: u32 = 1;
pub(crate) const VDIR: u32 = 2;

/// `ATTR_DIR_MOUNTSTATUS` bits from `<sys/attr.h>`.
pub(crate) const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;
pub(crate) const DIR_MNTSTATUS_TRIGGER: u32 = 0x0000_0002;

/// The per-thread buffer used by [`scan_fd`]. 128 KiB is large enough for
/// thousands of small entries per syscall and stays comfortably in L2.
pub(crate) const BULK_BUFFER_BYTES: usize = 128 * 1024;
pub(crate) const BULK_BUFFER_U64: usize = BULK_BUFFER_BYTES / size_of::<u64>();

/// An owned directory entry returned by [`read_dir`].
///
/// `alloc`, `logical`, and `private` are populated for non-directories.
/// Directories can have a non-zero logical size in `lstat`, but directory
/// blocks are not part of the scanner's metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    /// Raw file name bytes, without the terminating NUL.
    pub name: Vec<u8>,
    /// Device id (`ATTR_CMN_DEVID`).
    pub dev: i32,
    /// `vnode` type: `1` regular, `2` directory, `5` symlink, etc.
    pub obj_type: u32,
    /// BSD file flags (`st_flags`), including `SF_FIRMLINK`/`SF_DATALESS`.
    pub flags: u32,
    /// 64-bit file id (`ATTR_CMN_FILEID`).
    pub file_id: u64,
    /// `ATTR_DIR_MOUNTSTATUS` bits for directories, `0` otherwise.
    pub mount_status: u32,
    /// Hard-link count for non-directories; `1` for directories.
    pub link_count: u32,
    /// Allocated bytes (`st_blocks * 512`).
    pub alloc: u64,
    /// Logical bytes (`st_size`, the data fork for files).
    pub logical: u64,
    /// Bytes freed immediately when this file is deleted. Excludes blocks
    /// trapped in APFS clones or snapshots. Falls back to `alloc` on volumes
    /// without clone accounting.
    pub private: u64,
}

impl DirEntryInfo {
    /// Returns `true` for directories.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.obj_type == VDIR
    }

    /// Returns `true` for dataless iCloud placeholders.
    #[must_use]
    pub fn is_dataless(&self) -> bool {
        self.flags & SF_DATALESS != 0
    }

    /// Returns `true` for APFS firmlink directories.
    #[must_use]
    pub fn is_firmlink(&self) -> bool {
        self.flags & SF_FIRMLINK != 0
    }

    /// Name as an OS string.
    #[must_use]
    pub fn name_os(&self) -> &OsStr {
        OsStr::from_bytes(&self.name)
    }
}

fn bulk_attrlist(clone_aware: bool) -> libc::attrlist {
    libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr: libc::ATTR_CMN_RETURNED_ATTRS
            | ATTR_CMN_ERROR
            | libc::ATTR_CMN_NAME
            | libc::ATTR_CMN_DEVID
            | libc::ATTR_CMN_OBJTYPE
            | libc::ATTR_CMN_FLAGS
            | libc::ATTR_CMN_FILEID,
        volattr: 0,
        dirattr: libc::ATTR_DIR_MOUNTSTATUS,
        fileattr: libc::ATTR_FILE_LINKCOUNT
            | libc::ATTR_FILE_ALLOCSIZE
            | libc::ATTR_FILE_DATALENGTH,
        forkattr: if clone_aware {
            libc::ATTR_CMNEXT_PRIVATESIZE
        } else {
            0
        },
    }
}

/// Opens a directory for scanning. Symlinks in the root path are followed.
pub(crate) fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated string for the duration of
    // the call.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid descriptor owned by this function.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens a child directory relative to `parent`, without following symlinks.
pub(crate) fn open_dir_at(parent: BorrowedFd<'_>, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated and `parent` is a valid descriptor.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid descriptor owned by this function.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Reads all entries of `fd` with `getattrlistbulk(2)`.
///
/// The callback is invoked while the name points into `buf`; it must not
/// retain the borrowed entry. Returns the number of entries seen.
pub(crate) fn scan_fd<F>(
    fd: RawFd,
    buf: &mut [u64],
    clone_aware: bool,
    mut on_entry: F,
) -> io::Result<u64>
where
    F: FnMut(Entry<'_>),
{
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty bulk buffer",
        ));
    }

    let mut attrlist = bulk_attrlist(clone_aware);
    let buf_bytes = std::mem::size_of_val(buf);
    let mut total = 0_u64;
    let options = if clone_aware {
        libc::FSOPT_ATTR_CMN_EXTENDED.into()
    } else {
        0
    };

    loop {
        // SAFETY: `attrlist` is initialized, and `buf` is valid for
        // `buf_bytes` bytes. The kernel writes entry records into the buffer.
        let ret = unsafe {
            libc::getattrlistbulk(
                fd,
                (&raw mut attrlist).cast::<libc::c_void>(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf_bytes,
                options,
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ret == 0 {
            break;
        }

        let count = ret as usize;
        parse::parse_entries(buf, count, &mut on_entry);
        total = total.saturating_add(count as u64);
    }

    Ok(total)
}

/// A directory reader that keeps the scan root open.
///
/// Components are opened one at a time with `openat(2)`, so listing a deeply
/// nested directory does not depend on `PATH_MAX`.
pub struct DirReader {
    root: OwnedFd,
    clone_aware: bool,
}

impl DirReader {
    /// Opens `path` and keeps it as the anchor for [`read_at`](Self::read_at).
    ///
    /// # Errors
    ///
    /// Returns an error if `path` cannot be opened as a directory.
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::open_with(path, false)
    }

    /// Opens `path` and requests the clone-aware private size when
    /// `clone_aware` is set.
    ///
    /// # Errors
    ///
    /// See [`open`](Self::open).
    pub fn open_with(path: &Path, clone_aware: bool) -> io::Result<Self> {
        Ok(Self {
            root: open_dir(path)?,
            clone_aware,
        })
    }

    /// Lists the anchor directory.
    ///
    /// # Errors
    ///
    /// See [`read_dir`].
    pub fn read_root(&self) -> io::Result<Vec<DirEntryInfo>> {
        read_dir_fd(self.root.as_fd(), self.clone_aware)
    }

    /// Lists the directory reached by walking `components` from the root.
    ///
    /// The components are raw names, not a path; no component may contain a
    /// NUL byte. Only directories are opened, with `O_NOFOLLOW`.
    ///
    /// # Errors
    ///
    /// Returns an error if a component is missing, is not a directory, is a
    /// symlink, or cannot be read.
    pub fn read_at(&self, components: &[&[u8]]) -> io::Result<Vec<DirEntryInfo>> {
        if components.is_empty() {
            return self.read_root();
        }

        let mut current: Option<OwnedFd> = None;
        for component in components {
            let name = CString::new(*component)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))?;
            let parent = current
                .as_ref()
                .map_or_else(|| self.root.as_fd(), |fd| fd.as_fd());
            current = Some(open_dir_at(parent, &name)?);
        }

        let fd = current.expect("non-empty components");
        read_dir_fd(fd.as_fd(), self.clone_aware)
    }
}

/// Lists one directory. Names are owned byte strings so the result outlives
/// the internal 128 KiB buffer.
///
/// # Errors
///
/// Returns an error if the directory cannot be opened or `getattrlistbulk(2)`
/// fails with an error other than `EINTR`.
pub fn read_dir(path: &Path) -> io::Result<Vec<DirEntryInfo>> {
    read_dir_with(path, false)
}

/// Lists one directory, optionally requesting the clone-aware private size.
///
/// # Errors
///
/// See [`read_dir`].
pub fn read_dir_with(path: &Path, clone_aware: bool) -> io::Result<Vec<DirEntryInfo>> {
    let reader = DirReader::open_with(path, clone_aware)?;
    reader.read_root()
}

/// Lists one directory without following a symlink in the final component.
///
/// The incremental cache updater needs this: a directory that was replaced by
/// a symlink must not cause the target to be scanned.
///
/// # Errors
///
/// See [`read_dir`]. Returns `ELOOP` when `path` is a symlink.
pub(crate) fn read_dir_nofollow(path: &Path, clone_aware: bool) -> io::Result<Vec<DirEntryInfo>> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated path for the duration of the
    // call.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh, valid descriptor owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    read_dir_fd(fd.as_fd(), clone_aware)
}

fn read_dir_fd(fd: BorrowedFd<'_>, clone_aware: bool) -> io::Result<Vec<DirEntryInfo>> {
    // `getattrlistbulk` reads from the descriptor's current offset and keeps
    // returning 0 after EOF. `DirReader::read_root` reuses its anchor
    // descriptor, so every listing has to rewind first.
    // SAFETY: `fd` is a valid directory descriptor; `lseek` only changes its
    // offset.
    if unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) } < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buf = vec![0_u64; BULK_BUFFER_U64];
    let mut entries = Vec::new();

    scan_fd(fd.as_raw_fd(), &mut buf, clone_aware, |entry| {
        entries.push(DirEntryInfo {
            name: entry.name.to_bytes().to_vec(),
            dev: entry.dev,
            obj_type: entry.obj_type,
            flags: entry.flags,
            file_id: entry.file_id,
            mount_status: entry.mount_status,
            link_count: entry.link_count,
            alloc: entry.alloc,
            logical: entry.logical,
            private: entry.private,
        });
    })?;

    Ok(entries)
}

/// Raises `RLIMIT_NOFILE` only when the current soft limit is low.
///
/// macOS accepts very large limits; capping at 65,536 keeps the FD budget
/// bounded while leaving plenty of headroom for parallel traversal.
#[must_use]
pub(crate) fn raise_nofile_limit() -> usize {
    // SAFETY: `getrlimit` writes to a valid `rlimit` value.
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return 256;
    }

    let cap = 65_536;
    let hard = if limit.rlim_max == libc::RLIM_INFINITY {
        cap
    } else {
        limit.rlim_max.min(cap)
    };

    if limit.rlim_cur < hard {
        limit.rlim_cur = hard;
        // SAFETY: `limit` is a valid `rlimit` with `rlim_cur <= rlim_max`.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
        // SAFETY: reading back the same valid structure.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
            return effective_soft_limit(limit.rlim_cur);
        }
    }

    effective_soft_limit(limit.rlim_cur)
}

fn effective_soft_limit(limit: libc::rlim_t) -> usize {
    if limit == libc::RLIM_INFINITY {
        1_048_576
    } else {
        usize::try_from(limit.min(1_048_576)).unwrap_or(1_048_576)
    }
}

/// Reads the volume UUID (`ATTR_VOL_UUID`) for `path`.
///
/// # Errors
///
/// Returns an error if `getattrlist(2)` fails or the volume reports an
/// all-zero UUID.
pub(crate) fn volume_uuid(path: &Path) -> io::Result<[u8; 16]> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let mut attrlist = libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    // `uuid_t` is 16 bytes; the buffer is word-aligned for getattrlist(2).
    let mut buf = [0_u32; 4];
    // SAFETY: `c_path` is a valid NUL-terminated path, `attrlist` is
    // initialized, and `buf` is valid for `size_of_val(&buf)` bytes.
    let ret = unsafe {
        libc::getattrlist(
            c_path.as_ptr(),
            (&raw mut attrlist).cast::<libc::c_void>(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            std::mem::size_of_val(&buf),
            0,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut uuid = [0_u8; 16];
    for (index, word) in buf.iter().enumerate() {
        uuid[index * 4..index * 4 + 4].copy_from_slice(&word.to_ne_bytes());
    }
    if uuid == [0_u8; 16] {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "volume UUID is unavailable",
        ));
    }
    Ok(uuid)
}

/// Soft limit for concurrently open directory descriptors.
#[must_use]
pub(crate) fn fd_budget(soft_limit: usize) -> usize {
    (soft_limit / 2).clamp(64, 4096)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_uuid_is_available() {
        let uuid = volume_uuid(Path::new("/")).expect("root volume UUID");
        assert_ne!(uuid, [0_u8; 16]);
    }

    #[test]
    fn dir_reader_can_list_the_root_repeatedly() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("file"), b"x").expect("write fixture file");
        let reader = DirReader::open(dir.path()).expect("open reader");

        let first = reader.read_root().expect("first listing");
        let second = reader.read_root().expect("second listing");
        assert_eq!(first.len(), second.len());
        assert!(
            second
                .iter()
                .any(|entry| entry.name == b"file" && !entry.is_dir()),
            "second listing lost the file: {second:?}"
        );
    }
}
