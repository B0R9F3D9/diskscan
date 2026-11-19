//! Zero-copy parser for the buffer produced by `getattrlistbulk(2)`.
//!
//! The kernel packs variable-length records with 4-byte alignment. All loads
//! go through [`Cursor::take`], which bounds-checks against the current entry
//! before calling [`std::ptr::read_unaligned`]. This keeps the parser free of
//! alignment UB on aarch64.

use std::ffi::CStr;
use std::marker::PhantomData;
use std::mem::size_of;
use std::ptr;
use std::slice;

use super::ATTR_CMN_ERROR;

/// One directory entry. `name` points into the buffer passed to
/// [`parse_entries`]; it is valid only for the duration of the callback.
pub(crate) struct Entry<'a> {
    pub(crate) name: &'a CStr,
    pub(crate) dev: i32,
    pub(crate) obj_type: u32,
    pub(crate) flags: u32,
    pub(crate) file_id: u64,
    pub(crate) mount_status: u32,
    pub(crate) link_count: u32,
    pub(crate) alloc: u64,
    pub(crate) logical: u64,
    pub(crate) private: u64,
}

struct Cursor<'a> {
    start: *const u8,
    ptr: *const u8,
    end: *const u8,
    _marker: PhantomData<&'a [u8]>,
}

impl<'a> Cursor<'a> {
    fn new(entry: &'a [u8]) -> Self {
        let start = entry.as_ptr();
        Self {
            start,
            ptr: start,
            // SAFETY: `entry` is a valid slice, so `start + len` is in bounds
            // (one past the end) and does not overflow.
            end: unsafe { start.add(entry.len()) },
            _marker: PhantomData,
        }
    }

    fn take<T: Copy>(&mut self) -> Option<T> {
        let size = size_of::<T>();
        if (self.end as usize).saturating_sub(self.ptr as usize) < size {
            return None;
        }
        // SAFETY: the bounds check above guarantees that `size` bytes starting
        // at `ptr` are inside the entry. `read_unaligned` handles the packed
        // 4-byte alignment of 64-bit fields.
        let value = unsafe { ptr::read_unaligned(self.ptr.cast::<T>()) };
        // SAFETY: same range as above; advancing by `size` stays within the
        // entry or exactly at its end.
        self.ptr = unsafe { self.ptr.add(size) };
        Some(value)
    }

    fn take_attr_ref(&mut self) -> Option<&'a CStr> {
        let field_addr = self.ptr as usize;
        let attr_ref: libc::attrreference_t = self.take()?;
        if attr_ref.attr_length == 0 {
            return None;
        }

        let start = field_addr.checked_add_signed(attr_ref.attr_dataoffset as isize)?;
        let end = start.checked_add(attr_ref.attr_length as usize)?;
        if start < self.start as usize || end > self.end as usize {
            return None;
        }

        // SAFETY: `start..end` was validated against this entry slice, which
        // is part of the caller's buffer. The bytes are immutable for `'a`.
        let bytes =
            unsafe { slice::from_raw_parts(start as *const u8, attr_ref.attr_length as usize) };
        CStr::from_bytes_until_nul(bytes).ok()
    }
}

fn decode_entry<'a>(entry: &'a [u8]) -> Option<Entry<'a>> {
    let mut cursor = Cursor::new(entry);

    // The record starts with its own length; the attribute payload follows.
    let _entry_len: u32 = cursor.take()?;
    let returned: libc::attribute_set_t = cursor.take()?;

    if returned.commonattr & ATTR_CMN_ERROR != 0 {
        let errno: u32 = cursor.take()?;
        if errno != 0 {
            return None;
        }
    }

    if returned.commonattr & libc::ATTR_CMN_NAME == 0 {
        return None;
    }
    let name = cursor.take_attr_ref()?;

    let dev = if returned.commonattr & libc::ATTR_CMN_DEVID != 0 {
        cursor.take::<i32>()?
    } else {
        0
    };
    let obj_type = if returned.commonattr & libc::ATTR_CMN_OBJTYPE != 0 {
        cursor.take::<u32>()?
    } else {
        0
    };
    let flags = if returned.commonattr & libc::ATTR_CMN_FLAGS != 0 {
        cursor.take::<u32>()?
    } else {
        0
    };
    let file_id = if returned.commonattr & libc::ATTR_CMN_FILEID != 0 {
        cursor.take::<u64>()?
    } else {
        0
    };

    let mount_status = if returned.dirattr & libc::ATTR_DIR_MOUNTSTATUS != 0 {
        cursor.take::<u32>()?
    } else {
        0
    };

    let link_count = if returned.fileattr & libc::ATTR_FILE_LINKCOUNT != 0 {
        cursor.take::<u32>()?
    } else {
        1
    };
    let alloc = if returned.fileattr & libc::ATTR_FILE_ALLOCSIZE != 0 {
        cursor.take::<i64>()?.max(0) as u64
    } else {
        0
    };
    let logical = if returned.fileattr & libc::ATTR_FILE_DATALENGTH != 0 {
        cursor.take::<i64>()?.max(0) as u64
    } else {
        0
    };
    // Common extended attributes follow the file attributes. Volumes without
    // clone support do not return the bit; deleting a file there frees all of
    // its allocated blocks, so use `alloc` as the private size.
    let private = if returned.forkattr & libc::ATTR_CMNEXT_PRIVATESIZE != 0 {
        cursor.take::<i64>()?.max(0) as u64
    } else {
        alloc
    };

    Some(Entry {
        name,
        dev,
        obj_type,
        flags,
        file_id,
        mount_status,
        link_count,
        alloc,
        logical,
        private,
    })
}

/// Walks `count` packed entries in `buf`, invoking `on_entry` for each valid
/// one. Malformed or partial entries stop the walk instead of panicking.
pub(crate) fn parse_entries<F>(buf: &[u64], count: usize, on_entry: &mut F)
where
    F: FnMut(Entry<'_>),
{
    let base = buf.as_ptr().cast::<u8>();
    let total = std::mem::size_of_val(buf);
    let mut offset = 0_usize;

    for _ in 0..count {
        if total.saturating_sub(offset) < size_of::<u32>() {
            break;
        }
        // SAFETY: the bounds check above guarantees four readable bytes.
        let entry_len = unsafe { ptr::read_unaligned(base.add(offset).cast::<u32>()) } as usize;

        // Each attribute is 4-byte aligned, and the returned-attributes field
        // alone makes a record 24 bytes. Reject zero/truncated lengths so a
        // corrupt buffer cannot cause an infinite loop.
        if entry_len < 24
            || !entry_len.is_multiple_of(4)
            || entry_len > total.saturating_sub(offset)
        {
            break;
        }

        // SAFETY: `offset..offset + entry_len` is within `buf`.
        let entry = unsafe { slice::from_raw_parts(base.add(offset), entry_len) };
        if let Some(parsed) = decode_entry(entry) {
            on_entry(parsed);
        }
        offset += entry_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_support::{EntryKind, EntrySpec, encode_record, to_words};
    use crate::sys::{VDIR, VREG};

    type ParsedEntry = (Vec<u8>, i32, u32, u32, u64, u32, u32, u64, u64, u64);

    fn parse_one(spec: &EntrySpec<'_>) -> Option<ParsedEntry> {
        let bytes = encode_record(spec);
        let buf = to_words(&bytes);
        let mut result = None;
        parse_entries(&buf, 1, &mut |entry| {
            result = Some((
                entry.name.to_bytes().to_vec(),
                entry.dev,
                entry.obj_type,
                entry.flags,
                entry.file_id,
                entry.mount_status,
                entry.link_count,
                entry.alloc,
                entry.logical,
                entry.private,
            ));
        });
        result
    }

    fn base_spec(name: &[u8]) -> EntrySpec<'_> {
        EntrySpec {
            name,
            kind: EntryKind::File,
            error: 0,
            dev: 42,
            flags: 0x1234,
            file_id: 99,
            mount_status: 0,
            link_count: 1,
            alloc: 4096,
            logical: 123,
            private: 2048,
        }
    }

    #[test]
    fn decodes_file_entry() {
        let spec = base_spec(b"hello.txt");
        let parsed = parse_one(&spec).expect("valid entry");
        assert_eq!(parsed.0, b"hello.txt");
        assert_eq!(parsed.1, 42);
        assert_eq!(parsed.2, VREG);
        assert_eq!(parsed.3, 0x1234);
        assert_eq!(parsed.4, 99);
        assert_eq!(parsed.5, 0);
        assert_eq!(parsed.6, 1);
        assert_eq!(parsed.7, 4096);
        assert_eq!(parsed.8, 123);
        assert_eq!(parsed.9, 2048);
    }

    #[test]
    fn decodes_dir_entry() {
        let mut spec = base_spec(b"subdir");
        spec.kind = EntryKind::Dir;
        spec.mount_status = 1;
        spec.alloc = 0;
        spec.logical = 0;
        let parsed = parse_one(&spec).expect("valid dir entry");
        assert_eq!(parsed.0, b"subdir");
        assert_eq!(parsed.2, VDIR);
        assert_eq!(parsed.5, 1);
        assert_eq!(parsed.7, 0);
        assert_eq!(parsed.9, 0);
    }

    #[test]
    fn skips_error_entry() {
        let mut spec = base_spec(b"denied");
        spec.error = libc::EPERM as u32;
        assert!(parse_one(&spec).is_none());
    }

    #[test]
    fn skips_truncated_and_malformed_entries() {
        let spec = base_spec(b"hello");
        let bytes = encode_record(&spec);
        let buf = to_words(&bytes);

        // entry_len = 0
        let mut zero = vec![0_u64; buf.len()];
        zero[0] = 0;
        parse_entries(&zero, 1, &mut |_| {
            panic!("must not parse a zero-length entry")
        });

        // entry_len larger than the buffer
        let mut too_big = buf.clone();
        let huge = (buf.len() * 8 + 4) as u32;
        too_big[0] = u64::from_ne_bytes(
            [huge.to_ne_bytes(), [0; 4]]
                .concat()
                .try_into()
                .expect("8 bytes"),
        );
        parse_entries(&too_big, 1, &mut |_| {
            panic!("must not parse a truncated entry")
        });

        // bogus attrreference offset
        let mut bad_name = bytes;
        let name_ref_pos = 28;
        bad_name[name_ref_pos..name_ref_pos + 4].copy_from_slice(&10_000_i32.to_le_bytes());
        let bad_buf = to_words(&bad_name);
        parse_entries(&bad_buf, 1, &mut |_| {
            panic!("must not parse an out-of-range name")
        });
    }

    #[test]
    fn parses_multiple_entries() {
        let a = encode_record(&base_spec(b"a"));
        let b = encode_record(&base_spec(b"b"));
        let combined = [a, b].concat();
        let buf = to_words(&combined);
        let mut names = Vec::new();
        parse_entries(&buf, 2, &mut |entry| {
            names.push(entry.name.to_bytes().to_vec());
        });
        assert_eq!(names, vec![b"a".to_vec(), b"b".to_vec()]);
    }

    #[test]
    fn random_buffers_do_not_panic() {
        let mut state = 0x1234_5678_9abc_def0_u64;
        for _ in 0..50_000 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (state as usize) % 300;
            let mut bytes = vec![0_u8; len];
            for byte in &mut bytes {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (state >> 32) as u8;
            }
            let buf = to_words(&bytes);
            parse_entries(&buf, 8, &mut |_| {});
        }
    }
}
