// Copyright (c) 2026 The kido authors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! 64-bit little-endian Mach-O and `vma2` kernelcache fileset parser,
//! `__TEXT_EXEC` scanner, and in-place rewriter.

use std::fmt;

use crate::a76::{
    ExecSpace, RewriteStats, VerifyReport, rewrite_bytes_in_place, scan_bytes, verify_bytes,
};

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
pub const CPU_SUBTYPE_ARM64E: u32 = 2;
pub const CPU_SUBTYPE_MASK: u32 = 0x00FF_FFFF;
pub const MH_FILESET: u32 = 12;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const VM_PROT_READ: u32 = 1;
pub const VM_PROT_EXECUTE: u32 = 4;
pub const VM_PROT_RX: u32 = VM_PROT_READ | VM_PROT_EXECUTE;
pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

const MACH_HEADER_64_SIZE: usize = 32;
const LOAD_CMD_HEADER_SIZE: usize = 8;
const SEGMENT_CMD_64_SIZE: usize = 72;
const SECTION_64_SIZE: usize = 80;

/// Parsed 64-bit Mach-O header summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachoHeader {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub ncmds: u32,
    pub sizeofcmds: u32,
    pub flags: u32,
}

impl MachoHeader {
    #[must_use]
    pub const fn is_arm64e(&self) -> bool {
        (self.cpusubtype & CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E
    }

    #[must_use]
    pub const fn is_fileset(&self) -> bool {
        self.filetype == MH_FILESET
    }
}

/// File-backed byte range of an executable Mach-O segment or section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSpan {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: usize,
    pub filesize: usize,
    pub initprot: u32,
}

/// Error returned while parsing or validating a Mach-O image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachoError {
    TruncatedHeader,
    InvalidMagic(u32),
    UnsupportedCpuType(u32),
    InvalidLoadCommandTable,
    TruncatedLoadCommand(usize),
    InvalidLoadCommandSize { offset: usize, size: usize },
    InvalidSegmentLayout { offset: usize },
    DuplicateTextExec,
    MissingTextExec,
    InvalidSpanBounds { name: String, offset: usize, size: usize },
    UnalignedSpan { name: String, offset: usize, size: usize },
    VerificationFailed { remaining: u64, first_offset: usize, first_word: u32 },
}

impl fmt::Display for MachoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader => write!(f, "truncated 64-bit Mach-O header"),
            Self::InvalidMagic(m) => write!(f, "invalid Mach-O magic: 0x{m:08x} (expected 0x{MH_MAGIC_64:08x})"),
            Self::UnsupportedCpuType(c) => write!(f, "unsupported CPU type: 0x{c:08x} (expected ARM64 0x{CPU_TYPE_ARM64:08x})"),
            Self::InvalidLoadCommandTable => write!(f, "invalid Mach-O load command table bounds"),
            Self::TruncatedLoadCommand(off) => write!(f, "truncated load command at offset 0x{off:x}"),
            Self::InvalidLoadCommandSize { offset, size } => {
                write!(f, "invalid load command size {size} at offset 0x{offset:x}")
            }
            Self::InvalidSegmentLayout { offset } => {
                write!(f, "LC_SEGMENT_64 section count disagrees with cmdsize at offset 0x{offset:x}")
            }
            Self::DuplicateTextExec => write!(f, "duplicate __TEXT_EXEC segment"),
            Self::MissingTextExec => write!(f, "missing __TEXT_EXEC segment"),
            Self::InvalidSpanBounds { name, offset, size } => {
                write!(f, "segment/section {name} range [0x{offset:x}, +0x{size:x}) exceeds image bounds")
            }
            Self::UnalignedSpan { name, offset, size } => {
                write!(f, "segment/section {name} range [0x{offset:x}, +0x{size:x}) is not 4-byte aligned")
            }
            Self::VerificationFailed { remaining, first_offset, first_word } => {
                write!(
                    f,
                    "post-rewrite verification failed: {remaining} forbidden instruction(s) remain (first at +0x{first_offset:x}: 0x{first_word:08x})"
                )
            }
        }
    }
}

impl std::error::Error for MachoError {}

/// Combined result from scanning or rewriting a Mach-O image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachoReport {
    pub header: MachoHeader,
    pub spans: Vec<CodeSpan>,
    pub stats: RewriteStats,
    pub verify: Option<VerifyReport>,
}

fn read_u32(buf: &[u8], off: usize) -> Result<u32, MachoError> {
    let bytes: [u8; 4] = buf
        .get(off..off + 4)
        .ok_or(MachoError::InvalidLoadCommandTable)?
        .try_into()
        .map_err(|_| MachoError::InvalidLoadCommandTable)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64(buf: &[u8], off: usize) -> Result<u64, MachoError> {
    let bytes: [u8; 8] = buf
        .get(off..off + 8)
        .ok_or(MachoError::InvalidLoadCommandTable)?
        .try_into()
        .map_err(|_| MachoError::InvalidLoadCommandTable)?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_cstr16(buf: &[u8], off: usize) -> Result<String, MachoError> {
    let raw = buf
        .get(off..off + 16)
        .ok_or(MachoError::InvalidLoadCommandTable)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Ok(String::from_utf8_lossy(&raw[..end]).into_owned())
}

/// Parse and validate a 64-bit little-endian ARM64 Mach-O header.
pub fn parse_header(buf: &[u8]) -> Result<MachoHeader, MachoError> {
    if buf.len() < MACH_HEADER_64_SIZE {
        return Err(MachoError::TruncatedHeader);
    }
    let magic = read_u32(buf, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(MachoError::InvalidMagic(magic));
    }
    let cputype = read_u32(buf, 4)?;
    if cputype != CPU_TYPE_ARM64 {
        return Err(MachoError::UnsupportedCpuType(cputype));
    }
    let cpusubtype = read_u32(buf, 8)?;
    let filetype = read_u32(buf, 12)?;
    let ncmds = read_u32(buf, 16)?;
    let sizeofcmds = read_u32(buf, 20)?;
    let flags = read_u32(buf, 24)?;

    let table_end = MACH_HEADER_64_SIZE
        .checked_add(usize::try_from(sizeofcmds).map_err(|_| MachoError::InvalidLoadCommandTable)?)
        .ok_or(MachoError::InvalidLoadCommandTable)?;
    if table_end > buf.len() || (ncmds as usize) > (sizeofcmds as usize) / LOAD_CMD_HEADER_SIZE {
        return Err(MachoError::InvalidLoadCommandTable);
    }

    Ok(MachoHeader {
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        flags,
    })
}

/// Locate the sole file-backed `__TEXT_EXEC` segment in a 64-bit ARM64 Mach-O
/// (standard layout for Apple `vma2` kernelcache filesets).
pub fn find_text_exec(buf: &[u8]) -> Result<(MachoHeader, CodeSpan), MachoError> {
    let header = parse_header(buf)?;
    let table_end = MACH_HEADER_64_SIZE + (header.sizeofcmds as usize);
    let mut cursor = MACH_HEADER_64_SIZE;
    let mut found: Option<CodeSpan> = None;

    for _ in 0..header.ncmds {
        if cursor + LOAD_CMD_HEADER_SIZE > table_end {
            return Err(MachoError::TruncatedLoadCommand(cursor));
        }
        let cmd = read_u32(buf, cursor)?;
        let cmdsize = read_u32(buf, cursor + 4)? as usize;
        if cmdsize < LOAD_CMD_HEADER_SIZE || (cmdsize & 7) != 0 || cursor + cmdsize > table_end {
            return Err(MachoError::InvalidLoadCommandSize {
                offset: cursor,
                size: cmdsize,
            });
        }
        if cmd == LC_SEGMENT_64 {
            if cmdsize < SEGMENT_CMD_64_SIZE {
                return Err(MachoError::InvalidSegmentLayout { offset: cursor });
            }
            let nsects = read_u32(buf, cursor + 64)? as usize;
            let expected = nsects
                .checked_mul(SECTION_64_SIZE)
                .and_then(|s| s.checked_add(SEGMENT_CMD_64_SIZE))
                .ok_or(MachoError::InvalidSegmentLayout { offset: cursor })?;
            if cmdsize != expected {
                return Err(MachoError::InvalidSegmentLayout { offset: cursor });
            }

            let segname = read_cstr16(buf, cursor + 8)?;
            if segname == "__TEXT_EXEC" {
                if found.is_some() {
                    return Err(MachoError::DuplicateTextExec);
                }
                let vmaddr = read_u64(buf, cursor + 24)?;
                let vmsize = read_u64(buf, cursor + 32)?;
                let fileoff_u64 = read_u64(buf, cursor + 40)?;
                let filesize_u64 = read_u64(buf, cursor + 48)?;
                let initprot = read_u32(buf, cursor + 60)?;

                let fileoff = usize::try_from(fileoff_u64).map_err(|_| MachoError::InvalidSpanBounds {
                    name: segname.clone(),
                    offset: usize::MAX,
                    size: 0,
                })?;
                let filesize = usize::try_from(filesize_u64).map_err(|_| MachoError::InvalidSpanBounds {
                    name: segname.clone(),
                    offset: fileoff,
                    size: usize::MAX,
                })?;

                if (fileoff & 3) != 0 || (filesize & 3) != 0 {
                    return Err(MachoError::UnalignedSpan {
                        name: segname,
                        offset: fileoff,
                        size: filesize,
                    });
                }
                let end = fileoff
                    .checked_add(filesize)
                    .ok_or_else(|| MachoError::InvalidSpanBounds {
                        name: segname.clone(),
                        offset: fileoff,
                        size: filesize,
                    })?;
                if filesize == 0
                    || filesize_u64 > vmsize
                    || fileoff < table_end
                    || end > buf.len()
                    || (initprot & VM_PROT_EXECUTE) == 0
                {
                    return Err(MachoError::InvalidSpanBounds {
                        name: segname,
                        offset: fileoff,
                        size: filesize,
                    });
                }

                found = Some(CodeSpan {
                    name: segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    initprot,
                });
            }
        }
        cursor += cmdsize;
    }

    if cursor != table_end {
        return Err(MachoError::InvalidLoadCommandTable);
    }

    let span = found.ok_or(MachoError::MissingTextExec)?;
    Ok((header, span))
}

/// Locate all executable instruction sections (`S_ATTR_PURE_INSTRUCTIONS` or
/// `S_ATTR_SOME_INSTRUCTIONS`) in a standard 64-bit ARM64 Mach-O binary.
pub fn find_exec_sections(buf: &[u8]) -> Result<(MachoHeader, Vec<CodeSpan>), MachoError> {
    let header = parse_header(buf)?;
    let table_end = MACH_HEADER_64_SIZE + (header.sizeofcmds as usize);
    let mut cursor = MACH_HEADER_64_SIZE;
    let mut spans = Vec::new();

    for _ in 0..header.ncmds {
        if cursor + LOAD_CMD_HEADER_SIZE > table_end {
            return Err(MachoError::TruncatedLoadCommand(cursor));
        }
        let cmd = read_u32(buf, cursor)?;
        let cmdsize = read_u32(buf, cursor + 4)? as usize;
        if cmdsize < LOAD_CMD_HEADER_SIZE || (cmdsize & 7) != 0 || cursor + cmdsize > table_end {
            return Err(MachoError::InvalidLoadCommandSize {
                offset: cursor,
                size: cmdsize,
            });
        }
        if cmd == LC_SEGMENT_64 {
            if cmdsize < SEGMENT_CMD_64_SIZE {
                return Err(MachoError::InvalidSegmentLayout { offset: cursor });
            }
            let initprot = read_u32(buf, cursor + 60)?;
            let nsects = read_u32(buf, cursor + 64)? as usize;
            let expected = nsects
                .checked_mul(SECTION_64_SIZE)
                .and_then(|s| s.checked_add(SEGMENT_CMD_64_SIZE))
                .ok_or(MachoError::InvalidSegmentLayout { offset: cursor })?;
            if cmdsize != expected {
                return Err(MachoError::InvalidSegmentLayout { offset: cursor });
            }

            let mut sc = cursor + SEGMENT_CMD_64_SIZE;
            for _ in 0..nsects {
                let sectname = read_cstr16(buf, sc)?;
                let segname = read_cstr16(buf, sc + 16)?;
                let addr = read_u64(buf, sc + 32)?;
                let size_u64 = read_u64(buf, sc + 40)?;
                let offset = read_u32(buf, sc + 48)? as usize;
                let flags = read_u32(buf, sc + 64)?;
                sc += SECTION_64_SIZE;

                if (flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) == 0 {
                    continue;
                }
                if offset == 0 || size_u64 < 4 {
                    continue;
                }
                let size = usize::try_from(size_u64).map_err(|_| MachoError::InvalidSpanBounds {
                    name: format!("{segname},{sectname}"),
                    offset,
                    size: usize::MAX,
                })?;
                if (offset & 3) != 0 || (size & 3) != 0 {
                    return Err(MachoError::UnalignedSpan {
                        name: format!("{segname},{sectname}"),
                        offset,
                        size,
                    });
                }
                let end = offset
                    .checked_add(size)
                    .ok_or_else(|| MachoError::InvalidSpanBounds {
                        name: format!("{segname},{sectname}"),
                        offset,
                        size,
                    })?;
                if end > buf.len() {
                    return Err(MachoError::InvalidSpanBounds {
                        name: format!("{segname},{sectname}"),
                        offset,
                        size,
                    });
                }
                spans.push(CodeSpan {
                    name: format!("{segname},{sectname}"),
                    vmaddr: addr,
                    vmsize: size_u64,
                    fileoff: offset,
                    filesize: size,
                    initprot,
                });
            }
        }
        cursor += cmdsize;
    }

    if cursor != table_end {
        return Err(MachoError::InvalidLoadCommandTable);
    }

    Ok((header, spans))
}

/// Scan `__TEXT_EXEC` of a Mach-O / `vma2` kernelcache without modifying bytes.
pub fn scan_macho_text_exec(buf: &[u8], space: ExecSpace) -> Result<MachoReport, MachoError> {
    let (header, span) = find_text_exec(buf)?;
    let slice = &buf[span.fileoff..span.fileoff + span.filesize];
    let stats = scan_bytes(slice, space);
    Ok(MachoReport {
        header,
        spans: vec![span],
        stats,
        verify: None,
    })
}

/// Rewrite `__TEXT_EXEC` of a Mach-O / `vma2` kernelcache in place and verify
/// that zero forbidden rewritable instructions remain.
pub fn rewrite_macho_text_exec(
    buf: &mut [u8],
    space: ExecSpace,
) -> Result<MachoReport, MachoError> {
    let (header, span) = find_text_exec(buf)?;
    let range = span.fileoff..span.fileoff + span.filesize;
    let stats = rewrite_bytes_in_place(&mut buf[range.clone()], space);
    let verify = verify_bytes(&buf[range], space);
    if !verify.is_clean() {
        return Err(MachoError::VerificationFailed {
            remaining: verify.remaining_rewritable,
            first_offset: verify.first_remaining_offset.unwrap_or(0),
            first_word: verify.first_remaining_word.unwrap_or(0),
        });
    }
    Ok(MachoReport {
        header,
        spans: vec![span],
        stats,
        verify: Some(verify),
    })
}

/// Rewrite all executable sections of a standard Mach-O binary in place and
/// verify that zero forbidden rewritable instructions remain.
pub fn rewrite_macho_exec_sections(
    buf: &mut [u8],
    space: ExecSpace,
) -> Result<MachoReport, MachoError> {
    let (header, spans) = find_exec_sections(buf)?;
    let mut total_stats = RewriteStats::default();
    let mut total_verify = VerifyReport::default();

    for span in &spans {
        let range = span.fileoff..span.fileoff + span.filesize;
        let s = rewrite_bytes_in_place(&mut buf[range.clone()], space);
        total_stats.words_scanned += s.words_scanned;
        total_stats.ret_auth += s.ret_auth;
        total_stats.eret_auth += s.eret_auth;
        total_stats.br_auth += s.br_auth;
        total_stats.blr_auth += s.blr_auth;
        total_stats.pac_aut_xpac += s.pac_aut_xpac;
        total_stats.pacga += s.pacga;
        total_stats.spec_barrier += s.spec_barrier;
        total_stats.tlbi_range_is += s.tlbi_range_is;
        total_stats.tlbi_range_local += s.tlbi_range_local;
        total_stats.sys_pstate += s.sys_pstate;
        total_stats.ecv_counter += s.ecv_counter;
        total_stats.ldr_auth_detected += s.ldr_auth_detected;
        total_stats.hint_pauth_intact += s.hint_pauth_intact;

        let v = verify_bytes(&buf[range], space);
        total_verify.words_checked += v.words_checked;
        total_verify.remaining_rewritable += v.remaining_rewritable;
        total_verify.ldr_auth_count += v.ldr_auth_count;
        for &rel in &v.ldr_auth_offsets {
            total_verify.ldr_auth_offsets.push(span.fileoff + rel);
        }
        if !v.is_clean() {
            return Err(MachoError::VerificationFailed {
                remaining: v.remaining_rewritable,
                first_offset: span.fileoff + v.first_remaining_offset.unwrap_or(0),
                first_word: v.first_remaining_word.unwrap_or(0),
            });
        }
    }

    Ok(MachoReport {
        header,
        spans,
        stats: total_stats,
        verify: Some(total_verify),
    })
}
