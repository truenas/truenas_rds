// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! What the shared library is to the program that loads it: its soname and the symbols that it exports.

use std::ffi::CStr;
use std::fs;

use truenas_testkit::library::built;

const LIBRARY: &str = "libtruenas_dsd_nss.so";

const SHT_DYNAMIC: u64 = 6;
const SHT_DYNSYM: u64 = 11;
const DT_SONAME: u64 = 14;
const SHN_UNDEF: u64 = 0;
const STB_LOCAL: u8 = 0;

fn number(bytes: &[u8], at: usize, length: usize) -> u64 {
    let mut number = [0; 8];
    number[..length].copy_from_slice(&bytes[at..at + length]);
    u64::from_le_bytes(number)
}

fn text(texts: &[u8], at: u64) -> &str {
    let text = CStr::from_bytes_until_nul(&texts[at as usize..]).unwrap();
    text.to_str().unwrap()
}

struct Section<'a> {
    kind: u64,
    bytes: &'a [u8],
    link: usize,
    entry: usize,
}

/// System V ABI, chapter 4, "ELF Header" and "Sections", in the layout of the 64-bit class.
fn sections(file: &[u8]) -> Vec<Section<'_>> {
    // e_ident: EI_MAG0 to EI_MAG3, EI_CLASS as ELFCLASS64 and EI_DATA as ELFDATA2LSB.
    assert_eq!(file[..6], [0x7f, b'E', b'L', b'F', 2, 1]);
    // e_shoff, e_shentsize and e_shnum.
    let (table, size, count) = (
        number(file, 0x28, 8),
        number(file, 0x3a, 2),
        number(file, 0x3c, 2),
    );
    (0..count)
        .map(|index| {
            let header = &file[(table + index * size) as usize..][..size as usize];
            // sh_type, sh_offset, sh_size, sh_link and sh_entsize.
            let (offset, length) = (number(header, 0x18, 8), number(header, 0x20, 8));
            Section {
                kind: number(header, 0x04, 4),
                bytes: &file[offset as usize..][..length as usize],
                link: number(header, 0x28, 4) as usize,
                entry: number(header, 0x38, 8) as usize,
            }
        })
        .collect()
}

/// System V ABI, chapter 5, "Dynamic Section": the `d_val` of `DT_SONAME` is the place of the name in the
/// section's string table. glibc loads the module of a service by that name.
#[test]
fn the_soname_is_the_one_that_glibc_loads() {
    let file = fs::read(built(LIBRARY)).unwrap();
    let sections = sections(&file);
    let dynamic = sections
        .iter()
        .find(|section| section.kind == SHT_DYNAMIC)
        .unwrap();
    let sonames: Vec<&str> = dynamic
        .bytes
        .chunks_exact(dynamic.entry)
        // d_tag and d_val.
        .filter(|entry| number(entry, 0, 8) == DT_SONAME)
        .map(|entry| text(sections[dynamic.link].bytes, number(entry, 8, 8)))
        .collect();
    assert_eq!(sonames, ["libnss_truenas_dsd.so.2"]);
}

/// System V ABI, chapter 4, "Symbol Table": a symbol is exported where its section is not `SHN_UNDEF` and its
/// binding is not `STB_LOCAL`. The module exports glibc's eleven functions of the `passwd`, `group` and
/// `initgroups` databases and the place of the socket's path, and nothing else.
#[test]
fn the_exports_are_the_functions_that_glibc_calls() {
    let file = fs::read(built(LIBRARY)).unwrap();
    let sections = sections(&file);
    let symbols = sections
        .iter()
        .find(|section| section.kind == SHT_DYNSYM)
        .unwrap();
    let mut exported: Vec<&str> = symbols
        .bytes
        .chunks_exact(symbols.entry)
        // st_shndx, and the binding in the upper half of st_info.
        .filter(|symbol| number(symbol, 6, 2) != SHN_UNDEF && symbol[4] >> 4 != STB_LOCAL)
        // st_name.
        .map(|symbol| text(sections[symbols.link].bytes, number(symbol, 0, 4)))
        .collect();
    exported.sort();
    assert_eq!(
        exported,
        [
            "_nss_truenas_dsd_endgrent",
            "_nss_truenas_dsd_endpwent",
            "_nss_truenas_dsd_getgrent_r",
            "_nss_truenas_dsd_getgrgid_r",
            "_nss_truenas_dsd_getgrnam_r",
            "_nss_truenas_dsd_getpwent_r",
            "_nss_truenas_dsd_getpwnam_r",
            "_nss_truenas_dsd_getpwuid_r",
            "_nss_truenas_dsd_initgroups_dyn",
            "_nss_truenas_dsd_setgrent",
            "_nss_truenas_dsd_setpwent",
            "truenas_dsd_nss_socket",
        ]
    );
}
