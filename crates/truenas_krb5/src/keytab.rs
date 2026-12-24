// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::context::{Context, cstring};
use crate::error::{ErrCode, Error, Result};
use crate::ffi;
use crate::principal::{Principal, RawPrincipal, read_principal};
use crate::types::{EncType, KeyInfo, widen_timestamp};
use std::fs::File;
use std::io::Write;
use std::mem::ManuallyDrop;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::FileExt;

/// One entry read from a key table.
#[derive(Clone, Debug)]
pub struct KeytabEntry {
    /// The principal the key belongs to.
    pub principal: Principal,
    /// When the entry was written to the table, seconds since the epoch.
    pub timestamp: i64,
    /// Key version number.
    pub vno: u32,
    /// The key itself.
    pub key: KeyInfo,
}

/// The key material for [`Keytab::add_entry`].
#[derive(Clone, Copy)]
pub enum KeySpec<'a> {
    /// Derive the key from a password with the enctype's string-to-key and the
    /// default salt of the entry's principal, as a KDC derives it from the same
    /// password.
    Password(&'a str),
    /// Derive the key from a password with an explicit salt, as
    /// [`string_to_key`] does. This is for a principal whose KDC does not
    /// salt its keys with the principal's name, such as an Active Directory
    /// computer account.
    Salted {
        /// The password that the key is derived from.
        password: &'a str,
        /// The salt, in place of the principal's default salt.
        salt: &'a [u8],
        /// The iteration count, or `None` for the enctype's default.
        iterations: Option<u32>,
    },
    /// Store these bytes as the key, verbatim. The length must fit the
    /// enctype.
    Key(&'a [u8]),
}

impl std::fmt::Debug for KeySpec<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeySpec::Password(_) => f.write_str("KeySpec::Password(<redacted>)"),
            KeySpec::Salted { salt, iterations, .. } => f
                .debug_struct("KeySpec::Salted")
                .field("password", &"<redacted>")
                .field("salt", &String::from_utf8_lossy(salt))
                .field("iterations", iterations)
                .finish(),
            KeySpec::Key(k) => write!(f, "KeySpec::Key(<{} bytes>)", k.len()),
        }
    }
}

/// A key table handle. Owns its library context, so it is `Send` but not
/// `Sync`.
pub struct Keytab {
    ctx: Context,
    handle: ffi::krb5_keytab,
    mem: Option<Memfd>,
}

// SAFETY: the context and the handle move together and are only used from the
// thread that holds the `Keytab`. The raw pointer fields already deny `Sync`.
unsafe impl Send for Keytab {}

impl Keytab {
    /// Resolve a key table by name, e.g. `FILE:/etc/krb5.keytab` (a bare
    /// path means `FILE`). A `MEMORY` table is refused as
    /// `KRB5_KT_UNKNOWN_TYPE`, since the library frees an entry that a
    /// removal takes while an iteration stands on it.
    pub fn open(name: &str) -> Result<Keytab> {
        let ctx = Context::new()?;
        let cname = cstring(name, "keytab name")?;
        let mut handle: ffi::krb5_keytab = std::ptr::null_mut();
        // SAFETY: valid context, NUL-terminated name, out-parameter.
        let code = unsafe { ffi::krb5_kt_resolve(ctx.raw(), cname.as_ptr(), &mut handle) };
        ctx.check(code)?;
        Keytab {
            ctx,
            handle,
            mem: None,
        }
        .not_in_memory()
    }

    /// Resolve the host default key table (`default_keytab_name` in
    /// `krb5.conf`, normally `FILE:/etc/krb5.keytab`). A `MEMORY` table is
    /// refused as [`open`](Self::open) refuses it.
    pub fn system_default() -> Result<Keytab> {
        let ctx = Context::new()?;
        let mut handle: ffi::krb5_keytab = std::ptr::null_mut();
        // SAFETY: valid context and out-parameter.
        let code = unsafe { ffi::krb5_kt_default(ctx.raw(), &mut handle) };
        ctx.check(code)?;
        Keytab {
            ctx,
            handle,
            mem: None,
        }
        .not_in_memory()
    }

    fn not_in_memory(self) -> Result<Keytab> {
        if self.kt_type() == "MEMORY" {
            return Err(Error::new(
                ErrCode::KRB5_KT_UNKNOWN_TYPE as i32,
                "a MEMORY key table, whose entries a removal frees under an open iteration".into(),
            ));
        }
        Ok(self)
    }

    /// Load key-table bytes without touching the filesystem: the bytes back
    /// an anonymous `memfd`, resolved as a `FILE` key table through
    /// `/proc/self/fd`. Empty input is an empty table. The table's
    /// [`name`](Self::name) names the descriptor that this `Keytab` holds,
    /// so it is valid only while the `Keytab` lives. The table is zeroed
    /// before the descriptor closes.
    pub fn from_bytes(data: &[u8]) -> Result<Keytab> {
        let ctx = Context::new()?;
        let (mut file, fd) = memfd()?;
        if data.is_empty() {
            file.write_all(EMPTY_KEYTAB).map_err(io_error)?;
        } else {
            file.write_all(data).map_err(io_error)?;
        }
        let handle = resolve_fd(&ctx, &fd)?;
        Ok(Keytab {
            ctx,
            handle,
            mem: Some(fd),
        })
    }

    /// The name the library reports for this table.
    pub fn name(&self) -> Result<String> {
        let mut buf = [0i8; 1104];
        // SAFETY: the handle is live on its own context, and the library
        // NUL-terminates within the buffer length that is passed.
        let code = unsafe {
            ffi::krb5_kt_get_name(
                self.ctx.raw(),
                self.handle,
                buf.as_mut_ptr().cast(),
                buf.len() as std::os::raw::c_uint,
            )
        };
        self.ctx.check(code)?;
        // SAFETY: NUL-terminated by the successful call above.
        let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr().cast()) };
        Ok(name.to_string_lossy().into_owned())
    }

    /// The key-table type, e.g. `"FILE"`.
    pub fn kt_type(&self) -> String {
        // SAFETY: the handle is live, and the returned string is a static that
        // the library owns, copied before the borrow ends.
        unsafe {
            let ptr = ffi::krb5_kt_get_type(self.ctx.raw(), self.handle);
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }

    /// Iterate the entries. Each item is one entry or the error that the entry
    /// produced. A cursor fault ends the iteration.
    ///
    /// While the iteration lives, the library holds a shared lock on a
    /// `FILE` table. A write to it through another handle waits until the
    /// iteration ends, so one made on the iterating thread never returns.
    pub fn entries(&self) -> Result<Entries<'_>> {
        let mut cursor: ffi::krb5_kt_cursor = std::ptr::null_mut();
        // SAFETY: the handle and the cursor are valid, and `Entries::drop`
        // pairs a successful start with `krb5_kt_end_seq_get`.
        let code = unsafe { ffi::krb5_kt_start_seq_get(self.ctx.raw(), self.handle, &mut cursor) };
        self.ctx.check(code)?;
        Ok(Entries {
            kt: self,
            cursor,
            done: false,
        })
    }

    /// Write the key of each of `principals` for each of `enctypes` at the
    /// key version `kvno`, keep their entries of the version before it, and
    /// remove their older ones. Entries of `kvno` that were there are
    /// replaced. A principal matches an entry by its realm and components,
    /// whatever name type the entry was written with, and the entries of other
    /// principals stay, a principal that is not UTF-8 among them. A table that
    /// does not exist yet is made. Every key is derived before any entry is
    /// removed, so a key that the library refuses to derive leaves the table
    /// as it was.
    pub fn rotate(
        &self,
        principals: &[&str],
        enctypes: &[EncType],
        kvno: u32,
        key: KeySpec<'_>,
    ) -> Result<()> {
        let targets = principals
            .iter()
            .map(|name| RawPrincipal::parse(&self.ctx, name))
            .collect::<Result<Vec<_>>>()?;
        let keys = targets
            .iter()
            .map(|target| {
                enctypes
                    .iter()
                    .map(|enctype| self.entry_key(target, *enctype, key))
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let stale = self.stale_versions(&targets, kvno.checked_sub(1))?;
        for (name, versions) in principals.iter().zip(stale) {
            for vno in versions {
                self.remove_entry(name, None, Some(vno))?;
            }
        }
        for (target, keys) in targets.iter().zip(&keys) {
            for key in keys {
                self.add_key(target, kvno, key)?;
            }
        }
        Ok(())
    }

    fn stale_versions(&self, targets: &[RawPrincipal], previous: Option<u32>) -> Result<Vec<Vec<u32>>> {
        let mut stale = vec![Vec::new(); targets.len()];
        let mut entries = match self.entries() {
            Ok(entries) => entries,
            Err(err) if err.code() == libc::ENOENT => return Ok(stale),
            Err(err) => return Err(err),
        };
        while let Some(found) = entries.next_raw()? {
            for (target, versions) in targets.iter().zip(&mut stale) {
                // SAFETY: both principals are live for this call.
                let same = unsafe {
                    ffi::krb5_principal_compare(self.ctx.raw(), found.entry.principal, target.raw())
                } != 0;
                let vno = found.entry.vno;
                if same && Some(vno) != previous && !versions.contains(&vno) {
                    versions.push(vno);
                }
            }
        }
        Ok(stale)
    }

    /// Add an entry for `principal` (parsed with the library's quoting
    /// rules), with the given enctype and key version.
    pub fn add_entry(&self, principal: &str, enctype: EncType, vno: u32, key: KeySpec<'_>) -> Result<()> {
        let target = RawPrincipal::parse(&self.ctx, principal)?;
        let key = self.entry_key(&target, enctype, key)?;
        self.add_key(&target, vno, &key)
    }

    fn entry_key<'a>(
        &'a self,
        target: &RawPrincipal,
        enctype: EncType,
        key: KeySpec<'a>,
    ) -> Result<EntryKey<'a>> {
        let (block, derived) = match key {
            KeySpec::Key(bytes) => {
                let block = ffi::krb5_keyblock {
                    magic: 0,
                    enctype: enctype.raw(),
                    length: c_uint_len(bytes.len(), "key")?,
                    contents: bytes.as_ptr().cast_mut(),
                };
                (block, false)
            }
            KeySpec::Password(password) => {
                let salt = PrincipalSalt::derive(&self.ctx, target)?;
                (derive(&self.ctx, enctype, password, salt.data(), None)?, true)
            }
            KeySpec::Salted {
                password,
                salt,
                iterations,
            } => {
                let salt = data(salt, "salt")?;
                (derive(&self.ctx, enctype, password, &salt, iterations)?, true)
            }
        };
        Ok(EntryKey {
            ctx: &self.ctx,
            block,
            derived,
        })
    }

    fn add_key(&self, target: &RawPrincipal, vno: u32, key: &EntryKey<'_>) -> Result<()> {
        let mut entry = ffi::krb5_keytab_entry {
            magic: 0,
            principal: target.raw(),
            timestamp: 0,
            vno,
            key: ffi::krb5_keyblock {
                magic: 0,
                enctype: key.block.enctype,
                length: key.block.length,
                contents: key.block.contents,
            },
        };
        // SAFETY: the handle is live, and the entry borrows the parsed
        // principal and the key only for this call because the library
        // copies what it stores.
        let code = unsafe { ffi::krb5_kt_add_entry(self.ctx.raw(), self.handle, &mut entry) };
        self.ctx.check(code)
    }

    /// Remove every entry for `principal` that also matches the enctype
    /// and key-version filters when given. Returns how many were removed.
    ///
    /// Removal is not atomic: an error part-way leaves earlier matches
    /// already removed.
    pub fn remove_entry(&self, principal: &str, enctype: Option<EncType>, vno: Option<u32>) -> Result<usize> {
        let target = RawPrincipal::parse(&self.ctx, principal)?;

        struct Match {
            timestamp: ffi::krb5_timestamp,
            vno: u32,
            key: KeyInfo,
        }
        let mut matches = Vec::new();
        {
            let mut entries = self.entries()?;
            while let Some(found) = entries.next_raw()? {
                let RawEntry { entry, .. } = &found;
                // SAFETY: both principals are live for this call.
                let same =
                    unsafe { ffi::krb5_principal_compare(self.ctx.raw(), entry.principal, target.raw()) }
                        != 0;
                let want = same
                    && enctype.is_none_or(|e| e.raw() == entry.key.enctype)
                    && vno.is_none_or(|v| v == entry.vno);
                if want {
                    matches.push(Match {
                        timestamp: entry.timestamp,
                        vno: entry.vno,
                        key: KeyInfo {
                            enctype: entry.key.enctype,
                            contents: found.key_bytes().to_vec(),
                        },
                    });
                }
            }
        }

        for m in &matches {
            let mut entry = ffi::krb5_keytab_entry {
                magic: 0,
                principal: target.raw(),
                timestamp: m.timestamp,
                vno: m.vno,
                key: ffi::krb5_keyblock {
                    magic: 0,
                    enctype: m.key.enctype,
                    length: m.key.contents.len() as std::os::raw::c_uint,
                    contents: m.key.contents.as_ptr().cast_mut(),
                },
            };
            // SAFETY: the handle is live, and the entry borrows only this
            // call's buffers and names an entry that the snapshot saw.
            let code = unsafe { ffi::krb5_kt_remove_entry(self.ctx.raw(), self.handle, &mut entry) };
            self.ctx.check(code)?;
        }
        Ok(matches.len())
    }

    /// Serialize: write every entry into a fresh `FILE` key table backed by
    /// an anonymous `memfd` and return the file's bytes, which are the
    /// caller's to burn. The `memfd` is zeroed before it closes. Timestamps are
    /// the write's, not the source entries' (see the module docs).
    pub fn as_bytes(&self) -> Result<Vec<u8>> {
        let (mut file, fd) = memfd()?;
        file.write_all(EMPTY_KEYTAB).map_err(io_error)?;
        let out = resolve_fd(&self.ctx, &fd)?;
        let out = KeytabGuard {
            ctx: &self.ctx,
            handle: out,
        };

        let mut entries = self.entries()?;
        while let Some(mut found) = entries.next_raw()? {
            // SAFETY: the output handle is live, and `krb5_kt_next_entry`
            // filled the entry, which `RawEntry`'s drop frees after the add
            // copies it.
            let code = unsafe { ffi::krb5_kt_add_entry(self.ctx.raw(), out.handle, &mut found.entry) };
            self.ctx.check(code)?;
        }
        drop(entries);
        drop(out);

        let len = file.metadata().map_err(io_error)?.len() as usize;
        let mut bytes = vec![0u8; len];
        file.read_exact_at(&mut bytes, 0).map_err(io_error)?;
        Ok(bytes)
    }
}

impl Drop for Keytab {
    fn drop(&mut self) {
        // SAFETY: handle from resolve/default on `self.ctx`, closed exactly
        // once, before the context it belongs to.
        unsafe { ffi::krb5_kt_close(self.ctx.raw(), self.handle) };
    }
}

impl std::fmt::Debug for Keytab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keytab")
            .field("type", &self.kt_type())
            .field("in_memory", &self.mem.is_some())
            .finish_non_exhaustive()
    }
}

struct KeytabGuard<'a> {
    ctx: &'a Context,
    handle: ffi::krb5_keytab,
}

impl Drop for KeytabGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: handle resolved on `ctx`, closed exactly once.
        unsafe { ffi::krb5_kt_close(self.ctx.raw(), self.handle) };
    }
}

struct EntryKey<'a> {
    ctx: &'a Context,
    block: ffi::krb5_keyblock,
    derived: bool,
}

impl Drop for EntryKey<'_> {
    fn drop(&mut self) {
        if self.derived {
            // SAFETY: the keyblock came from a successful string-to-key on
            // this context and is freed once.
            unsafe { ffi::krb5_free_keyblock_contents(self.ctx.raw(), &mut self.block) };
        }
    }
}

struct RawEntry<'kt> {
    ctx: &'kt Context,
    entry: ffi::krb5_keytab_entry,
}

impl RawEntry<'_> {
    fn key_bytes(&self) -> &[u8] {
        if self.entry.key.length == 0 {
            return &[];
        }
        // SAFETY: the library filled this keyblock, whose contents and length
        // describe its allocation, borrowed no longer than `self`.
        unsafe { std::slice::from_raw_parts(self.entry.key.contents, self.entry.key.length as usize) }
    }
}

impl Drop for RawEntry<'_> {
    fn drop(&mut self) {
        // SAFETY: filled by `krb5_kt_next_entry`, freed exactly once with
        // the paired free.
        unsafe { ffi::krb5_free_keytab_entry_contents(self.ctx.raw(), &mut self.entry) };
    }
}

/// Iterator over a key table's entries.
#[derive(Debug)]
pub struct Entries<'kt> {
    kt: &'kt Keytab,
    cursor: ffi::krb5_kt_cursor,
    done: bool,
}

impl<'kt> Entries<'kt> {
    fn next_raw(&mut self) -> Result<Option<RawEntry<'kt>>> {
        if self.done {
            return Ok(None);
        }
        let mut entry = std::mem::MaybeUninit::<ffi::krb5_keytab_entry>::zeroed();
        // SAFETY: the handle and the cursor are live. A return of 0 fills the
        // entry, which is then owed a free, and `KRB5_KT_END` writes nothing.
        let code = unsafe {
            ffi::krb5_kt_next_entry(
                self.kt.ctx.raw(),
                self.kt.handle,
                entry.as_mut_ptr(),
                &mut self.cursor,
            )
        };
        match code {
            0 => Ok(Some(RawEntry {
                ctx: &self.kt.ctx,
                // SAFETY: the successful call filled it.
                entry: unsafe { entry.assume_init() },
            })),
            ffi::KRB5_KT_END => {
                self.done = true;
                Ok(None)
            }
            _ => {
                self.done = true;
                Err(self.kt.ctx.error(code))
            }
        }
    }
}

impl Iterator for Entries<'_> {
    type Item = Result<KeytabEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = match self.next_raw() {
            Ok(Some(raw)) => raw,
            Ok(None) => return None,
            Err(err) => return Some(Err(err)),
        };
        // SAFETY: the entry's principal is live until `raw` drops.
        let principal = match unsafe { read_principal(raw.entry.principal) } {
            Ok(principal) => principal,
            Err(err) => return Some(Err(err)),
        };
        Some(Ok(KeytabEntry {
            principal,
            timestamp: widen_timestamp(raw.entry.timestamp),
            vno: raw.entry.vno,
            key: KeyInfo {
                enctype: raw.entry.key.enctype,
                contents: raw.key_bytes().to_vec(),
            },
        }))
    }
}

impl Drop for Entries<'_> {
    fn drop(&mut self) {
        // SAFETY: cursor from a successful start on this handle, released
        // exactly once.
        unsafe { ffi::krb5_kt_end_seq_get(self.kt.ctx.raw(), self.kt.handle, &mut self.cursor) };
    }
}

/// Derive the key for `enctype` from `password` and `salt` with the
/// enctype's string-to-key function from RFC 3961 §3. `iterations` is sent
/// as the four-byte big-endian parameter of RFC 3962 §4 and RFC 8009 §4,
/// and `None` uses the enctype's default.
///
/// libkrb5 refuses a count below the enctype's default, which is 4096 for
/// the AES-SHA1 enctypes and 32768 for AES-SHA2, with
/// `KRB5_ERR_BAD_S2K_PARAMS`. It also refuses any count for an enctype that
/// takes none, such as RC4. RC4 ignores the salt.
pub fn string_to_key(
    enctype: EncType,
    password: &str,
    salt: &[u8],
    iterations: Option<u32>,
) -> Result<KeyInfo> {
    let ctx = Context::new()?;
    let salt = data(salt, "salt")?;
    let mut key = derive(&ctx, enctype, password, &salt, iterations)?;
    let contents = match key.contents.is_null() {
        true => Vec::new(),
        // SAFETY: A successful string-to-key filled the keyblock with
        // `length` bytes of contents.
        false => unsafe { std::slice::from_raw_parts(key.contents, key.length as usize) }.to_vec(),
    };
    // SAFETY: The library allocated the keyblock, and it is freed only here
    // after its bytes are copied.
    unsafe { ffi::krb5_free_keyblock_contents(ctx.raw(), &mut key) };
    Ok(KeyInfo {
        enctype: enctype.raw(),
        contents,
    })
}

fn data(bytes: &[u8], what: &str) -> Result<ffi::krb5_data> {
    Ok(ffi::krb5_data {
        magic: 0,
        length: c_uint_len(bytes.len(), what)?,
        data: bytes.as_ptr().cast_mut().cast(),
    })
}

fn derive(
    ctx: &Context,
    enctype: EncType,
    password: &str,
    salt: *const ffi::krb5_data,
    iterations: Option<u32>,
) -> Result<ffi::krb5_keyblock> {
    let string = data(password.as_bytes(), "password")?;
    let count = iterations.map(u32::to_be_bytes);
    let params = count
        .as_ref()
        .map(|count| data(count, "iterations"))
        .transpose()?;
    let mut key = ffi::krb5_keyblock {
        magic: 0,
        enctype: enctype.raw(),
        length: 0,
        contents: std::ptr::null_mut(),
    };
    // SAFETY: The context is valid and every `krb5_data` points at a live
    // buffer that the library only reads.
    let code = unsafe {
        ffi::krb5_c_string_to_key_with_params(
            ctx.raw(),
            enctype.raw(),
            &string,
            salt,
            params.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
            &mut key,
        )
    };
    ctx.check(code)?;
    Ok(key)
}

struct PrincipalSalt<'a> {
    ctx: &'a Context,
    data: ffi::krb5_data,
}

impl<'a> PrincipalSalt<'a> {
    fn derive(ctx: &'a Context, principal: &RawPrincipal) -> Result<PrincipalSalt<'a>> {
        let mut data = ffi::krb5_data {
            magic: 0,
            length: 0,
            data: std::ptr::null_mut(),
        };
        // SAFETY: the principal is live, and the drop gives the out data its
        // `krb5_free_data_contents`.
        let code = unsafe { ffi::krb5_principal2salt(ctx.raw(), principal.raw(), &mut data) };
        ctx.check(code)?;
        Ok(PrincipalSalt { ctx, data })
    }

    fn data(&self) -> *const ffi::krb5_data {
        &self.data
    }
}

impl Drop for PrincipalSalt<'_> {
    fn drop(&mut self) {
        // SAFETY: filled by `krb5_principal2salt`, freed exactly once.
        unsafe { ffi::krb5_free_data_contents(self.ctx.raw(), &mut self.data) };
    }
}

const EMPTY_KEYTAB: &[u8] = &[0x05, 0x02];

fn memfd() -> Result<(File, Memfd)> {
    // SAFETY: `memfd_create` gets a static NUL-terminated name, and the
    // returned descriptor is owned exactly once.
    let fd = unsafe { libc::memfd_create(c"truenas_krb5.keytab".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(io_error(err));
    }
    // SAFETY: `fd` is a fresh descriptor this process owns.
    let owned = Memfd(unsafe { OwnedFd::from_raw_fd(fd) });
    let file = owned.0.try_clone().map(File::from).map_err(io_error)?;
    Ok((file, owned))
}

struct Memfd(OwnedFd);

impl Drop for Memfd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is this value's and stays open, since the file that borrows it is never
        // dropped and so never closes it.
        let file = ManuallyDrop::new(unsafe { File::from_raw_fd(self.0.as_raw_fd()) });
        let Ok(len) = file.metadata().map(|meta| meta.len()) else {
            return;
        };
        let zeros = [0u8; 4096];
        let mut at = 0;
        while at < len {
            let chunk = usize::try_from(len - at).map_or(zeros.len(), |left| left.min(zeros.len()));
            if file.write_all_at(&zeros[..chunk], at).is_err() {
                return;
            }
            at += chunk as u64;
        }
    }
}

fn resolve_fd(ctx: &Context, fd: &Memfd) -> Result<ffi::krb5_keytab> {
    let name = format!("FILE:/proc/self/fd/{}", fd.0.as_raw_fd());
    let cname = cstring(&name, "keytab name")?;
    let mut handle: ffi::krb5_keytab = std::ptr::null_mut();
    // SAFETY: valid context, NUL-terminated name, out-parameter.
    let code = unsafe { ffi::krb5_kt_resolve(ctx.raw(), cname.as_ptr(), &mut handle) };
    ctx.check(code)?;
    Ok(handle)
}

fn io_error(err: std::io::Error) -> Error {
    Error::new(err.raw_os_error().unwrap_or(libc::EIO), err.to_string().into())
}

fn c_uint_len(len: usize, what: &str) -> Result<std::os::raw::c_uint> {
    std::os::raw::c_uint::try_from(len)
        .map_err(|_| Error::new(libc::EINVAL, format!("{what} is too large").into()))
}
