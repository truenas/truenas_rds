// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::context::{Context, cstring};
use crate::error::Result;
use crate::ffi;
use crate::principal::{Principal, RawPrincipal, read_principal};
use crate::types::{Address, AuthData, KeyInfo, TicketFlags, TicketTimes, widen_timestamp};

/// One credential read from a cache.
#[derive(Clone, Debug)]
pub struct Credential {
    /// The client the credential was issued to.
    pub client: Principal,
    /// The service it is for (`krbtgt/REALM@REALM` for a TGT).
    pub server: Principal,
    /// Lifetime info.
    pub times: TicketTimes,
    /// The session key.
    pub keyblock: KeyInfo,
    /// True when the ticket is encrypted in another ticket's session key.
    pub is_skey: bool,
    /// Flags in the ticket.
    pub ticket_flags: TicketFlags,
    /// The addresses that the ticket is bound to. A ticket without addresses
    /// has none.
    pub addresses: Vec<Address>,
    /// Authorization data carried in the ticket.
    pub authdata: Vec<AuthData>,
}

/// A credential cache handle. Owns its library context, so it is `Send`
/// but not `Sync`.
pub struct Ccache {
    ctx: Context,
    handle: ffi::krb5_ccache,
}

// SAFETY: the context and the handle move together and are only used from the
// thread that holds the `Ccache`. The raw pointer fields already deny `Sync`.
unsafe impl Send for Ccache {}

impl Ccache {
    pub(crate) fn from_parts(ctx: Context, handle: ffi::krb5_ccache) -> Ccache {
        Ccache { ctx, handle }
    }

    pub(crate) fn context(&self) -> &Context {
        &self.ctx
    }

    pub(crate) fn raw(&self) -> ffi::krb5_ccache {
        self.handle
    }

    /// Resolve a cache by name, e.g. `FILE:/tmp/krb5cc_0` or
    /// `KEYRING:persistent:0`.
    pub fn open(name: &str) -> Result<Ccache> {
        Ccache::resolve(Context::new()?, Some(name))
    }

    /// Resolve the default cache (`KRB5CCNAME`, or the host default).
    pub fn system_default() -> Result<Ccache> {
        Ccache::resolve(Context::new()?, None)
    }

    fn resolve(ctx: Context, name: Option<&str>) -> Result<Ccache> {
        let mut handle: ffi::krb5_ccache = std::ptr::null_mut();
        let code = match name {
            Some(name) => {
                let cname = cstring(name, "ccache name")?;
                // SAFETY: valid context, NUL-terminated name, out-parameter.
                unsafe { ffi::krb5_cc_resolve(ctx.raw(), cname.as_ptr(), &mut handle) }
            }
            // SAFETY: valid context and out-parameter.
            None => unsafe { ffi::krb5_cc_default(ctx.raw(), &mut handle) },
        };
        ctx.check(code)?;
        Ok(Ccache { ctx, handle })
    }

    /// The cache name, without its type prefix.
    pub fn name(&self) -> String {
        // SAFETY: the handle is live, and the returned string, which the handle
        // owns, is copied before the borrow ends.
        unsafe {
            let ptr = ffi::krb5_cc_get_name(self.ctx.raw(), self.handle);
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }

    /// The cache type, e.g. `"FILE"`.
    pub fn cc_type(&self) -> String {
        // SAFETY: as for `name`.
        unsafe {
            let ptr = ffi::krb5_cc_get_type(self.ctx.raw(), self.handle);
            std::ffi::CStr::from_ptr(ptr).to_string_lossy().into_owned()
        }
    }

    /// The cache's default principal, which is the client its credentials
    /// were acquired for. This fails on a cache that does not exist yet.
    pub fn principal(&self) -> Result<Principal> {
        RawPrincipal::of_cache(&self.ctx, self.handle)?.to_owned(&self.ctx)
    }

    /// Iterate the credentials. Fails up front on a cache that does not
    /// exist yet.
    pub fn credentials(&self) -> Result<Credentials<'_>> {
        let mut cursor: ffi::krb5_cc_cursor = std::ptr::null_mut();
        // SAFETY: the handle and the cursor are valid, and `Credentials::drop`
        // pairs a successful start with `krb5_cc_end_seq_get`.
        let code = unsafe { ffi::krb5_cc_start_seq_get(self.ctx.raw(), self.handle, &mut cursor) };
        self.ctx.check(code)?;
        Ok(Credentials {
            cc: self,
            cursor,
            done: false,
        })
    }

    /// Ask the KDC for a ticket to this cache's own principal in the name
    /// of `user`: the S4U2Self exchange. The cache must hold a
    /// ticket-granting ticket of a service principal.
    ///
    /// A KDC decides this as it would the user's own request for a
    /// ticket, short of asking for a password, so it refuses for an
    /// account it would refuse: one it does not know, one that has
    /// expired, one it issues no tickets to. The refusal is the KDC's
    /// code, as [`Error::kind`](crate::Error::kind).
    ///
    /// The ticket is returned and not stored, so every call asks the KDC
    /// unless the cache already holds such a ticket from elsewhere.
    pub fn s4u2self(&self, user: &str) -> Result<Credential> {
        self.s4u2self_as(user, false)
    }

    /// [`Ccache::s4u2self`] for `user` as an enterprise name of RFC 6806 §5, as
    /// [`Principal::parse_enterprise`](crate::Principal::parse_enterprise) parses it, such as a user
    /// principal name. The library finds the user's realm with requests for initial tickets, [MS-SFU]
    /// 3.1.5.1.1.2, and the ticket names the user as asked, 3.2.5.1.2.
    pub fn s4u2self_enterprise(&self, user: &str) -> Result<Credential> {
        self.s4u2self_as(user, true)
    }

    fn s4u2self_as(&self, user: &str, enterprise: bool) -> Result<Credential> {
        let user = RawPrincipal::parse_as(&self.ctx, user, enterprise)?;
        let service = RawPrincipal::of_cache(&self.ctx, self.handle)?;

        // SAFETY: all-zero is a valid `krb5_creds`: null pointers, zero
        // lengths.
        let mut request: ffi::krb5_creds = unsafe { std::mem::zeroed() };
        request.client = user.raw();
        request.server = service.raw();
        let mut granted: *mut ffi::krb5_creds = std::ptr::null_mut();
        // SAFETY: the cache and both principals are live on this context and
        // only read. No certificate is passed, and `granted` is an
        // out-parameter that only a success writes.
        let code = unsafe {
            ffi::krb5_get_credentials_for_user(
                self.ctx.raw(),
                ffi::KRB5_GC_NO_STORE,
                self.handle,
                &mut request,
                std::ptr::null_mut(),
                &mut granted,
            )
        };
        self.ctx.check(code)?;
        // SAFETY: success filled `granted`, which is read before it is
        // freed.
        let credential = convert(unsafe { &*granted });
        // SAFETY: `granted` came from the library and is freed exactly
        // once, after the read above.
        unsafe { ffi::krb5_free_creds(self.ctx.raw(), granted) };
        credential
    }

    /// Renew the cache's ticket-granting ticket, RFC 4120 §3.3.3 (`kinit
    /// -R`), and put the renewed ticket in the cache in place of every ticket
    /// that it held, keeping its configuration entries. The new contents are
    /// written apart and moved over the cache whole, so a renewal that fails
    /// leaves the cache as it was. The KDC refuses a ticket that is not
    /// renewable or whose renewable lifetime has passed.
    pub fn renew(&self) -> Result<()> {
        let client = RawPrincipal::of_cache(&self.ctx, self.handle)?;
        // SAFETY: all-zero is a valid `krb5_creds`, which the call fills.
        let mut renewed: ffi::krb5_creds = unsafe { std::mem::zeroed() };
        // SAFETY: the cache and the principal are live on this context, and a
        // null service is the ticket-granting service of the client's realm.
        let code = unsafe {
            ffi::krb5_get_renewed_creds(
                self.ctx.raw(),
                &mut renewed,
                client.raw(),
                self.handle,
                std::ptr::null(),
            )
        };
        self.ctx.check(code)?;
        let replaced = self.replace(client.raw(), &mut renewed);
        // SAFETY: the renewal filled these contents, which the staging
        // cache has copied, so they are freed exactly once.
        unsafe { ffi::krb5_free_cred_contents(self.ctx.raw(), &mut renewed) };
        replaced
    }

    fn replace(&self, client: ffi::krb5_principal, renewed: &mut ffi::krb5_creds) -> Result<()> {
        let mut handle: ffi::krb5_ccache = std::ptr::null_mut();
        // SAFETY: the context is live, the type is NUL-terminated, a null hint
        // asks for a fresh name, and `handle` is an out-parameter.
        let code = unsafe {
            ffi::krb5_cc_new_unique(self.ctx.raw(), c"MEMORY".as_ptr(), std::ptr::null(), &mut handle)
        };
        self.ctx.check(code)?;
        let mut staging = Staging {
            ctx: &self.ctx,
            handle,
        };
        // SAFETY: the staging cache and the principal are live on this
        // context, and the call copies the principal.
        let code = unsafe { ffi::krb5_cc_initialize(self.ctx.raw(), staging.handle, client) };
        self.ctx.check(code)?;
        self.copy_config(staging.handle)?;
        // SAFETY: the staging cache is live, and the call copies the renewed
        // credentials, which the caller frees.
        let code = unsafe { ffi::krb5_cc_store_cred(self.ctx.raw(), staging.handle, renewed) };
        self.ctx.check(code)?;
        // SAFETY: both caches are live on this context. A success has
        // destroyed the staging cache, and a failure comes before that, since
        // destroying a memory cache cannot fail, so the guard destroys it.
        let code = unsafe { ffi::krb5_cc_move(self.ctx.raw(), staging.handle, self.handle) };
        if code == 0 {
            staging.handle = std::ptr::null_mut();
        }
        self.ctx.check(code)
    }

    fn copy_config(&self, to: ffi::krb5_ccache) -> Result<()> {
        let mut cursor: ffi::krb5_cc_cursor = std::ptr::null_mut();
        // SAFETY: the handle and the cursor are valid, and the success is
        // paired with `krb5_cc_end_seq_get` below.
        let code = unsafe { ffi::krb5_cc_start_seq_get(self.ctx.raw(), self.handle, &mut cursor) };
        self.ctx.check(code)?;
        let copied = loop {
            let mut creds = std::mem::MaybeUninit::<ffi::krb5_creds>::zeroed();
            // SAFETY: the handle and the cursor are live. A return of 0 fills
            // the credentials, which are then owed a `krb5_free_cred_contents`,
            // and any other return writes nothing.
            let code = unsafe {
                ffi::krb5_cc_next_cred(self.ctx.raw(), self.handle, &mut cursor, creds.as_mut_ptr())
            };
            if code == ffi::KRB5_CC_END {
                break Ok(());
            }
            if let Err(error) = self.ctx.check(code) {
                break Err(error);
            }
            // SAFETY: the successful call filled it.
            let mut creds = unsafe { creds.assume_init() };
            // SAFETY: both caches are live on this context, `creds.server` is a
            // live principal, and the store copies the credentials.
            let code = unsafe {
                if ffi::krb5_is_config_principal(self.ctx.raw(), creds.server) != 0 {
                    ffi::krb5_cc_store_cred(self.ctx.raw(), to, &mut creds)
                } else {
                    0
                }
            };
            // SAFETY: filled above, freed exactly once.
            unsafe { ffi::krb5_free_cred_contents(self.ctx.raw(), &mut creds) };
            if let Err(error) = self.ctx.check(code) {
                break Err(error);
            }
        };
        // SAFETY: the cursor came from the successful start above and is
        // released exactly once.
        unsafe { ffi::krb5_cc_end_seq_get(self.ctx.raw(), self.handle, &mut cursor) };
        copied
    }

    /// Destroy the cache: remove its backing store and release the handle
    /// (`kdestroy`).
    pub fn destroy(mut self) -> Result<()> {
        // SAFETY: the handle is live, and `krb5_cc_destroy` frees it whatever
        // it returns.
        let code = unsafe { ffi::krb5_cc_destroy(self.ctx.raw(), self.handle) };
        let result = self.ctx.check(code);
        self.handle = std::ptr::null_mut();
        result
    }
}

/// Get a ticket to `service` with the ticket-granting ticket in the cache `ccache`, or in the default one for
/// `None`, from the KDC `kdc`, and store it in the cache, RFC 4120 §3.3. `kdc` names the KDC as
/// [`InitOptions::kdc`](crate::InitOptions::kdc) does, and it takes the place of the KDCs that `krb5.conf`
/// and DNS give for the realm of the cache's principal. A KDC proxy's certificate must chain to the system's
/// certificate authorities. A later request for the service with the cache, such as a GSS-API initiator's,
/// finds the ticket there and asks no KDC. A ticket to the service that the cache holds already is given back
/// without asking the KDC.
pub fn service_ticket_at(ccache: Option<&str>, service: &str, kdc: &str) -> Result<Credential> {
    let realm = Ccache::resolve(Context::new()?, ccache)?.principal()?.realm;
    let cache = Ccache::resolve(Context::with_kdc(&realm, kdc, None)?, ccache)?;
    let ctx = cache.context();
    let server = RawPrincipal::parse(ctx, service)?;
    let client = RawPrincipal::of_cache(ctx, cache.raw())?;
    // SAFETY: all-zero is a valid `krb5_creds`: null pointers, zero
    // lengths.
    let mut request: ffi::krb5_creds = unsafe { std::mem::zeroed() };
    request.client = client.raw();
    request.server = server.raw();
    let mut granted: *mut ffi::krb5_creds = std::ptr::null_mut();
    // SAFETY: the cache and both principals are live on this context and
    // only read, and `granted` is an out-parameter that only a success
    // writes.
    let code = unsafe { ffi::krb5_get_credentials(ctx.raw(), 0, cache.raw(), &mut request, &mut granted) };
    ctx.check(code)?;
    // SAFETY: success filled `granted`, which is read before it is freed.
    let credential = convert(unsafe { &*granted });
    // SAFETY: `granted` came from the library and is freed exactly once,
    // after the read above.
    unsafe { ffi::krb5_free_creds(ctx.raw(), granted) };
    credential
}

struct Staging<'ctx> {
    ctx: &'ctx Context,
    handle: ffi::krb5_ccache,
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        if self.handle.is_null() {
            return;
        }
        // SAFETY: the handle came from `krb5_cc_new_unique` on this context
        // and is destroyed exactly once.
        unsafe { ffi::krb5_cc_destroy(self.ctx.raw(), self.handle) };
    }
}

impl Drop for Ccache {
    fn drop(&mut self) {
        if self.handle.is_null() {
            return;
        }
        // SAFETY: handle from resolve/default on `self.ctx`, closed exactly
        // once, before the context it belongs to.
        unsafe { ffi::krb5_cc_close(self.ctx.raw(), self.handle) };
    }
}

impl std::fmt::Debug for Ccache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ccache")
            .field("type", &self.cc_type())
            .field("name", &self.name())
            .finish()
    }
}

/// Iterator over a cache's credentials.
#[derive(Debug)]
pub struct Credentials<'cc> {
    cc: &'cc Ccache,
    cursor: ffi::krb5_cc_cursor,
    done: bool,
}

impl Iterator for Credentials<'_> {
    type Item = Result<Credential>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done {
                return None;
            }
            let mut creds = std::mem::MaybeUninit::<ffi::krb5_creds>::zeroed();
            // SAFETY: the handle and the cursor are live. A return of 0 fills
            // the credentials, which are then owed a `krb5_free_cred_contents`,
            // and `KRB5_CC_END` writes nothing.
            let code = unsafe {
                ffi::krb5_cc_next_cred(
                    self.cc.ctx.raw(),
                    self.cc.handle,
                    &mut self.cursor,
                    creds.as_mut_ptr(),
                )
            };
            match code {
                0 => {
                    // SAFETY: the successful call filled it.
                    let mut creds = unsafe { creds.assume_init() };
                    // SAFETY: `creds.server` is a live principal for the
                    // duration of this call.
                    let is_config =
                        unsafe { ffi::krb5_is_config_principal(self.cc.ctx.raw(), creds.server) != 0 };
                    let converted = (!is_config).then(|| convert(&creds));
                    // SAFETY: filled above, freed exactly once.
                    unsafe { ffi::krb5_free_cred_contents(self.cc.ctx.raw(), &mut creds) };
                    match converted {
                        Some(converted) => return Some(converted),
                        None => continue,
                    }
                }
                ffi::KRB5_CC_END => {
                    self.done = true;
                    return None;
                }
                _ => {
                    self.done = true;
                    return Some(Err(self.cc.ctx.error(code)));
                }
            }
        }
    }
}

impl Drop for Credentials<'_> {
    fn drop(&mut self) {
        // SAFETY: cursor from a successful start on this handle, released
        // exactly once.
        unsafe { ffi::krb5_cc_end_seq_get(self.cc.ctx.raw(), self.cc.handle, &mut self.cursor) };
    }
}

fn convert(creds: &ffi::krb5_creds) -> Result<Credential> {
    // SAFETY: the library filled `creds`, and every pointer read here is one
    // that it owns, read within the lengths that it states and live until the
    // free after the call.
    unsafe {
        Ok(Credential {
            client: read_principal(creds.client)?,
            server: read_principal(creds.server)?,
            times: TicketTimes {
                authtime: widen_timestamp(creds.times.authtime),
                starttime: widen_timestamp(creds.times.starttime),
                endtime: widen_timestamp(creds.times.endtime),
                renew_till: widen_timestamp(creds.times.renew_till),
            },
            keyblock: KeyInfo {
                enctype: creds.keyblock.enctype,
                contents: bytes(creds.keyblock.contents, creds.keyblock.length),
            },
            is_skey: creds.is_skey != 0,
            ticket_flags: TicketFlags::from_bits_retain(creds.ticket_flags),
            addresses: array(creds.addresses, |a| Address {
                addrtype: a.addrtype,
                contents: bytes(a.contents, a.length),
            }),
            authdata: array(creds.authdata, |a| AuthData {
                ad_type: a.ad_type,
                contents: bytes(a.contents, a.length),
            }),
        })
    }
}

unsafe fn bytes(ptr: *mut u8, length: std::os::raw::c_uint) -> Vec<u8> {
    if ptr.is_null() || length == 0 {
        return Vec::new();
    }
    // SAFETY: each caller passes the pointer and the length of one structure that the library filled, which
    // hold `length` readable bytes.
    unsafe { std::slice::from_raw_parts(ptr, length as usize) }.to_vec()
}

unsafe fn array<T, U>(head: *mut *mut T, mut f: impl FnMut(&T) -> U) -> Vec<U> {
    let mut out = Vec::new();
    if head.is_null() {
        return out;
    }
    let mut cursor = head;
    // SAFETY: the caller guarantees that each slot is readable until the null.
    unsafe {
        while !(*cursor).is_null() {
            out.push(f(&**cursor));
            cursor = cursor.add(1);
        }
    }
    out
}
