// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::context::{Context, cstring};
use crate::error::{Error, Result};
use crate::ffi;
use crate::types::PrincipalType;
use std::ffi::CStr;

/// A parsed principal: realm, components, and the library's name type.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Principal {
    /// The realm, without the `@`.
    pub realm: String,
    /// The name components, unquoted.
    pub components: Vec<String>,
    /// The raw name type. Parsing gives `KRB5_NT_PRINCIPAL`, and an entry read
    /// from a key table or a cache carries whatever was stored.
    pub name_type: i32,
}

impl Principal {
    /// Parse a principal string (`user@REALM`, `svc/host@REALM`, …) with
    /// the library's quoting rules. A name without a realm takes the host
    /// default realm, and fails where none is configured.
    pub fn parse(name: &str) -> Result<Principal> {
        let ctx = Context::new()?;
        let raw = RawPrincipal::parse(&ctx, name)?;
        raw.to_owned(&ctx)
    }

    /// Parse `name` as an enterprise name of RFC 6806 §5, such as a user principal name. Its first `@` is
    /// part of the one component, and the realm is what follows a second `@`, or the host's default realm
    /// where there is none. The name type is `KRB5_NT_ENTERPRISE_PRINCIPAL`.
    pub fn parse_enterprise(name: &str) -> Result<Principal> {
        let ctx = Context::new()?;
        let raw = RawPrincipal::parse_enterprise(&ctx, name)?;
        raw.to_owned(&ctx)
    }

    /// Render the principal back to its string form, with the library's
    /// quoting rules.
    pub fn unparse(&self) -> Result<String> {
        let ctx = Context::new()?;
        let raw = RawPrincipal::build(&ctx, self)?;
        raw.unparse(&ctx)
    }

    /// The typed name type, or `None` when the raw value is not one the
    /// library names.
    pub fn principal_type(&self) -> Option<PrincipalType> {
        PrincipalType::from_raw(self.name_type)
    }
}

pub(crate) struct RawPrincipal {
    raw: ffi::krb5_principal,
    ctx: ffi::krb5_context,
}

impl RawPrincipal {
    pub(crate) fn parse(ctx: &Context, name: &str) -> Result<RawPrincipal> {
        RawPrincipal::parse_with(ctx, name, 0)
    }

    pub(crate) fn parse_enterprise(ctx: &Context, name: &str) -> Result<RawPrincipal> {
        RawPrincipal::parse_with(ctx, name, ffi::KRB5_PRINCIPAL_PARSE_ENTERPRISE)
    }

    pub(crate) fn parse_as(ctx: &Context, name: &str, enterprise: bool) -> Result<RawPrincipal> {
        if enterprise {
            RawPrincipal::parse_enterprise(ctx, name)
        } else {
            RawPrincipal::parse(ctx, name)
        }
    }

    fn parse_with(ctx: &Context, name: &str, flags: std::os::raw::c_int) -> Result<RawPrincipal> {
        let cname = cstring(name, "principal")?;
        let mut raw: ffi::krb5_principal = std::ptr::null_mut();
        // SAFETY: the context and the out-parameter are valid and the name is
        // NUL-terminated, and a failure allocates nothing.
        let code = unsafe { ffi::krb5_parse_name_flags(ctx.raw(), cname.as_ptr(), flags, &mut raw) };
        ctx.check(code)?;
        Ok(RawPrincipal { raw, ctx: ctx.raw() })
    }

    pub(crate) fn of_cache(ctx: &Context, cache: ffi::krb5_ccache) -> Result<RawPrincipal> {
        let mut raw: ffi::krb5_principal = std::ptr::null_mut();
        // SAFETY: the cache is live on the context and `raw` is an out-parameter, and a failure allocates
        // nothing.
        let code = unsafe { ffi::krb5_cc_get_principal(ctx.raw(), cache, &mut raw) };
        ctx.check(code)?;
        Ok(RawPrincipal { raw, ctx: ctx.raw() })
    }

    pub(crate) fn build(ctx: &Context, principal: &Principal) -> Result<RawPrincipal> {
        let mut text = String::new();
        for (i, component) in principal.components.iter().enumerate() {
            if i > 0 {
                text.push('/');
            }
            escape_into(&mut text, component);
        }
        text.push('@');
        escape_into(&mut text, &principal.realm);

        let raw = RawPrincipal::parse(ctx, &text)?;
        // SAFETY: `raw` points at a live principal that this value owns, and
        // the name type is plain data that the parse set.
        unsafe { (*raw.raw).r#type = principal.name_type };
        Ok(raw)
    }

    pub(crate) fn raw(&self) -> ffi::krb5_principal {
        self.raw
    }

    pub(crate) fn to_owned(&self, ctx: &Context) -> Result<Principal> {
        let _ = ctx;
        // SAFETY: `raw` is a live principal for the whole call.
        unsafe { read_principal(self.raw) }
    }

    pub(crate) fn unparse(&self, ctx: &Context) -> Result<String> {
        let mut name: *mut std::os::raw::c_char = std::ptr::null_mut();
        // SAFETY: the principal and the context are live, and the library's out
        // string is copied and then released with the paired free.
        unsafe {
            let code = ffi::krb5_unparse_name(ctx.raw(), self.raw, &mut name);
            ctx.check(code)?;
            let text = CStr::from_ptr(name).to_string_lossy().into_owned();
            ffi::krb5_free_unparsed_name(ctx.raw(), name);
            Ok(text)
        }
    }
}

impl Drop for RawPrincipal {
    fn drop(&mut self) {
        // SAFETY: `raw` is a principal that the library allocated on `ctx`,
        // which the owning wrapper keeps alive for this value's whole life.
        unsafe { ffi::krb5_free_principal(self.ctx, self.raw) };
    }
}

fn escape_into(out: &mut String, component: &str) {
    for ch in component.chars() {
        if matches!(ch, '\\' | '/' | '@') {
            out.push('\\');
        }
        out.push(ch);
    }
}

pub(crate) unsafe fn read_principal(raw: ffi::krb5_principal) -> Result<Principal> {
    if raw.is_null() {
        return Err(Error::new(libc::EINVAL, "null principal".into()));
    }
    // SAFETY: the check above makes the pointer non-null, and the realm and the
    // component array are read within the lengths that the struct states.
    unsafe {
        let p = &*raw;
        let realm = utf8(&p.realm, "realm")?;
        let count = usize::try_from(p.length).unwrap_or(0);
        let mut components = Vec::with_capacity(count);
        for i in 0..count {
            components.push(utf8(&*p.data.add(i), "principal component")?);
        }
        Ok(Principal {
            realm,
            components,
            name_type: p.r#type,
        })
    }
}

unsafe fn utf8(data: &ffi::krb5_data, what: &str) -> Result<String> {
    let bytes = if data.length == 0 {
        &[][..]
    } else {
        // SAFETY: the caller guarantees that the library filled this
        // descriptor.
        unsafe { std::slice::from_raw_parts(data.data.cast::<u8>(), data.length as usize) }
    };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::new(libc::EINVAL, format!("{what} not UTF-8").into()))
}
