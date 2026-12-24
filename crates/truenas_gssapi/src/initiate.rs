// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::accept::{ContextFlags, Step};
use crate::buf::{OwnedBuffer, borrowed, channel_bindings};
use crate::context::Context;
use crate::cred::InitiatorCred;
use crate::error::{Error, Result, RoutineError, check, continues};
use crate::ffi;
use crate::name::Name;
use crate::oid::Oid;

/// The initiating side of one exchange, stepped one token at a time.
///
/// The first step takes an empty token and gives the first token to send
/// the acceptor. Each later step takes the acceptor's reply. Kerberos with
/// mutual authentication completes once it has taken the acceptor's reply,
/// and SPNEGO may take a further leg. The loop is the same either way:
/// send any token a step gives, and stop when a step completes.
///
/// It authenticates with the tickets of the default credential cache unless
/// it is given a credential, and asks for [`Initiator::DEFAULT_FLAGS`]
/// unless it is told otherwise. What the context grants is in
/// [`flags`](Initiator::flags) once a step completes.
pub struct Initiator {
    cred: Option<InitiatorCred>,
    target: Name,
    mech: Oid,
    requested: ContextFlags,
    bindings: Option<Vec<u8>>,
    context: ffi::gss_ctx_id_t,
    established: bool,
    settled: Option<Oid>,
    flags: ContextFlags,
}

// SAFETY: the credential and the name are `Send`, and the context is used
// from one thread at a time, which the raw pointer field guarantees by
// denying `Sync`. The library binds none of them to a thread.
unsafe impl Send for Initiator {}

impl Initiator {
    /// The flags asked for unless [`with_flags`](Initiator::with_flags)
    /// says otherwise: mutual authentication, replay and sequence
    /// detection, confidentiality and integrity.
    pub const DEFAULT_FLAGS: ContextFlags = ContextFlags::MUTUAL
        .union(ContextFlags::REPLAY)
        .union(ContextFlags::SEQUENCE)
        .union(ContextFlags::CONF)
        .union(ContextFlags::INTEG);

    /// Start an initiator toward `target` under `mech`, Kerberos or SPNEGO.
    /// A service on a host is the host based name `service@host`.
    pub fn new(target: Name, mech: &Oid) -> Initiator {
        Initiator {
            cred: None,
            target,
            mech: mech.clone(),
            requested: Initiator::DEFAULT_FLAGS,
            bindings: None,
            context: std::ptr::null_mut(),
            established: false,
            settled: None,
            flags: ContextFlags::empty(),
        }
    }

    /// Authenticate with `cred` rather than the default credential cache.
    pub fn with_credential(mut self, cred: InitiatorCred) -> Initiator {
        self.cred = Some(cred);
        self
    }

    /// Ask for `flags` rather than [`Initiator::DEFAULT_FLAGS`].
    pub fn with_flags(mut self, flags: ContextFlags) -> Initiator {
        self.requested = flags;
        self
    }

    /// Bind the context to a channel whose bindings carry `data` as their
    /// application data and no address, as RFC 5056 binds a context to a
    /// channel such as TLS. An acceptor that holds other bindings refuses
    /// the context with the routine error `BAD_BINDINGS`.
    pub fn with_channel_bindings(mut self, data: &[u8]) -> Initiator {
        self.bindings = Some(data.to_vec());
        self
    }

    /// Give the first token, for an empty `token`, or take the acceptor's
    /// next one. An empty token after the first step and any step once the
    /// context is established are refused with the routine error
    /// `DEFECTIVE_TOKEN`, and the library never sees them.
    pub fn step(&mut self, token: &[u8]) -> Result<Step> {
        let refused = |what: &str| Err(Error::refused(RoutineError::DEFECTIVE_TOKEN, what));
        if self.established {
            return refused("a token once the context is established");
        }
        if token.is_empty() && !self.context.is_null() {
            return refused("an empty token from the acceptor");
        }
        let mut input = borrowed(token);
        let input = if token.is_empty() {
            std::ptr::null_mut()
        } else {
            std::ptr::from_mut(&mut input)
        };
        let mut mech = self.mech.as_desc();
        let mut bindings = self.bindings.as_deref().map(channel_bindings);
        let bindings = bindings.as_mut().map_or(std::ptr::null_mut(), std::ptr::from_mut);
        let cred = self
            .cred
            .as_ref()
            .map_or(std::ptr::null_mut(), InitiatorCred::raw);
        let mut out = OwnedBuffer::empty();
        let mut actual: ffi::gss_OID = std::ptr::null_mut();
        let mut ret_flags: ffi::OM_uint32 = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: the credential is this value's, or null for the default, and
        // the context handle is null on the first call and owned by this value
        // after it. The name, the mechanism's descriptor, the bindings and the
        // input borrow this value's fields and the caller's token for the call.
        // `OwnedBuffer` releases the out token, and `actual` points at a
        // descriptor that the library keeps.
        let major = unsafe {
            ffi::gss_init_sec_context(
                &mut minor,
                cred,
                &mut self.context,
                self.target.raw(),
                &mut mech,
                self.requested.bits(),
                0,
                bindings,
                input,
                &mut actual,
                out.as_mut_ptr(),
                &mut ret_flags,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: null or a descriptor the library keeps.
        if let Some(oid) = unsafe { Oid::from_raw(actual) } {
            self.settled = Some(oid);
        }
        let supplementary = check(major, minor, Some(self.settled.as_ref().unwrap_or(&self.mech)))?;
        self.flags = ContextFlags::from_bits_retain(ret_flags);
        if continues(supplementary)? {
            Ok(Step::Continue { token: out.to_vec() })
        } else {
            self.established = true;
            Ok(Step::Complete { token: out.to_vec() })
        }
    }

    /// Whether the context is established.
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// The mechanism the exchange settled on: Kerberos, once SPNEGO has
    /// negotiated it.
    pub fn mechanism(&self) -> Option<&Oid> {
        self.settled.as_ref()
    }

    /// The flags the context grants, as the last step reported them.
    pub fn flags(&self) -> ContextFlags {
        self.flags
    }

    /// The established context on its own, which signs, checks, seals and
    /// opens messages. An initiator whose exchange has not completed is
    /// refused with the routine error `NO_CONTEXT`.
    pub fn into_context(mut self) -> Result<Context> {
        if !self.established {
            return Err(Error::refused(
                RoutineError::NO_CONTEXT,
                "the context is not established",
            ));
        }
        let raw = std::mem::replace(&mut self.context, std::ptr::null_mut());
        Ok(Context::new(raw, None, self.settled.take(), self.flags, None))
    }
}

impl Drop for Initiator {
    fn drop(&mut self) {
        if self.context.is_null() {
            return;
        }
        // SAFETY: this value established the context, wholly or in part, and
        // deletes it exactly once without asking for an output token.
        unsafe {
            let mut minor: ffi::OM_uint32 = 0;
            ffi::gss_delete_sec_context(&mut minor, &mut self.context, std::ptr::null_mut());
        }
    }
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("target", &self.target)
            .field("established", &self.established)
            .field("mechanism", &self.settled)
            .finish_non_exhaustive()
    }
}
