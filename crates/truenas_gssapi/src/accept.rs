// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::buf::{OwnedBuffer, borrowed, channel_bindings};
use crate::context::Context;
use crate::cred::AcceptorCred;
use crate::error::{Error, Result, RoutineError, continues};
use crate::ffi;
use crate::name::Name;
use crate::oid::Oid;
use crate::pac::{self, Keytab};

bitflags::bitflags! {
    /// Flags a completed context reports (RFC 2744 §3.7's `ret_flags`).
    #[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
    pub struct ContextFlags: u32 {
        /// The initiator delegated credentials.
        const DELEGATED = ffi::GSS_C_DELEG_FLAG;
        /// The initiator authenticated the acceptor in turn.
        const MUTUAL = ffi::GSS_C_MUTUAL_FLAG;
        /// Replay detection is active for per-message tokens.
        const REPLAY = ffi::GSS_C_REPLAY_FLAG;
        /// Sequencing is enforced for per-message tokens.
        const SEQUENCE = ffi::GSS_C_SEQUENCE_FLAG;
        /// Confidentiality is available.
        const CONF = ffi::GSS_C_CONF_FLAG;
        /// Integrity is available.
        const INTEG = ffi::GSS_C_INTEG_FLAG;
        /// The initiator is anonymous.
        const ANON = ffi::GSS_C_ANON_FLAG;
        /// Per-message protection is ready before the context completes.
        const PROT_READY = ffi::GSS_C_PROT_READY_FLAG;
        /// The context may be exported and imported elsewhere.
        const TRANS = ffi::GSS_C_TRANS_FLAG;
        /// The initiator's channel bindings matched the ones that the acceptor set.
        const CHANNEL_BOUND = ffi::GSS_C_CHANNEL_BOUND_FLAG;

        const _ = !0;
    }
}

/// One outcome of a step of an acceptor or an initiator.
#[derive(Debug)]
pub enum Step {
    /// The handshake needs another leg: send these bytes to the peer and
    /// feed its reply back to the next step.
    Continue {
        /// The token to send the peer, which is never empty on a continue.
        token: Vec<u8>,
    },
    /// The context is established. `token`, when non-empty, is the final
    /// leg still owed to the peer, such as an acceptor's reply to mutual
    /// authentication. An acceptor's established identity is read from the
    /// [`Acceptor`].
    Complete {
        /// The final token owed to the peer, or empty when none is.
        token: Vec<u8>,
    },
}

struct State {
    context: ffi::gss_ctx_id_t,
    established: bool,
    source: Option<Name>,
    mech: Option<Oid>,
    flags: ContextFlags,
    bindings: Option<Vec<u8>>,
}

impl State {
    fn new() -> State {
        State {
            context: std::ptr::null_mut(),
            established: false,
            source: None,
            mech: None,
            flags: ContextFlags::empty(),
            bindings: None,
        }
    }

    fn step(&mut self, cred: ffi::gss_cred_id_t, token: &[u8]) -> Result<Step> {
        if self.established {
            return Err(Error::refused(
                RoutineError::DEFECTIVE_TOKEN,
                "a token once the context is established",
            ));
        }
        let mut input = borrowed(token);
        let mut bindings = self.bindings.as_deref().map(channel_bindings);
        let bindings = bindings.as_mut().map_or(std::ptr::null_mut(), std::ptr::from_mut);
        let mut out = OwnedBuffer::empty();
        let mut src: ffi::gss_name_t = std::ptr::null_mut();
        let mut mech: ffi::gss_OID = std::ptr::null_mut();
        let mut ret_flags: ffi::OM_uint32 = 0;
        let mut minor: ffi::OM_uint32 = 0;

        // SAFETY: the context handle is null on the first call and owned by
        // this value after it. The input token, and the bindings where there
        // are any, are borrowed for the call. `OwnedBuffer` releases the out
        // token, and the source name and the mechanism are outputs that the
        // library owns, handled below. No delegation out-parameter is passed.
        let major = unsafe {
            ffi::gss_accept_sec_context(
                &mut minor,
                &mut self.context,
                cred,
                &mut input,
                bindings,
                &mut src,
                &mut mech,
                out.as_mut_ptr(),
                &mut ret_flags,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };

        if !src.is_null() {
            self.source = Some(Name::from_raw(src));
        }
        // SAFETY: null or a static descriptor the library keeps.
        if let Some(oid) = unsafe { Oid::from_raw(mech) } {
            self.mech = Some(oid);
        }

        let supplementary = crate::error::check(major, minor, self.mech.as_ref())
            .map_err(|error| error.with_token(out.to_vec()))?;

        self.flags = ContextFlags::from_bits_retain(ret_flags);
        if continues(supplementary)? {
            Ok(Step::Continue { token: out.to_vec() })
        } else if self.bindings.is_some() && !self.flags.contains(ContextFlags::CHANNEL_BOUND) {
            Err(Error::refused(
                RoutineError::BAD_BINDINGS,
                "an initiator that sent no channel bindings",
            ))
        } else {
            self.established = true;
            Ok(Step::Complete { token: out.to_vec() })
        }
    }

    fn source_name(&self) -> Option<&Name> {
        self.established.then_some(self.source.as_ref()).flatten()
    }

    fn source_pac(&self, keytab: &Keytab) -> Result<Option<Vec<u8>>> {
        match self.source_name() {
            Some(name) => pac::verified(self.context, name, keytab),
            None => Ok(None),
        }
    }

    fn take_context(&mut self, keytab: &Keytab) -> Result<Context> {
        if !self.established {
            return Err(Error::refused(
                RoutineError::NO_CONTEXT,
                "the context is not established",
            ));
        }
        let raw = std::mem::replace(&mut self.context, std::ptr::null_mut());
        Ok(Context::new(
            raw,
            self.source.take(),
            self.mech.take(),
            self.flags,
            Some(keytab.clone()),
        ))
    }
}

impl Drop for State {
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

/// An accept-side security context, stepped one token at a time.
///
/// Kerberos completes in a single step, and SPNEGO may take an extra leg
/// to settle the mechanism. Either way the loop is the same. Feed the
/// initiator's token, send back any token the step yields, and stop when
/// the step completes.
///
/// It borrows its credential, so it stays on the thread that holds it.
/// [`OwningAcceptor`] is the same loop over a credential of its own.
pub struct Acceptor<'cred> {
    cred: &'cred AcceptorCred,
    state: State,
}

impl<'cred> Acceptor<'cred> {
    /// Start an acceptor against a credential (see
    /// [`AcceptorCred::acquire`]).
    pub fn new(cred: &'cred AcceptorCred) -> Acceptor<'cred> {
        Acceptor {
            cred,
            state: State::new(),
        }
    }

    /// Feed one initiator token.
    ///
    /// On failure this returns `Err`, which carries any error token that the
    /// mechanism produced as [`Error::token`](crate::Error::token).
    ///
    /// A step once the context is established is refused with the routine
    /// error `DEFECTIVE_TOKEN` before the library sees it, and the context
    /// stays as it was.
    pub fn step(&mut self, token: &[u8]) -> Result<Step> {
        self.state.step(self.cred.raw(), token)
    }

    /// Hold the initiator to channel bindings that carry `data` as their
    /// application data and no address, as
    /// [`Initiator::with_channel_bindings`](crate::Initiator::with_channel_bindings)
    /// sends them. An initiator that sends other bindings or none is refused
    /// with the routine error `BAD_BINDINGS`, and the context is then not
    /// established. Set before the first step.
    pub fn set_channel_bindings(&mut self, data: &[u8]) {
        self.state.bindings = Some(data.to_vec());
    }

    /// Whether the context is established.
    pub fn is_established(&self) -> bool {
        self.state.established
    }

    /// The authenticated initiator, once established, and `None` while the
    /// handshake is under way, so a caller cannot read an identity the
    /// exchange has not yet proven.
    /// This is the name to map to a local account with
    /// [`Name::localname`](crate::Name::localname).
    pub fn source_name(&self) -> Option<&Name> {
        self.state.source_name()
    }

    /// The PAC of the initiator's ticket, [MS-PAC], where its server checksum
    /// verifies under a key of the credential's key table and its client
    /// information names the ticket's client and time of authentication. The
    /// crate checks both itself. `truenas_pac` holds the PAC's layout,
    /// signatures and client information to [MS-PAC], and the library's keyed
    /// checksum verifies the server signature under each key of the table whose
    /// enctype the signature's type names. No PAC routine of the library is
    /// called. The library must also have marked the attribute authenticated
    /// and complete, so a PAC passes only where both the library's check and
    /// the crate's pass. A ticket without a PAC and one whose PAC does not
    /// verify both give `None`.
    pub fn source_pac(&self) -> Result<Option<Vec<u8>>> {
        self.state.source_pac(self.cred.keytab())
    }

    /// The mechanism that settled the context (Kerberos, once SPNEGO has
    /// negotiated it).
    pub fn mechanism(&self) -> Option<&Oid> {
        self.state.mech.as_ref()
    }

    /// The flags the established context reports.
    pub fn flags(&self) -> ContextFlags {
        self.state.flags
    }

    /// The established context on its own, which no longer needs the
    /// credential and signs, checks, seals and opens messages. An
    /// acceptor whose exchange has not completed is refused with the
    /// routine error `NO_CONTEXT`, and the exchange is lost with it.
    pub fn into_context(mut self) -> Result<Context> {
        self.state.take_context(self.cred.keytab())
    }
}

impl std::fmt::Debug for Acceptor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Acceptor")
            .field("established", &self.state.established)
            .field("mechanism", &self.state.mech)
            .finish_non_exhaustive()
    }
}

/// An accept-side security context over a credential of its own, stepped
/// one token at a time as an [`Acceptor`] is.
///
/// It owns the credential, so it moves between threads and outlives the
/// call that made it, and an exchange that needs another leg can wait for
/// it. A thread that accepts away from the one that keeps the key table
/// acquires a credential of its own, as [`AcceptorCred::from_keytab`]
/// does, and steps here.
pub struct OwningAcceptor {
    cred: AcceptorCred,
    state: State,
}

// SAFETY: the credential is `Send` and read only, and the context is used
// from one thread at a time, which the raw pointer field guarantees by
// denying `Sync`, and the library binds neither to a thread.
unsafe impl Send for OwningAcceptor {}

impl OwningAcceptor {
    /// Start an acceptor over `cred`, which it keeps.
    pub fn new(cred: AcceptorCred) -> OwningAcceptor {
        OwningAcceptor {
            cred,
            state: State::new(),
        }
    }

    /// Feed one initiator token, as [`Acceptor::step`] does.
    pub fn step(&mut self, token: &[u8]) -> Result<Step> {
        self.state.step(self.cred.raw(), token)
    }

    /// Hold the initiator to channel bindings, as
    /// [`Acceptor::set_channel_bindings`] does.
    pub fn set_channel_bindings(&mut self, data: &[u8]) {
        self.state.bindings = Some(data.to_vec());
    }

    /// Whether the context is established.
    pub fn is_established(&self) -> bool {
        self.state.established
    }

    /// The authenticated initiator, once established, as
    /// [`Acceptor::source_name`] gives it.
    pub fn source_name(&self) -> Option<&Name> {
        self.state.source_name()
    }

    /// The PAC of the initiator's ticket, as [`Acceptor::source_pac`] checks
    /// it.
    pub fn source_pac(&self) -> Result<Option<Vec<u8>>> {
        self.state.source_pac(self.cred.keytab())
    }

    /// The mechanism that settled the context.
    pub fn mechanism(&self) -> Option<&Oid> {
        self.state.mech.as_ref()
    }

    /// The flags the established context reports.
    pub fn flags(&self) -> ContextFlags {
        self.state.flags
    }

    /// The credential it accepts with.
    pub fn credential(&self) -> &AcceptorCred {
        &self.cred
    }

    /// The established context on its own, as [`Acceptor::into_context`]
    /// gives it, and the credential goes with this acceptor.
    pub fn into_context(mut self) -> Result<Context> {
        self.state.take_context(self.cred.keytab())
    }
}

impl std::fmt::Debug for OwningAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwningAcceptor")
            .field("established", &self.state.established)
            .field("mechanism", &self.state.mech)
            .finish_non_exhaustive()
    }
}
