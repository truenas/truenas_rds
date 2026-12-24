// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The SASL binds of RFC 4513 §5.2, EXTERNAL, GSSAPI and GSS-SPNEGO, and the security layer of the last two.
//!
//! - **EXTERNAL** (RFC 4422 Appendix A) sends an authorization identity, empty for the one that the transport
//!   authenticated, as its initial response.
//! - **GSSAPI** (RFC 4752) runs the Kerberos mechanism and then negotiates the layer. The server offers its
//!   layers and its largest buffer in a wrapped token, and the client answers with the layer it chose, its
//!   own largest buffer and an authorization identity. The context asks for integrity always, and for
//!   confidentiality only when that layer is wanted (§3.1). Over TLS the context may carry the TLS channel
//!   bindings, which §3.1 leaves null and which a directory may require of a bind over TLS.
//! - **GSS-SPNEGO** runs SPNEGO and negotiates nothing after it. The layer is the protection the context
//!   asked for, which the server reads from the context, so the context claims exactly that protection. Over
//!   TLS the context may carry the TLS channel bindings in place of a layer.
//!
//! A layer frames the LDAP stream into buffers of a four-byte big-endian length and a wrapped token (RFC 4422
//! §3.7). A buffer the client sends holds no more than what GSSAPI negotiated, or [`SPNEGO_SEND_MAX`] under
//! GSS-SPNEGO, which negotiates no size. A buffer the client takes holds no more than [`RECEIVE_MAX`], which
//! GSSAPI advertises.
//!
//! The mechanisms drive a [`GssInitiator`] and the layer a [`GssContext`]. `truenas_gssapi`'s [`Initiator`]
//! and [`Context`] are both, and a test may script either. Every plaintext the layer wraps or unwraps is
//! burned once it is used.
//!
//! [`Initiator`]: truenas_gssapi::Initiator
//! [`Context`]: truenas_gssapi::Context

use crate::error::{Error, Result};
use truenas_gssapi::{Initiator, InitiatorCred, Name, Oid};
use truenas_ros::secrets::scrub_vec;

pub use truenas_gssapi::{ContextFlags, Step, Unwrapped};

/// The SASL name of the EXTERNAL mechanism.
pub const EXTERNAL: &str = "EXTERNAL";

/// The SASL name of the Kerberos GSS-API mechanism.
pub const GSSAPI: &str = "GSSAPI";

/// The SASL name of SPNEGO.
pub const GSS_SPNEGO: &str = "GSS-SPNEGO";

/// The service name of LDAP (RFC 4513 §5.2.1.1).
pub const SERVICE: &str = "ldap";

/// The largest buffer the client takes under a layer and the size GSSAPI advertises, which is the most that
/// its three-byte field holds.
pub const RECEIVE_MAX: u32 = 0x00ff_ffff;

/// The largest buffer the client sends under GSS-SPNEGO, which negotiates no size.
pub const SPNEGO_SEND_MAX: u32 = 65536;

/// The protection of a security layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protection {
    /// No layer.
    None,
    /// Integrity, where each buffer carries a checksum.
    Integrity,
    /// Confidentiality, where each buffer is sealed and carries integrity too.
    Confidentiality,
}

impl Protection {
    fn bit(self) -> u8 {
        match self {
            Protection::None => 1,
            Protection::Integrity => 2,
            Protection::Confidentiality => 4,
        }
    }

    fn flags(self) -> ContextFlags {
        match self {
            Protection::None => ContextFlags::empty(),
            Protection::Integrity => ContextFlags::INTEG,
            Protection::Confidentiality => ContextFlags::INTEG | ContextFlags::CONF,
        }
    }
}

/// The initiator side of a GSS-API context, as a SASL bind drives it.
pub trait GssInitiator: Send {
    /// The first token for an empty `token`, or the answer to the acceptor's `token`.
    fn step(&mut self, token: &[u8]) -> Result<Step>;

    /// The flags of the context once it is established.
    fn flags(&self) -> ContextFlags;

    /// The established context.
    fn into_context(self: Box<Self>) -> Result<Box<dyn GssContext>>;
}

/// An established GSS-API context, as a security layer uses it.
pub trait GssContext: Send {
    /// `message` wrapped, sealed when `confidential`, and whether it was sealed.
    fn wrap(&mut self, confidential: bool, message: &[u8]) -> Result<(Vec<u8>, bool)>;

    /// The message in `token`, which must be neither a replay nor out of order.
    fn unwrap(&mut self, token: &[u8]) -> Result<Unwrapped>;

    /// The longest message whose wrapped token takes no more than `token` bytes.
    fn wrap_size_limit(&self, confidential: bool, token: u32) -> Result<u32>;
}

impl GssInitiator for Initiator {
    fn step(&mut self, token: &[u8]) -> Result<Step> {
        Ok(Initiator::step(self, token)?)
    }

    fn flags(&self) -> ContextFlags {
        Initiator::flags(self)
    }

    fn into_context(self: Box<Self>) -> Result<Box<dyn GssContext>> {
        Ok(Box::new(Initiator::into_context(*self)?))
    }
}

impl GssContext for truenas_gssapi::Context {
    fn wrap(&mut self, confidential: bool, message: &[u8]) -> Result<(Vec<u8>, bool)> {
        Ok(truenas_gssapi::Context::wrap(self, confidential, message)?)
    }

    fn unwrap(&mut self, token: &[u8]) -> Result<Unwrapped> {
        Ok(truenas_gssapi::Context::unwrap(self, token)?)
    }

    fn wrap_size_limit(&self, confidential: bool, token: u32) -> Result<u32> {
        Ok(truenas_gssapi::Context::wrap_size_limit(
            self,
            confidential,
            token,
        )?)
    }
}

/// The GSSAPI mechanism a bind runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GssMechanism {
    /// GSSAPI (RFC 4752), the Kerberos mechanism with a layer negotiated after it.
    Gssapi,
    /// GSS-SPNEGO, which is SPNEGO with the layer the context asked for.
    Spnego,
}

impl GssMechanism {
    /// The SASL name.
    pub fn name(self) -> &'static str {
        match self {
            GssMechanism::Gssapi => GSSAPI,
            GssMechanism::Spnego => GSS_SPNEGO,
        }
    }
}

/// An initiator for the principal `ldap/host` under `mechanism`, from the credential cache `ccache` or the
/// default one, that asks for what `protection` needs. Under GSS-SPNEGO it offers Kerberos alone and claims
/// no protection beyond what it asks for. `channel_bindings` are the application data of a TLS binding.
pub fn initiator(
    host: &str,
    mechanism: GssMechanism,
    protection: Protection,
    ccache: Option<&str>,
    channel_bindings: Option<&[u8]>,
) -> Result<Box<dyn GssInitiator>> {
    let target = Name::service(SERVICE, host)?;
    let base = ContextFlags::MUTUAL | ContextFlags::REPLAY | ContextFlags::SEQUENCE;
    let (mech, flags) = match mechanism {
        GssMechanism::Gssapi => (Oid::krb5(), base | ContextFlags::INTEG | protection.flags()),
        GssMechanism::Spnego => (Oid::spnego(), base | protection.flags()),
    };
    let mut cred = match ccache {
        Some(name) => InitiatorCred::from_ccache(name)?,
        None => InitiatorCred::acquire()?,
    };
    if mechanism == GssMechanism::Spnego {
        cred.set_negotiable(&[Oid::krb5()])?;
        cred.claim_only_requested_protection()?;
    }
    let mut initiator = Initiator::new(target, &mech)
        .with_credential(cred)
        .with_flags(flags);
    if let Some(bindings) = channel_bindings {
        initiator = initiator.with_channel_bindings(bindings);
    }
    Ok(Box::new(initiator))
}

pub(crate) type Credentials = Option<Vec<u8>>;

pub(crate) enum Mechanism {
    External { authzid: Vec<u8> },
    Gss(GssBind),
}

pub(crate) struct GssBind {
    mechanism: GssMechanism,
    protection: Protection,
    authzid: Vec<u8>,
    initiator: Option<Box<dyn GssInitiator>>,
    established: bool,
    negotiated: Option<(Protection, u32)>,
}

impl Mechanism {
    pub(crate) fn external(authzid: &str) -> Mechanism {
        Mechanism::External {
            authzid: authzid.as_bytes().to_vec(),
        }
    }

    pub(crate) fn gss(
        mechanism: GssMechanism,
        initiator: Box<dyn GssInitiator>,
        protection: Protection,
        authzid: &str,
    ) -> Result<Mechanism> {
        if mechanism == GssMechanism::Spnego && !authzid.is_empty() {
            return Err(Error::Refused("GSS-SPNEGO carries no authorization identity"));
        }
        Ok(Mechanism::Gss(GssBind {
            mechanism,
            protection,
            authzid: authzid.as_bytes().to_vec(),
            initiator: Some(initiator),
            established: false,
            negotiated: None,
        }))
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Mechanism::External { .. } => EXTERNAL,
            Mechanism::Gss(gss) => gss.mechanism.name(),
        }
    }

    pub(crate) fn start(&mut self) -> Result<Credentials> {
        match self {
            Mechanism::External { authzid } => Ok(Some(authzid.clone())),
            Mechanism::Gss(gss) => gss.step(&[]).map(Some),
        }
    }

    pub(crate) fn challenge(&mut self, server_creds: &[u8]) -> Result<Credentials> {
        match self {
            Mechanism::External { .. } => Err(Error::Malformed("a challenge to an EXTERNAL bind")),
            Mechanism::Gss(gss) => gss.challenge(server_creds).map(Some),
        }
    }

    pub(crate) fn finish(self, server_creds: Option<&[u8]>) -> Result<Option<SecurityLayer>> {
        match self {
            Mechanism::External { .. } => {
                if server_creds.is_some_and(|c| !c.is_empty()) {
                    return Err(Error::Malformed("data with the success of an EXTERNAL bind"));
                }
                Ok(None)
            }
            Mechanism::Gss(gss) => gss.finish(server_creds),
        }
    }
}

impl GssBind {
    fn initiator(&mut self) -> Result<&mut Box<dyn GssInitiator>> {
        self.initiator
            .as_mut()
            .ok_or(Error::State("a SASL bind past its end"))
    }

    fn step(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        if self.established {
            return Err(Error::Malformed("a token after the context was established"));
        }
        match self.initiator()?.step(token)? {
            Step::Continue { token } => Ok(token),
            Step::Complete { token } => {
                self.established = true;
                self.check_flags()?;
                Ok(token)
            }
        }
    }

    fn check_flags(&mut self) -> Result<()> {
        let flags = self.initiator()?.flags();
        let need = self.protection.flags();
        if !flags.contains(need) {
            return Err(Error::Refused(
                "the GSS-API context lacks the protection asked for",
            ));
        }
        let claimed = flags & (ContextFlags::CONF | ContextFlags::INTEG);
        if self.mechanism == GssMechanism::Spnego && claimed != need {
            return Err(Error::Refused(
                "the GSS-API context claims a protection that was not asked for",
            ));
        }
        Ok(())
    }

    fn challenge(&mut self, server_creds: &[u8]) -> Result<Vec<u8>> {
        if !self.established {
            return self.step(server_creds);
        }
        if self.mechanism == GssMechanism::Spnego || self.negotiated.is_some() {
            return Err(Error::Malformed("a challenge after the exchange was complete"));
        }
        self.negotiate(server_creds)
    }

    fn negotiate(&mut self, offer: &[u8]) -> Result<Vec<u8>> {
        let protection = self.protection;
        let authzid = self.authzid.clone();
        let mut context = self
            .initiator
            .take()
            .ok_or(Error::State("a SASL bind past its end"))?
            .into_context()?;
        let mut plain = context.unwrap(offer)?;
        let layers = match plain.message[..] {
            [layers, a, b, c] => {
                let max = u32::from_be_bytes([0, a, b, c]);
                if layers & 0b110 == 0 && max != 0 {
                    scrub_vec(&mut plain.message);
                    return Err(Error::Malformed("a server buffer size without a security layer"));
                }
                (layers, max)
            }
            _ => {
                scrub_vec(&mut plain.message);
                return Err(Error::Malformed("a security layer offer that is not four bytes"));
            }
        };
        scrub_vec(&mut plain.message);
        let (offered, server_max) = layers;
        if offered & protection.bit() == 0 {
            return Err(Error::Refused(
                "the server does not offer the security layer asked for",
            ));
        }
        if protection != Protection::None && server_max == 0 {
            return Err(Error::Malformed("a security layer offered with no buffer"));
        }
        let client_max = if protection == Protection::None {
            0
        } else {
            RECEIVE_MAX
        };
        let mut answer = Vec::with_capacity(4 + authzid.len());
        answer.push(protection.bit());
        answer.extend_from_slice(&client_max.to_be_bytes()[1..]);
        answer.extend_from_slice(&authzid);
        let (token, _) = context.wrap(false, &answer)?;
        self.negotiated = Some((protection, server_max));
        self.initiator = Some(Box::new(Established(Some(context))));
        Ok(token)
    }

    fn finish(mut self, server_creds: Option<&[u8]>) -> Result<Option<SecurityLayer>> {
        if let Some(creds) = server_creds {
            if self.mechanism == GssMechanism::Spnego && !self.established {
                let leftover = self.step(creds)?;
                if !leftover.is_empty() {
                    return Err(Error::Malformed("a token still owed after the server's success"));
                }
            } else if !creds.is_empty() {
                return Err(Error::Malformed("data with a SASL bind's success"));
            }
        }
        if !self.established {
            return Err(Error::Malformed(
                "success before the GSS-API context was established",
            ));
        }
        let (protection, send_max) = match self.mechanism {
            GssMechanism::Gssapi => self
                .negotiated
                .ok_or(Error::Malformed("success before the layer was negotiated"))?,
            GssMechanism::Spnego => (self.protection, SPNEGO_SEND_MAX),
        };
        if protection == Protection::None {
            return Ok(None);
        }
        let initiator = self
            .initiator
            .take()
            .ok_or(Error::State("a SASL bind past its end"))?;
        let context = initiator.into_context()?;
        SecurityLayer::new(context, protection == Protection::Confidentiality, send_max).map(Some)
    }
}

struct Established(Option<Box<dyn GssContext>>);

impl GssInitiator for Established {
    fn step(&mut self, _: &[u8]) -> Result<Step> {
        Err(Error::State("a GSS-API context that is already established"))
    }

    fn flags(&self) -> ContextFlags {
        ContextFlags::empty()
    }

    fn into_context(mut self: Box<Self>) -> Result<Box<dyn GssContext>> {
        self.0.take().ok_or(Error::State("a GSS-API context taken twice"))
    }
}

/// A SASL security layer in effect (RFC 4422 §3.7).
pub struct SecurityLayer {
    context: Box<dyn GssContext>,
    confidential: bool,
    send_max: u32,
    plain_max: usize,
}

impl std::fmt::Debug for SecurityLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityLayer")
            .field("confidential", &self.confidential)
            .field("send_max", &self.send_max)
            .finish_non_exhaustive()
    }
}

impl SecurityLayer {
    /// A layer over `context` that sends buffers of no more than `send_max` bytes.
    pub fn new(context: Box<dyn GssContext>, confidential: bool, send_max: u32) -> Result<SecurityLayer> {
        let plain_max = context.wrap_size_limit(confidential, send_max)? as usize;
        if plain_max == 0 {
            return Err(Error::Refused(
                "a security layer that fits no message in a buffer",
            ));
        }
        Ok(SecurityLayer {
            context,
            confidential,
            send_max,
            plain_max,
        })
    }

    /// Whether the layer seals.
    pub fn confidential(&self) -> bool {
        self.confidential
    }

    /// `plain`, one or more encoded messages, as buffers to send, each piece wrapped behind its length.
    /// `plain` is burned once it is wrapped.
    pub fn wrap(&mut self, mut plain: Vec<u8>) -> Result<Vec<u8>> {
        let mut tokens = Vec::new();
        let mut result = Ok(());
        for piece in plain.chunks(self.plain_max) {
            match self.context.wrap(self.confidential, piece) {
                Ok((token, sealed)) => {
                    let fits = token.len() <= self.send_max as usize;
                    tokens.push(token);
                    if sealed != self.confidential {
                        result = Err(Error::Refused("the context did not seal as asked"));
                    } else if !fits {
                        result = Err(Error::Refused("a wrapped buffer past the peer's largest"));
                    }
                }
                Err(err) => result = Err(err),
            }
            if result.is_err() {
                break;
            }
        }
        scrub_vec(&mut plain);
        let mut out = Vec::new();
        if result.is_ok() {
            out.reserve_exact(tokens.iter().map(|t| 4 + t.len()).sum());
            for token in &tokens {
                out.extend_from_slice(&(token.len() as u32).to_be_bytes());
                out.extend_from_slice(token);
            }
        }
        tokens.iter_mut().for_each(scrub_vec);
        result.map(|()| out)
    }

    /// The plaintext of one received buffer, `token` without its length. It must be sealed when the layer
    /// seals, and the caller burns it once it is read.
    pub fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        let mut plain = self.context.unwrap(token)?;
        if self.confidential && !plain.confidential {
            scrub_vec(&mut plain.message);
            return Err(Error::Malformed(
                "a buffer that was not sealed under a sealing layer",
            ));
        }
        Ok(std::mem::take(&mut plain.message))
    }
}
