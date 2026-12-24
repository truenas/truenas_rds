// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use std::ops::Range;
use std::os::raw::c_int;
use std::time::Duration;

use crate::accept::ContextFlags;
use crate::buf::{OwnedBuffer, borrowed};
use crate::error::{Error, Result, RoutineError, check, check_token};
use crate::ffi;
use crate::name::Name;
use crate::oid::Oid;
use crate::pac::{self, Keytab};
use crate::util::{burn, scrub};

/// An established security context, taken out of an acceptor that
/// completed with [`Acceptor::into_context`](crate::Acceptor::into_context)
/// or an initiator that completed with
/// [`Initiator::into_context`](crate::Initiator::into_context).
///
/// It signs and checks messages with GSS_GetMIC and GSS_VerifyMIC, and
/// seals and opens them with GSS_Wrap and GSS_Unwrap, under the default
/// quality of protection of the mechanism. The calls that take a message
/// and give back a buffer copy once. The calls that work in place,
/// [`get_mic_into`](Context::get_mic_into),
/// [`wrap_in_place`](Context::wrap_in_place) and
/// [`unwrap_in_place`](Context::unwrap_in_place), write where the caller
/// says and copy nothing, for a message too large to copy. The credential
/// the context was established with is no longer needed, so the context
/// owns itself and may outlive it.
///
/// The per message calls take `&mut self`, since each advances the
/// context's own sequence state in the library. Where the context detects
/// replay or keeps sequence, a token that is a duplicate, too old, out of
/// order or after a gap is an error whose
/// [`supplementary`](Error::supplementary) status says which.
///
/// A buffer the library allocated is burned before it is released, since an
/// unwrapped message and an integrity-only token hold a message in the
/// clear. What these calls give back is the caller's to burn.
pub struct Context {
    raw: ffi::gss_ctx_id_t,
    source: Option<Name>,
    mech: Option<Oid>,
    flags: ContextFlags,
    keytab: Option<Keytab>,
}

// SAFETY: the context is used from one thread at a time, which the raw
// pointer field guarantees by denying `Sync`, and the library binds it to
// no thread, so it may move between threads.
unsafe impl Send for Context {}

impl Context {
    pub(crate) fn new(
        raw: ffi::gss_ctx_id_t,
        source: Option<Name>,
        mech: Option<Oid>,
        flags: ContextFlags,
        keytab: Option<Keytab>,
    ) -> Context {
        Context {
            raw,
            source,
            mech,
            flags,
            keytab,
        }
    }

    /// The authenticated initiator, the name to map to a local account
    /// with [`Name::localname`]. A context an initiator established has
    /// none.
    pub fn source_name(&self) -> Option<&Name> {
        self.source.as_ref()
    }

    /// The PAC of the initiator's ticket, as
    /// [`Acceptor::source_pac`](crate::Acceptor::source_pac) checks it
    /// against the key table of the credential that accepted the context.
    pub fn source_pac(&self) -> Result<Option<Vec<u8>>> {
        match (self.source_name(), &self.keytab) {
            (Some(name), Some(keytab)) => pac::verified(self.raw, name, keytab),
            _ => Ok(None),
        }
    }

    /// The mechanism that settled the context.
    pub fn mechanism(&self) -> Option<&Oid> {
        self.mech.as_ref()
    }

    /// The flags the context reports.
    pub fn flags(&self) -> ContextFlags {
        self.flags
    }

    /// How much longer the context is valid, which the initiator's ticket
    /// bounds. `None` is a context that never runs out. A context that ran
    /// out is an error whose routine is `CONTEXT_EXPIRED`.
    pub fn lifetime(&self) -> Result<Option<Duration>> {
        let mut left: ffi::OM_uint32 = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context and an out-parameter.
        let major = unsafe { ffi::gss_context_time(&mut minor, self.raw, &mut left) };
        check(major, minor, self.mech.as_ref())?;
        Ok((left != ffi::GSS_C_INDEFINITE).then(|| Duration::from_secs(u64::from(left))))
    }

    /// The checksum of `message`, as GSS_GetMIC gives it under the default
    /// quality of protection.
    pub fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut input = borrowed(message);
        let mut out = OwnedBuffer::empty();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, an input borrowing the caller's bytes for
        // this call, and an out buffer released by `OwnedBuffer`.
        let major = unsafe {
            ffi::gss_get_mic(
                &mut minor,
                self.raw,
                ffi::GSS_C_QOP_DEFAULT,
                &mut input,
                out.as_mut_ptr(),
            )
        };
        check(major, minor, self.mech.as_ref())?;
        Ok(out.to_vec())
    }

    /// Checks `mic` against `message`, as GSS_VerifyMIC does, and gives the
    /// quality of protection the checksum was made under, as the
    /// mechanism numbers it. A checksum that does not match is an error
    /// whose routine is `BAD_SIG`.
    pub fn verify_mic(&mut self, message: &[u8], mic: &[u8]) -> Result<u32> {
        let mut input = borrowed(message);
        let mut token = borrowed(mic);
        let mut qop: ffi::gss_qop_t = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, two inputs borrowing the caller's bytes for
        // this call, and an out-parameter.
        let major = unsafe { ffi::gss_verify_mic(&mut minor, self.raw, &mut input, &mut token, &mut qop) };
        check_token(major, minor, self.mech.as_ref())?;
        Ok(qop)
    }

    /// Seals `message`, as GSS_Wrap does under the default quality of
    /// protection, encrypted when `confidential` is set and signed either
    /// way. Returns the token and whether the message was encrypted in it.
    pub fn wrap(&mut self, confidential: bool, message: &[u8]) -> Result<(Vec<u8>, bool)> {
        let mut input = borrowed(message);
        let mut out = OwnedBuffer::empty();
        let mut sealed: c_int = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, an input borrowing the caller's bytes for
        // this call, an out-parameter, and an out buffer released by
        // `OwnedBuffer`.
        let major = unsafe {
            ffi::gss_wrap(
                &mut minor,
                self.raw,
                c_int::from(confidential),
                ffi::GSS_C_QOP_DEFAULT,
                &mut input,
                &mut sealed,
                out.as_mut_ptr(),
            )
        };
        check(major, minor, self.mech.as_ref())?;
        Ok((out.to_vec(), sealed != 0))
    }

    /// Opens a token GSS_Wrap made, as GSS_Unwrap does. A token that was
    /// not made under this context, or was changed, is an error whose
    /// routine is `BAD_SIG` or `DEFECTIVE_TOKEN`. `token` is left as it was,
    /// since the library rewrites the token that it opens. It opens a copy,
    /// which is burned before it is released.
    pub fn unwrap(&mut self, token: &[u8]) -> Result<Unwrapped> {
        let mut copy = token.to_vec();
        let mut input = ffi::gss_buffer_desc {
            length: copy.len(),
            value: copy.as_mut_ptr().cast(),
        };
        let mut out = OwnedBuffer::empty();
        let mut sealed: c_int = 0;
        let mut qop: ffi::gss_qop_t = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, an input over a copy that this call owns and lets the library rewrite, two
        // out-parameters, and an out buffer released by `OwnedBuffer`.
        let major = unsafe {
            ffi::gss_unwrap(
                &mut minor,
                self.raw,
                &mut input,
                out.as_mut_ptr(),
                &mut sealed,
                &mut qop,
            )
        };
        burn(&mut copy);
        check_token(major, minor, self.mech.as_ref())?;
        Ok(Unwrapped {
            message: out.to_vec(),
            confidential: sealed != 0,
            qop,
        })
    }

    /// The longest message whose token, sealed under `confidential`, is no
    /// longer than `token` bytes, as GSS_Wrap_size_limit gives it.
    pub fn wrap_size_limit(&self, confidential: bool, token: u32) -> Result<u32> {
        let mut limit: ffi::OM_uint32 = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context and an out-parameter. The call reads the
        // context and changes none of its state.
        let major = unsafe {
            ffi::gss_wrap_size_limit(
                &mut minor,
                self.raw,
                c_int::from(confidential),
                ffi::GSS_C_QOP_DEFAULT,
                token,
                &mut limit,
            )
        };
        check(major, minor, self.mech.as_ref())?;
        Ok(limit)
    }
}

impl Context {
    /// Appends the checksum of `message` to `out`, the same bytes
    /// [`Context::get_mic`] gives, written into `out` where they will stay.
    /// On an error `out` is as it was.
    pub fn get_mic_into(&mut self, message: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let mut iov = [
            iov(
                ffi::GSS_IOV_BUFFER_TYPE_DATA,
                message.as_ptr().cast_mut(),
                message.len(),
            ),
            iov(ffi::GSS_IOV_BUFFER_TYPE_MIC_TOKEN, std::ptr::null_mut(), 0),
        ];
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, and a list of two descriptors borrowing
        // `message` for this call, of which the query sets lengths alone.
        let major = unsafe {
            ffi::gss_get_mic_iov_length(&mut minor, self.raw, ffi::GSS_C_QOP_DEFAULT, iov.as_mut_ptr(), 2)
        };
        check(major, minor, self.mech.as_ref())?;
        let start = out.len();
        out.resize(start + iov[1].buffer.length, 0);
        iov[1].buffer.value = out[start..].as_mut_ptr().cast();
        // SAFETY: as above, with the checksum descriptor borrowing the new
        // tail of `out`, which has the length the query asked for.
        let major = unsafe {
            ffi::gss_get_mic_iov(&mut minor, self.raw, ffi::GSS_C_QOP_DEFAULT, iov.as_mut_ptr(), 2)
        };
        if let Err(e) = check(major, minor, self.mech.as_ref()) {
            out.truncate(start);
            return Err(e);
        }
        out.truncate(start + iov[1].buffer.length);
        Ok(())
    }

    /// Appends to `out` the checksum of the bytes of `out` in `message`,
    /// which must lie before its end, as [`Context::get_mic_into`] does
    /// for a message held elsewhere. On an error `out` is as it was.
    pub fn get_mic_within(&mut self, out: &mut Vec<u8>, message: Range<usize>) -> Result<()> {
        let start = out.len();
        let held = out[message.clone()].len();
        let mut iov = [
            iov(ffi::GSS_IOV_BUFFER_TYPE_DATA, std::ptr::null_mut(), held),
            iov(ffi::GSS_IOV_BUFFER_TYPE_MIC_TOKEN, std::ptr::null_mut(), 0),
        ];
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, and a list of two descriptors of which the
        // query reads and sets lengths alone.
        let major = unsafe {
            ffi::gss_get_mic_iov_length(&mut minor, self.raw, ffi::GSS_C_QOP_DEFAULT, iov.as_mut_ptr(), 2)
        };
        check(major, minor, self.mech.as_ref())?;
        out.resize(start + iov[1].buffer.length, 0);
        let base = out.as_mut_ptr();
        // SAFETY: `message` lies within `out` and the tail has the length
        // the query asked for, and the two do not overlap.
        unsafe {
            iov[0].buffer.value = base.add(message.start).cast();
            iov[1].buffer.value = base.add(start).cast();
        }
        // SAFETY: as above, with the descriptors borrowing `out` for the
        // call.
        let major = unsafe {
            ffi::gss_get_mic_iov(&mut minor, self.raw, ffi::GSS_C_QOP_DEFAULT, iov.as_mut_ptr(), 2)
        };
        if let Err(e) = check(major, minor, self.mech.as_ref()) {
            out.truncate(start);
            return Err(e);
        }
        out.truncate(start + iov[1].buffer.length);
        Ok(())
    }

    /// The bytes a token sealing `message` bytes needs around them, for
    /// [`Context::wrap_in_place`].
    pub fn wrap_lengths(&mut self, confidential: bool, message: usize) -> Result<WrapLengths> {
        let null = std::ptr::null_mut();
        let mut iov = [
            iov(ffi::GSS_IOV_BUFFER_TYPE_HEADER, null, 0),
            iov(ffi::GSS_IOV_BUFFER_TYPE_DATA, null, message),
            iov(ffi::GSS_IOV_BUFFER_TYPE_PADDING, null, 0),
            iov(ffi::GSS_IOV_BUFFER_TYPE_TRAILER, null, 0),
        ];
        let mut sealed: c_int = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, an out-parameter, and a list of four
        // descriptors of which the query reads and sets lengths alone.
        let major = unsafe {
            ffi::gss_wrap_iov_length(
                &mut minor,
                self.raw,
                c_int::from(confidential),
                ffi::GSS_C_QOP_DEFAULT,
                &mut sealed,
                iov.as_mut_ptr(),
                4,
            )
        };
        check(major, minor, self.mech.as_ref())?;
        Ok(WrapLengths {
            header: iov[0].buffer.length,
            padding: iov[2].buffer.length,
            trailer: iov[3].buffer.length,
        })
    }

    /// Seals the message that lies in `token` after `lengths.header` bytes
    /// and before its last `lengths.padding + lengths.trailer` bytes, in
    /// place, and writes the header, the padding and the trailer around
    /// it, so that `token` becomes what [`Context::wrap`] gives for that
    /// message. `lengths` must be what [`Context::wrap_lengths`] gave for
    /// the message's length under the same `confidential`. Returns whether
    /// the message was encrypted. A token shorter than its lengths is a
    /// calling error.
    pub fn wrap_in_place(
        &mut self,
        confidential: bool,
        lengths: WrapLengths,
        token: &mut [u8],
    ) -> Result<bool> {
        let message = message_len(&lengths, token.len())?;
        let (header, rest) = token.split_at_mut(lengths.header);
        let (data, rest) = rest.split_at_mut(message);
        let (padding, trailer) = rest.split_at_mut(lengths.padding);
        let mut iov = [
            iov(ffi::GSS_IOV_BUFFER_TYPE_HEADER, header.as_mut_ptr(), header.len()),
            iov(ffi::GSS_IOV_BUFFER_TYPE_DATA, data.as_mut_ptr(), data.len()),
            iov(
                ffi::GSS_IOV_BUFFER_TYPE_PADDING,
                padding.as_mut_ptr(),
                padding.len(),
            ),
            iov(
                ffi::GSS_IOV_BUFFER_TYPE_TRAILER,
                trailer.as_mut_ptr(),
                trailer.len(),
            ),
        ];
        let mut sealed: c_int = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, an out-parameter, and four descriptors
        // borrowing disjoint parts of `token` for this call, each rewritten
        // within its own length.
        let major = unsafe {
            ffi::gss_wrap_iov(
                &mut minor,
                self.raw,
                c_int::from(confidential),
                ffi::GSS_C_QOP_DEFAULT,
                &mut sealed,
                iov.as_mut_ptr(),
                4,
            )
        };
        check(major, minor, self.mech.as_ref())?;
        Ok(sealed != 0)
    }

    /// Opens a token GSS_Wrap made where it stands, so that no copy of the
    /// message is made. The message then lies inside `token` at the range
    /// returned, and the rest of `token` is spent. A token that was not
    /// made under this context, or was changed, is an error whose routine
    /// is `BAD_SIG` or `DEFECTIVE_TOKEN`. A token that is refused is burned,
    /// since the library may have opened it in place before it refused it.
    pub fn unwrap_in_place(&mut self, token: &mut [u8]) -> Result<Opened> {
        let mut iov = [
            iov(ffi::GSS_IOV_BUFFER_TYPE_STREAM, token.as_mut_ptr(), token.len()),
            iov(ffi::GSS_IOV_BUFFER_TYPE_DATA, std::ptr::null_mut(), 0),
        ];
        let mut sealed: c_int = 0;
        let mut qop: ffi::gss_qop_t = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: live context, two out-parameters, a descriptor borrowing
        // `token` for this call and rewritten within its length, and a
        // descriptor the library points into `token` or, when it chose to
        // allocate, fills with a copy released below.
        let major =
            unsafe { ffi::gss_unwrap_iov(&mut minor, self.raw, &mut sealed, &mut qop, iov.as_mut_ptr(), 2) };
        if let Err(error) = check_token(major, minor, self.mech.as_ref()) {
            burn(token);
            return Err(error);
        }
        let data = &iov[1];
        let len = data.buffer.length;
        if data.buffer.value.is_null() {
            if len != 0 {
                return Err(Error::refused(
                    RoutineError::FAILURE,
                    &format!("the library opened a token to {len} bytes it did not place"),
                ));
            }
            return Ok(Opened {
                message: 0..0,
                confidential: sealed != 0,
                qop,
            });
        }
        let inside = (data.type_ & ffi::GSS_IOV_BUFFER_FLAG_ALLOCATED == 0)
            .then(|| {
                let start = (data.buffer.value as usize).checked_sub(token.as_ptr() as usize)?;
                (start.checked_add(len)? <= token.len()).then_some(start)
            })
            .flatten();
        let message = match inside {
            Some(start) => start..start + len,
            None => {
                let copied = len.min(token.len());
                let value = data.buffer.value.cast::<u8>();
                // SAFETY: a non-null buffer the library filled with `len`
                // bytes, read, burned, and released once with the paired
                // call.
                unsafe {
                    let copy = std::slice::from_raw_parts(value, len);
                    token[..copied].copy_from_slice(&copy[..copied]);
                    scrub(value, len);
                    ffi::gss_release_iov_buffer(&mut minor, iov.as_mut_ptr(), 2);
                }
                if copied != len {
                    return Err(Error::synthetic(
                        3 << ffi::GSS_C_CALLING_ERROR_OFFSET,
                        format!("a message of {len} bytes from a token of {}", token.len()),
                    ));
                }
                0..len
            }
        };
        Ok(Opened {
            message,
            confidential: sealed != 0,
            qop,
        })
    }
}

fn iov(kind: ffi::OM_uint32, bytes: *mut u8, len: usize) -> ffi::gss_iov_buffer_desc {
    ffi::gss_iov_buffer_desc {
        type_: kind,
        buffer: ffi::gss_buffer_desc {
            length: len,
            value: bytes.cast(),
        },
    }
}

/// The bytes a sealed token needs around its message, from
/// [`Context::wrap_lengths`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WrapLengths {
    /// The bytes before the message.
    pub header: usize,
    /// The bytes after the message and before the trailer.
    pub padding: usize,
    /// The bytes at the end.
    pub trailer: usize,
}

impl WrapLengths {
    /// The length of the token that seals a message of `message` bytes.
    pub fn token_len(&self, message: usize) -> usize {
        self.header + message + self.padding + self.trailer
    }
}

/// What [`Context::unwrap_in_place`] found in a token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Opened {
    /// Where the message now lies in the token.
    pub message: Range<usize>,
    /// Whether the message was encrypted in the token.
    pub confidential: bool,
    /// The quality of protection the token was made under, as the
    /// mechanism numbers it.
    pub qop: u32,
}

/// What [`Context::unwrap`] found in a token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unwrapped {
    /// The message the token carried.
    pub message: Vec<u8>,
    /// Whether the message was encrypted in the token.
    pub confidential: bool,
    /// The quality of protection the token was made under, as the
    /// mechanism numbers it.
    pub qop: u32,
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: the context is owned and deleted exactly once, without asking
        // for an output token.
        unsafe {
            let mut minor: ffi::OM_uint32 = 0;
            ffi::gss_delete_sec_context(&mut minor, &mut self.raw, std::ptr::null_mut());
        }
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("source", &self.source)
            .field("mechanism", &self.mech)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

fn message_len(lengths: &WrapLengths, token: usize) -> Result<usize> {
    lengths
        .header
        .checked_add(lengths.padding)
        .and_then(|around| around.checked_add(lengths.trailer))
        .and_then(|around| token.checked_sub(around))
        .ok_or_else(|| {
            Error::synthetic(
                3 << ffi::GSS_C_CALLING_ERROR_OFFSET,
                format!("a token of {token} bytes that holds no message under {lengths:?}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_holds_its_lengths_or_is_refused() {
        let lengths = |header, padding, trailer| WrapLengths {
            header,
            padding,
            trailer,
        };
        assert_eq!(message_len(&lengths(16, 1, 12), 40).unwrap(), 11);
        assert_eq!(message_len(&lengths(16, 1, 12), 29).unwrap(), 0);
        for (lengths, token) in [
            (lengths(16, 1, 12), 28),
            (lengths(usize::MAX, 1, 0), 64),
            (lengths(1, usize::MAX, 1), 64),
            (lengths(0, 1, usize::MAX), 64),
        ] {
            let err = message_len(&lengths, token).unwrap_err();
            assert_eq!(err.major() >> ffi::GSS_C_CALLING_ERROR_OFFSET, 3, "{lengths:?}");
        }
    }
}
