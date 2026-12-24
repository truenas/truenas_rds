// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The controls of server-side sorting (RFC 2891), of virtual list views (draft-ietf-ldapext-ldapv3-vlv-09),
//! of dereferencing (draft-masarati-ldap-deref-00), of content synchronization (RFC 4533) and of the password
//! policy (draft-behera-ldap-password-policy-11), and the Sync Info Message of RFC 4533 §2.5.
//!
//! Each element is BER under the restrictions of RFC 4511 §5.1, with implicit tags. A value that is its
//! DEFAULT is left out, and a decoder takes it either way.

use std::borrow::Cow;

use crate::ber::{Node, Reader, tag};
use crate::error::{Error, Result};
use crate::message::{Bytes, Control, MAX_INT, PartialAttribute, ResultCode, Str, skip_rest, str_node, utf8};

/// The OID of the sort request control, RFC 2891 §1.1.
pub const SORT_REQUEST: &str = "1.2.840.113556.1.4.473";
/// The OID of the sort response control, RFC 2891 §1.2.
pub const SORT_RESPONSE: &str = "1.2.840.113556.1.4.474";
/// The OID of the virtual list view request control, draft-ietf-ldapext-ldapv3-vlv-09 §6.1.
pub const VLV_REQUEST: &str = "2.16.840.1.113730.3.4.9";
/// The OID of the virtual list view response control, draft-ietf-ldapext-ldapv3-vlv-09 §6.2.
pub const VLV_RESPONSE: &str = "2.16.840.1.113730.3.4.10";
/// The OID of the dereference control under OpenLDAP's experimental arc, draft-masarati-ldap-deref-00 §4.
pub const DEREF: &str = "1.3.6.1.4.1.4203.666.5.16";
/// The OID of the Sync Request Control, RFC 4533 §2.2.
pub const SYNC_REQUEST: &str = "1.3.6.1.4.1.4203.1.9.1.1";
/// The OID of the Sync State Control, RFC 4533 §2.3.
pub const SYNC_STATE: &str = "1.3.6.1.4.1.4203.1.9.1.2";
/// The OID of the Sync Done Control, RFC 4533 §2.4.
pub const SYNC_DONE: &str = "1.3.6.1.4.1.4203.1.9.1.3";
/// The `responseName` of the Sync Info Message, RFC 4533 §2.5.
pub const SYNC_INFO: &str = "1.3.6.1.4.1.4203.1.9.1.4";
/// e-syncRefreshRequired, RFC 4533 §2.6: the server cannot update the client's content from its cookie, and
/// the client must ask for the whole content again.
pub const SYNC_REFRESH_REQUIRED: ResultCode = ResultCode(4096);

/// The OID of the password policy request and response controls, draft-behera-ldap-password-policy-11 §6.1
/// and §6.2.
pub const PASSWORD_POLICY: &str = "1.3.6.1.4.1.42.2.27.8.5.1";

const CONTEXT_0: u8 = 0x80;
const CONTEXT_1: u8 = 0x81;
const CONSTRUCTED_0: u8 = 0xa0;
const CONSTRUCTED_1: u8 = 0xa1;
const CONSTRUCTED_2: u8 = 0xa2;
const CONSTRUCTED_3: u8 = 0xa3;
const UUID_LEN: usize = 16;

fn control(oid: &'static str, critical: bool, value: Node<'_>) -> Control<'static> {
    Control {
        oid: Cow::Borrowed(oid),
        critical,
        value: Some(Cow::Owned(value.encode())),
    }
}

fn value_of<'a>(controls: &'a [Control<'_>], oid: &str) -> Option<Result<&'a [u8]>> {
    let control = controls.iter().find(|control| control.oid == oid)?;
    Some(
        control
            .value
            .as_deref()
            .ok_or(Error::Malformed("a control that has no value")),
    )
}

fn sequence<'a>(value: &'a [u8], what: &'static str) -> Result<Reader<'a>> {
    let mut outer = Reader::new(value);
    let r = outer.constructed(tag::SEQUENCE, what)?;
    outer.finish("bytes after a control's value")?;
    Ok(r)
}

fn count(value: i64, what: &'static str) -> Result<i32> {
    i32::try_from(value)
        .ok()
        .filter(|value| (0..=MAX_INT).contains(&i64::from(*value)))
        .ok_or(Error::Malformed(what))
}

fn result_code(value: i64, what: &'static str) -> Result<ResultCode> {
    u32::try_from(value)
        .map(ResultCode)
        .map_err(|_| Error::Malformed(what))
}

/// A key of the sort request control, RFC 2891 §1.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortKey<'a> {
    /// The `attributeType`, an attribute description.
    pub attribute: Str<'a>,
    /// The `orderingRule`, or the attribute's own ordering rule where it is `None`.
    pub ordering_rule: Option<Str<'a>>,
    /// The `reverseOrder`.
    pub reverse: bool,
}

/// The sort request control of RFC 2891 §1.1, whose SortKeyList holds `keys` from the highest precedence to
/// the lowest. A list without a key is [`Error::Refused`], since the server needs at least one.
pub fn sort(keys: &[SortKey<'_>], critical: bool) -> Result<Control<'static>> {
    if keys.is_empty() {
        return Err(Error::Refused("a sort key list without a key"));
    }
    let keys = keys
        .iter()
        .map(|key| {
            let mut fields = vec![str_node(tag::OCTET_STRING, &key.attribute)];
            if let Some(rule) = &key.ordering_rule {
                fields.push(str_node(CONTEXT_0, rule));
            }
            if key.reverse {
                fields.push(Node::boolean(CONTEXT_1, true));
            }
            Node::Constructed(tag::SEQUENCE, fields)
        })
        .collect();
    Ok(control(
        SORT_REQUEST,
        critical,
        Node::Constructed(tag::SEQUENCE, keys),
    ))
}

/// The sort response control's SortResult, RFC 2891 §1.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortResult<'a> {
    /// The `sortResult`, whose values are those of the result codes of RFC 4511.
    pub result: ResultCode,
    /// The `attributeType` that the result is about, where the server names one.
    pub attribute: Option<Str<'a>>,
}

impl<'a> SortResult<'a> {
    /// The value of a sort response control.
    pub fn decode(value: &'a [u8]) -> Result<SortResult<'a>> {
        let mut r = sequence(value, "a sort result")?;
        let result = result_code(
            r.integer(tag::ENUMERATED, "a sort result's code")?,
            "a sort result's code",
        )?;
        let attribute = r
            .optional(CONTEXT_0)?
            .map(|name| utf8(name, "a sort result's attribute"))
            .transpose()?;
        skip_rest(r)?;
        Ok(SortResult { result, attribute })
    }

    /// The sort response control among `controls`, decoded, or `None` where there is none.
    pub fn find(controls: &'a [Control<'_>]) -> Option<Result<SortResult<'a>>> {
        value_of(controls, SORT_RESPONSE).map(|value| value.and_then(SortResult::decode))
    }
}

/// The `target` of a virtual list view request, draft-ietf-ldapext-ldapv3-vlv-09 §6.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VlvTarget<'a> {
    /// `byOffset`: the target by its place among the sorted entries.
    ByOffset {
        /// The target's place among the sorted entries, counted from 1.
        offset: i32,
        /// The client's estimate of how many entries there are, or 0 where it has none.
        content_count: i32,
    },
    /// `greaterThanOrEqual`: the first entry whose first sort key is at least this value.
    GreaterThanOrEqual(Bytes<'a>),
}

/// The virtual list view request control, draft-ietf-ldapext-ldapv3-vlv-09 §6.1. A search that carries it
/// must carry the sort request control as well.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlvRequest<'a> {
    /// The `beforeCount`, how many entries to send before the target.
    pub before: i32,
    /// The `afterCount`, how many entries to send after it.
    pub after: i32,
    /// The entry that the view is around, by its place or by its first sort key.
    pub target: VlvTarget<'a>,
    /// The `contextID` that the server's last response gave, where it gave one.
    pub context: Option<Bytes<'a>>,
}

impl VlvRequest<'_> {
    /// The control that carries this request. A count below its range is [`Error::Refused`]. The counts start
    /// at 0 and the offset at 1.
    pub fn control(&self, critical: bool) -> Result<Control<'static>> {
        let at_least = |value: i32, low: i32| (value >= low).then_some(value);
        let before = at_least(self.before, 0).ok_or(Error::Refused("a beforeCount below 0"))?;
        let after = at_least(self.after, 0).ok_or(Error::Refused("an afterCount below 0"))?;
        let target = match &self.target {
            VlvTarget::ByOffset {
                offset,
                content_count,
            } => {
                let offset = at_least(*offset, 1).ok_or(Error::Refused("an offset below 1"))?;
                let content_count =
                    at_least(*content_count, 0).ok_or(Error::Refused("a contentCount below 0"))?;
                Node::Constructed(
                    CONSTRUCTED_0,
                    vec![
                        Node::integer(tag::INTEGER, offset.into()),
                        Node::integer(tag::INTEGER, content_count.into()),
                    ],
                )
            }
            VlvTarget::GreaterThanOrEqual(value) => Node::octets(CONTEXT_1, value),
        };
        let mut fields = vec![
            Node::integer(tag::INTEGER, before.into()),
            Node::integer(tag::INTEGER, after.into()),
            target,
        ];
        if let Some(context) = &self.context {
            fields.push(Node::octets(tag::OCTET_STRING, context));
        }
        Ok(control(
            VLV_REQUEST,
            critical,
            Node::Constructed(tag::SEQUENCE, fields),
        ))
    }
}

/// The virtual list view response control, draft-ietf-ldapext-ldapv3-vlv-09 §6.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlvResponse<'a> {
    /// The `targetPosition`, the target's place in the list.
    pub target_position: i32,
    /// The `contentCount`, the server's count of the list.
    pub content_count: i32,
    /// The `virtualListViewResult`, whose values are those of the result codes of RFC 4511.
    pub result: ResultCode,
    /// The `contextID` for the next request, where the server gives one.
    pub context: Option<Bytes<'a>>,
}

impl<'a> VlvResponse<'a> {
    /// The value of a virtual list view response control.
    pub fn decode(value: &'a [u8]) -> Result<VlvResponse<'a>> {
        let mut r = sequence(value, "a virtual list view response")?;
        let target_position = count(
            r.integer(tag::INTEGER, "a targetPosition")?,
            "a targetPosition outside 0 to maxInt",
        )?;
        let content_count = count(
            r.integer(tag::INTEGER, "a contentCount")?,
            "a contentCount outside 0 to maxInt",
        )?;
        let result = result_code(
            r.integer(tag::ENUMERATED, "a virtualListViewResult")?,
            "a virtualListViewResult",
        )?;
        let context = r.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
        skip_rest(r)?;
        Ok(VlvResponse {
            target_position,
            content_count,
            result,
            context,
        })
    }

    /// The virtual list view response control among `controls`, decoded, or `None` where there is none.
    pub fn find(controls: &'a [Control<'_>]) -> Option<Result<VlvResponse<'a>>> {
        value_of(controls, VLV_RESPONSE).map(|value| value.and_then(VlvResponse::decode))
    }
}

/// A DerefSpec of draft-masarati-ldap-deref-00 §2.2: an attribute of DN syntax, and the attributes to give of
/// each entry that its values name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerefSpec<'a> {
    /// The `derefAttr`.
    pub attribute: Str<'a>,
    /// The attributes to give of each entry that a value of `attribute` names.
    pub attributes: Vec<Str<'a>>,
}

/// The dereference request control of draft-masarati-ldap-deref-00 §2.2. Specs that name the same `derefAttr`
/// twice are [`Error::Refused`], since each must be unique. A spec that names no attributes is refused too,
/// since a server refuses the whole search for one, although the draft's `AttributeList` may be empty.
pub fn deref(specs: &[DerefSpec<'_>], critical: bool) -> Result<Control<'static>> {
    if specs.iter().any(|spec| spec.attributes.is_empty()) {
        return Err(Error::Refused("a dereference that names no attributes"));
    }
    for (at, spec) in specs.iter().enumerate() {
        if specs[..at]
            .iter()
            .any(|earlier| earlier.attribute.eq_ignore_ascii_case(&spec.attribute))
        {
            return Err(Error::Refused("a dereference attribute named twice"));
        }
    }
    let specs = specs
        .iter()
        .map(|spec| {
            Node::Constructed(
                tag::SEQUENCE,
                vec![
                    str_node(tag::OCTET_STRING, &spec.attribute),
                    Node::Constructed(
                        tag::SEQUENCE,
                        spec.attributes
                            .iter()
                            .map(|name| str_node(tag::OCTET_STRING, name))
                            .collect(),
                    ),
                ],
            )
        })
        .collect();
    Ok(control(DEREF, critical, Node::Constructed(tag::SEQUENCE, specs)))
}

/// A DerefRes of draft-masarati-ldap-deref-00 §2.3, which an entry's dereference response control holds one
/// of for each value of each dereference attribute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerefRes<'a> {
    /// The `derefAttr`.
    pub attribute: Str<'a>,
    /// The `derefVal`, the DN that the value names.
    pub dn: Str<'a>,
    /// The `attrVals` of the entry that the DN names, empty where the server gives none, as for a dangling DN
    /// or one that the client may not read.
    pub values: Vec<PartialAttribute<'a>>,
}

impl<'a> DerefRes<'a> {
    /// The value of a dereference response control, its DerefRes in order.
    pub fn decode(value: &'a [u8]) -> Result<Vec<DerefRes<'a>>> {
        let mut r = sequence(value, "a dereference response")?;
        let mut results = Vec::new();
        while !r.is_empty() {
            let mut fields = r.constructed(tag::SEQUENCE, "a DerefRes")?;
            let attribute = utf8(fields.expect(tag::OCTET_STRING, "a derefAttr")?, "a derefAttr")?;
            let dn = utf8(fields.expect(tag::OCTET_STRING, "a derefVal")?, "a derefVal")?;
            let mut values = Vec::new();
            if let Some(list) = fields.optional(CONSTRUCTED_0)? {
                let mut list = Reader::new(list);
                while !list.is_empty() {
                    values.push(PartialAttribute::decode(
                        list.expect(tag::SEQUENCE, "a dereferenced attribute")?,
                        false,
                    )?);
                }
            }
            skip_rest(fields)?;
            results.push(DerefRes {
                attribute,
                dn,
                values,
            });
        }
        Ok(results)
    }

    /// The dereference response control among `controls`, those of an entry, decoded, or `None` where there
    /// is none.
    pub fn find(controls: &'a [Control<'_>]) -> Option<Result<Vec<DerefRes<'a>>>> {
        value_of(controls, DEREF).map(|value| value.and_then(DerefRes::decode))
    }
}

/// The `mode` of a sync request, RFC 4533 §2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncMode {
    /// `refreshOnly` (1): the content as of now, and then the search ends.
    RefreshOnly,
    /// `refreshAndPersist` (3): the content as of now, and then each change as it is made, until the search
    /// is abandoned.
    RefreshAndPersist,
}

/// The Sync Request Control, RFC 4533 §2.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncRequest<'a> {
    /// Whether the search ends after the content as of now or goes on with each change.
    pub mode: SyncMode,
    /// The `cookie` of the client's content, or none for the whole content.
    pub cookie: Option<Bytes<'a>>,
    /// The `reloadHint`.
    pub reload_hint: bool,
}

impl SyncRequest<'_> {
    /// The control that carries this request.
    pub fn control(&self, critical: bool) -> Control<'static> {
        let mode = match self.mode {
            SyncMode::RefreshOnly => 1,
            SyncMode::RefreshAndPersist => 3,
        };
        let mut fields = vec![Node::integer(tag::ENUMERATED, mode)];
        if let Some(cookie) = &self.cookie {
            fields.push(Node::octets(tag::OCTET_STRING, cookie));
        }
        if self.reload_hint {
            fields.push(Node::boolean(tag::BOOLEAN, true));
        }
        control(SYNC_REQUEST, critical, Node::Constructed(tag::SEQUENCE, fields))
    }
}

/// The `state` of a Sync State Control, RFC 4533 §2.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncStateKind {
    /// `present` (0): the entry is unchanged in the client's content.
    Present,
    /// `add` (1).
    Add,
    /// `modify` (2).
    Modify,
    /// `delete` (3).
    Delete,
}

/// The Sync State Control of an entry or a reference, RFC 4533 §2.3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncState<'a> {
    /// Whether the entry is present, added, modified or deleted in the server's content.
    pub state: SyncStateKind,
    /// The `entryUUID`, the 16 bytes of the entry's UUID.
    pub entry_uuid: [u8; UUID_LEN],
    /// The `cookie`, where the server gives one.
    pub cookie: Option<Bytes<'a>>,
}

impl<'a> SyncState<'a> {
    /// The value of a Sync State Control. A state other than the four of RFC 4533 §2.3 and a UUID other than
    /// 16 bytes are [`Error::Malformed`].
    pub fn decode(value: &'a [u8]) -> Result<SyncState<'a>> {
        let mut r = sequence(value, "a sync state")?;
        let state = match r.integer(tag::ENUMERATED, "a sync state's state")? {
            0 => SyncStateKind::Present,
            1 => SyncStateKind::Add,
            2 => SyncStateKind::Modify,
            3 => SyncStateKind::Delete,
            _ => return Err(Error::Malformed("a sync state that RFC 4533 does not define")),
        };
        let entry_uuid = uuid(r.expect(tag::OCTET_STRING, "an entryUUID")?)?;
        let cookie = r.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
        skip_rest(r)?;
        Ok(SyncState {
            state,
            entry_uuid,
            cookie,
        })
    }

    /// The Sync State Control among `controls`, those of an entry or a reference, decoded, or `None` where
    /// there is none.
    pub fn find(controls: &'a [Control<'_>]) -> Option<Result<SyncState<'a>>> {
        value_of(controls, SYNC_STATE).map(|value| value.and_then(SyncState::decode))
    }
}

/// The Sync Done Control of a search's done, RFC 4533 §2.4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncDone<'a> {
    /// The `cookie` of the content that the client now holds, where the server gives one.
    pub cookie: Option<Bytes<'a>>,
    /// The `refreshDeletes`: the entries that left the content were sent as deletes, and those not sent are
    /// still there.
    pub refresh_deletes: bool,
}

impl<'a> SyncDone<'a> {
    /// The value of a Sync Done Control.
    pub fn decode(value: &'a [u8]) -> Result<SyncDone<'a>> {
        let mut r = sequence(value, "a sync done")?;
        let cookie = r.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
        let refresh_deletes = optional_boolean(&mut r, "a refreshDeletes")?.unwrap_or(false);
        skip_rest(r)?;
        Ok(SyncDone {
            cookie,
            refresh_deletes,
        })
    }

    /// The Sync Done Control among `controls`, those of a search's done, decoded, or `None` where there is
    /// none.
    pub fn find(controls: &'a [Control<'_>]) -> Option<Result<SyncDone<'a>>> {
        value_of(controls, SYNC_DONE).map(|value| value.and_then(SyncDone::decode))
    }
}

/// The syncInfoValue of a Sync Info Message, RFC 4533 §2.5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncInfo<'a> {
    /// `newcookie`, `[0]`.
    NewCookie(Bytes<'a>),
    /// `refreshDelete`, `[1]`, the refresh stage that sends deletes, and whether it is done, which it is by
    /// default.
    RefreshDelete {
        /// The `cookie` of the client's content once the stage is applied, where the server gives one.
        cookie: Option<Bytes<'a>>,
        /// The `refreshDone`.
        done: bool,
    },
    /// `refreshPresent`, `[2]`, the refresh stage that sends what is present, and whether it is done, which
    /// it is by default.
    RefreshPresent {
        /// The `cookie` of the client's content once the stage is applied, where the server gives one.
        cookie: Option<Bytes<'a>>,
        /// The `refreshDone`.
        done: bool,
    },
    /// `syncIdSet`, `[3]`, the UUIDs of entries that are all deleted where `refresh_deletes` is true and all
    /// present where it is false.
    IdSet {
        /// The `cookie` of the client's content once the set is applied, where the server gives one.
        cookie: Option<Bytes<'a>>,
        /// The `refreshDeletes`.
        refresh_deletes: bool,
        /// The `syncUUIDs`, each the 16 bytes of an entry's UUID.
        uuids: Vec<[u8; UUID_LEN]>,
    },
}

impl<'a> SyncInfo<'a> {
    /// The `responseValue` of a Sync Info Message, an intermediate response named [`SYNC_INFO`]. A choice
    /// that RFC 4533 does not define is [`Error::Malformed`].
    pub fn decode(value: &'a [u8]) -> Result<SyncInfo<'a>> {
        let mut outer = Reader::new(value);
        let (choice, contents) = outer.element()?;
        outer.finish("bytes after a sync info value")?;
        let refresh = |contents: &'a [u8]| -> Result<(Option<Bytes<'a>>, bool)> {
            let mut r = Reader::new(contents);
            let cookie = r.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
            let done = optional_boolean(&mut r, "a refreshDone")?.unwrap_or(true);
            skip_rest(r)?;
            Ok((cookie, done))
        };
        match choice {
            CONTEXT_0 => Ok(SyncInfo::NewCookie(Cow::Borrowed(contents))),
            CONSTRUCTED_1 => {
                let (cookie, done) = refresh(contents)?;
                Ok(SyncInfo::RefreshDelete { cookie, done })
            }
            CONSTRUCTED_2 => {
                let (cookie, done) = refresh(contents)?;
                Ok(SyncInfo::RefreshPresent { cookie, done })
            }
            CONSTRUCTED_3 => {
                let mut r = Reader::new(contents);
                let cookie = r.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
                let refresh_deletes = optional_boolean(&mut r, "a refreshDeletes")?.unwrap_or(false);
                let mut set = r.constructed(tag::SET, "a set of syncUUIDs")?;
                let mut uuids = Vec::new();
                while !set.is_empty() {
                    uuids.push(uuid(set.expect(tag::OCTET_STRING, "a syncUUID")?)?);
                }
                skip_rest(r)?;
                Ok(SyncInfo::IdSet {
                    cookie,
                    refresh_deletes,
                    uuids,
                })
            }
            _ => Err(Error::Malformed(
                "a sync info value that RFC 4533 does not define",
            )),
        }
    }
}

fn optional_boolean(r: &mut Reader<'_>, what: &'static str) -> Result<Option<bool>> {
    if r.peek_tag() == Some(tag::BOOLEAN) {
        Ok(Some(r.boolean(tag::BOOLEAN, what)?))
    } else {
        Ok(None)
    }
}

fn uuid(bytes: &[u8]) -> Result<[u8; UUID_LEN]> {
    bytes
        .try_into()
        .map_err(|_| Error::Malformed("a UUID that is not 16 bytes"))
}

/// The password policy request control, draft-behera-ldap-password-policy-11 §6.1, which has no value. A
/// server sent it answers with the response control that [`PasswordPolicy::find`] reads.
pub fn password_policy(critical: bool) -> Control<'static> {
    Control {
        oid: Cow::Borrowed(PASSWORD_POLICY),
        critical,
        value: None,
    }
}

/// The `warning` of the password policy response control, draft-behera-ldap-password-policy-11 §6.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyWarning {
    /// `timeBeforeExpiration`, the seconds until the password expires.
    TimeBeforeExpiration(i32),
    /// `graceAuthNsRemaining`, how many more times an expired password may authenticate.
    GraceAuthNsRemaining(i32),
}

/// The `error` of the password policy response control, draft-behera-ldap-password-policy-11 §6.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// `passwordExpired` (0).
    PasswordExpired,
    /// `accountLocked` (1).
    AccountLocked,
    /// `changeAfterReset` (2).
    ChangeAfterReset,
    /// `passwordModNotAllowed` (3).
    PasswordModNotAllowed,
    /// `mustSupplyOldPassword` (4).
    MustSupplyOldPassword,
    /// `insufficientPasswordQuality` (5).
    InsufficientPasswordQuality,
    /// `passwordTooShort` (6).
    PasswordTooShort,
    /// `passwordTooYoung` (7).
    PasswordTooYoung,
    /// `passwordInHistory` (8).
    PasswordInHistory,
    /// `passwordTooLong` (9).
    PasswordTooLong,
    /// A value that the draft does not name.
    Other(u32),
}

impl PolicyError {
    fn from_value(value: u32) -> PolicyError {
        match value {
            0 => PolicyError::PasswordExpired,
            1 => PolicyError::AccountLocked,
            2 => PolicyError::ChangeAfterReset,
            3 => PolicyError::PasswordModNotAllowed,
            4 => PolicyError::MustSupplyOldPassword,
            5 => PolicyError::InsufficientPasswordQuality,
            6 => PolicyError::PasswordTooShort,
            7 => PolicyError::PasswordTooYoung,
            8 => PolicyError::PasswordInHistory,
            9 => PolicyError::PasswordTooLong,
            other => PolicyError::Other(other),
        }
    }
}

/// The value of the password policy response control, draft-behera-ldap-password-policy-11 §6.2. The
/// CHOICE of `warning` is tagged `[0]` explicitly, as a CHOICE must be, and the rest implicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasswordPolicy {
    /// The warning, where the server gives one.
    pub warning: Option<PolicyWarning>,
    /// The error, where the server gives one.
    pub error: Option<PolicyError>,
}

impl PasswordPolicy {
    /// The value of a password policy response control.
    pub fn decode(value: &[u8]) -> Result<PasswordPolicy> {
        let mut r = sequence(value, "a password policy response")?;
        let warning = match r.peek_tag() {
            Some(CONSTRUCTED_0) => {
                let mut choice = r.constructed(CONSTRUCTED_0, "a password policy warning")?;
                let warning = match choice.peek_tag() {
                    Some(CONTEXT_0) => PolicyWarning::TimeBeforeExpiration(count(
                        choice.integer(CONTEXT_0, "a timeBeforeExpiration")?,
                        "a timeBeforeExpiration outside 0 to maxInt",
                    )?),
                    Some(CONTEXT_1) => PolicyWarning::GraceAuthNsRemaining(count(
                        choice.integer(CONTEXT_1, "a graceAuthNsRemaining")?,
                        "a graceAuthNsRemaining outside 0 to maxInt",
                    )?),
                    _ => return Err(Error::Malformed("a password policy warning of neither kind")),
                };
                choice.finish("bytes after a password policy warning")?;
                Some(warning)
            }
            _ => None,
        };
        let error = match r.peek_tag() {
            Some(CONTEXT_1) => {
                let value = r.integer(CONTEXT_1, "a password policy error")?;
                let value = u32::try_from(value).map_err(|_| Error::Malformed("a password policy error"))?;
                Some(PolicyError::from_value(value))
            }
            _ => None,
        };
        skip_rest(r)?;
        Ok(PasswordPolicy { warning, error })
    }

    /// The password policy response control among `controls`, decoded, or `None` where there is none.
    pub fn find(controls: &[Control<'_>]) -> Option<Result<PasswordPolicy>> {
        value_of(controls, PASSWORD_POLICY).map(|value| value.and_then(PasswordPolicy::decode))
    }
}
