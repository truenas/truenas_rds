// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! LDIF, the text form of entries and of changes to them (RFC 2849).
//!
//! A [`Reader`] gives the records of a file one at a time, and a [`Writer`] writes them. A file holds entries
//! or changes and not both. Keywords such as `dn:` and `changetype:` are read without regard to case, as RFC
//! 2234 §2.3 reads an ABNF string. `ldap-oid` is read as erratum 4377 corrects it, so it may have any number
//! of dots.
//!
//! A reader takes a file without its version line as one of version 1, which note 1 leaves to it, and takes a
//! last line that has no line separator. A value or DN that is not in base64 may hold bytes past ASCII, which
//! note 7 lets a reader take. A writer puts every such value and DN in base64 as note 4 requires, and does
//! the same with one that ends with a space as note 8 asks. It folds its lines at 76 columns.
//!
//! A value that a URL names (`:<`) is refused unless the reader was given a way to resolve it, since the file
//! chooses what is read (RFC 2849, Security Considerations).

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::iter::Peekable;

use truenas_rds_common::base64;

use crate::error::{Error, Result};
use crate::message::Control;
use crate::owned::{Attribute, Entry, Modification};

const WHAT: &str = "LDIF";
const WIDTH: usize = 76;

/// A record of an LDIF file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// An entry, which is an `ldif-attrval-record`. The lines of one attribute description give its values in
    /// the order written, wherever they are in the record.
    Entry(Entry),
    /// A change, which is an `ldif-change-record`.
    Change(ChangeRecord),
}

/// A change to the entry `dn`, with the controls to send with it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangeRecord {
    /// The DN of the entry that changes.
    pub dn: String,
    /// The controls, in the order written.
    pub controls: Vec<Control<'static>>,
    /// What the record does to the entry, which its `changetype` line names and the lines after it give.
    pub change: Change,
}

/// What a change record does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// `add`, which adds an entry of these attributes.
    Add(Vec<Attribute>),
    /// `delete`, which deletes the entry.
    Delete,
    /// `modify`, which makes these modifications in order.
    Modify(Vec<Modification>),
    /// `modrdn` or `moddn`.
    ModDn {
        /// The RDN that the entry takes, which `newrdn` gives.
        new_rdn: String,
        /// Whether the values of the old RDN are deleted, which `deleteoldrdn: 1` asks (erratum 4009).
        delete_old_rdn: bool,
        /// The DN of the new superior, under which the entry moves.
        new_superior: Option<String>,
    },
}

struct Line {
    text: Vec<u8>,
    pieces: Vec<(usize, usize)>,
}

impl Line {
    fn error(&self, offset: usize) -> Error {
        let (start, file) = self
            .pieces
            .iter()
            .rev()
            .find(|(start, _)| *start <= offset)
            .copied()
            .unwrap_or((0, 0));
        Error::Syntax {
            what: WHAT,
            at: file + offset - start,
        }
    }

    fn keyword(&self, name: &str) -> Option<usize> {
        let text = self.text.get(..name.len() + 1)?;
        (text[..name.len()].eq_ignore_ascii_case(name.as_bytes()) && text[name.len()] == b':')
            .then_some(name.len() + 1)
    }

    fn fill(&self, mut at: usize) -> usize {
        while self.text.get(at) == Some(&b' ') {
            at += 1;
        }
        at
    }

    fn end(&self, at: usize) -> Result<()> {
        if at != self.text.len() {
            return Err(self.error(at));
        }
        Ok(())
    }

    fn word(&self, at: usize, words: &[&'static str]) -> Result<&'static str> {
        let rest = &self.text[at..];
        words
            .iter()
            .copied()
            .find(|word| rest.eq_ignore_ascii_case(word.as_bytes()))
            .ok_or_else(|| self.error(at))
    }
}

type Resolve<'a> = Box<dyn FnMut(&str) -> Result<Vec<u8>> + 'a>;

/// The records of an LDIF file, in order. It ends at the first error.
pub struct Reader<'a> {
    text: &'a [u8],
    at: usize,
    started: bool,
    changes: Option<bool>,
    ended: bool,
    resolve: Option<Resolve<'a>>,
}

impl<'a> Reader<'a> {
    /// A reader of the file `text`.
    pub fn new(text: &'a [u8]) -> Reader<'a> {
        Reader {
            text,
            at: 0,
            started: false,
            changes: None,
            ended: false,
            resolve: None,
        }
    }

    /// The reader, with `resolve` giving the bytes of each value that a URL names.
    pub fn resolving(mut self, resolve: impl FnMut(&str) -> Result<Vec<u8>> + 'a) -> Reader<'a> {
        self.resolve = Some(Box::new(resolve));
        self
    }

    fn physical(&mut self) -> Option<(usize, &'a [u8])> {
        if self.at >= self.text.len() {
            return None;
        }
        let start = self.at;
        let rest = &self.text[start..];
        let (line, next) = match rest.iter().position(|&byte| byte == b'\n') {
            Some(end) => (&rest[..end], start + end + 1),
            None => (rest, self.text.len()),
        };
        self.at = next;
        Some((start, line.strip_suffix(b"\r").unwrap_or(line)))
    }

    fn logical(&mut self) -> Result<Option<Line>> {
        loop {
            let Some((start, first)) = self.physical() else {
                return Ok(None);
            };
            let mut line = Line {
                text: first.to_vec(),
                pieces: vec![(0, start)],
            };
            while !first.is_empty() && self.text.get(self.at) == Some(&b' ') {
                let (start, more) = self.physical().expect("a line that begins with a space");
                line.pieces.push((line.text.len(), start + 1));
                line.text.extend_from_slice(&more[1..]);
            }
            if line.text.first() != Some(&b'#') {
                return Ok(Some(line));
            }
        }
    }

    fn first_line(&mut self) -> Result<Option<Line>> {
        loop {
            match self.logical()? {
                Some(line) if line.text.is_empty() => continue,
                line => return Ok(line),
            }
        }
    }

    fn record(&mut self) -> Result<Option<Record>> {
        let Some(mut first) = self.first_line()? else {
            return Ok(None);
        };
        if !self.started {
            self.started = true;
            if let Some(at) = first.keyword("version") {
                let at = first.fill(at);
                if &first.text[at..] != b"1" {
                    return Err(first.error(at));
                }
                let Some(line) = self.first_line()? else {
                    return Ok(None);
                };
                first = line;
            }
        }
        let mut lines = vec![first];
        while let Some(line) = self.logical()? {
            if line.text.is_empty() {
                break;
            }
            lines.push(line);
        }
        self.build(lines).map(Some)
    }

    fn build(&mut self, lines: Vec<Line>) -> Result<Record> {
        let mut lines = lines.into_iter().peekable();
        let first = lines.next().expect("a record of a line");
        let at = first.keyword("dn").ok_or_else(|| first.error(0))?;
        let dn = distinguished(&first, at)?;
        let mut controls = Vec::new();
        while let Some(line) = lines.next_if(|line| line.keyword("control").is_some()) {
            controls.push(self.control(&line)?);
        }
        let changetype = lines.next_if(|line| line.keyword("changetype").is_some());
        if changetype.is_none() && !controls.is_empty() {
            return Err(match lines.peek() {
                Some(line) => line.error(0),
                None => first.error(first.text.len()),
            });
        }
        let changes = changetype.is_some();
        if self.changes.is_some_and(|kind| kind != changes) {
            return Err(first.error(0));
        }
        self.changes = Some(changes);
        let Some(changetype) = changetype else {
            let attributes = self.attributes(&mut lines, None)?;
            if attributes.is_empty() {
                return Err(first.error(first.text.len()));
            }
            if let Some(line) = lines.next() {
                return Err(line.error(0));
            }
            return Ok(Record::Entry(Entry { dn, attributes }));
        };
        let at = changetype.fill(changetype.keyword("changetype").expect("a changetype line"));
        let change = match changetype.word(at, &["add", "delete", "modify", "modrdn", "moddn"])? {
            "add" => {
                let attributes = self.attributes(&mut lines, None)?;
                if attributes.is_empty() {
                    return Err(changetype.error(changetype.text.len()));
                }
                Change::Add(attributes)
            }
            "delete" => Change::Delete,
            "modify" => Change::Modify(self.modifications(&mut lines)?),
            _ => {
                let new_rdn = match lines.next() {
                    Some(line) => distinguished(&line, line.keyword("newrdn").ok_or_else(|| line.error(0))?)?,
                    None => return Err(changetype.error(changetype.text.len())),
                };
                let delete_old_rdn = match lines.next() {
                    Some(line) => {
                        let at = line.fill(line.keyword("deleteoldrdn").ok_or_else(|| line.error(0))?);
                        line.word(at, &["0", "1"])? == "1"
                    }
                    None => return Err(changetype.error(changetype.text.len())),
                };
                let new_superior = match lines.next_if(|line| line.keyword("newsuperior").is_some()) {
                    Some(line) => Some(distinguished(
                        &line,
                        line.keyword("newsuperior").expect("a newsuperior line"),
                    )?),
                    None => None,
                };
                Change::ModDn {
                    new_rdn,
                    delete_old_rdn,
                    new_superior,
                }
            }
        };
        if let Some(line) = lines.next() {
            return Err(line.error(0));
        }
        Ok(Record::Change(ChangeRecord { dn, controls, change }))
    }

    fn attributes(
        &mut self,
        lines: &mut Peekable<impl Iterator<Item = Line>>,
        only: Option<&str>,
    ) -> Result<Vec<Attribute>> {
        let mut attributes: Vec<Attribute> = Vec::new();
        let mut at: HashMap<String, usize> = HashMap::new();
        while let Some(line) = lines.next_if(|line| line.text != b"-") {
            let (name, value) = self.attribute(&line)?;
            if only.is_some_and(|only| !only.eq_ignore_ascii_case(&name)) {
                return Err(line.error(0));
            }
            match at.entry(name.to_ascii_lowercase()) {
                Slot::Occupied(found) => attributes[*found.get()].values.push(value),
                Slot::Vacant(place) => {
                    place.insert(attributes.len());
                    attributes.push(Attribute {
                        name,
                        values: vec![value],
                    });
                }
            }
        }
        Ok(attributes)
    }

    fn modifications(
        &mut self,
        lines: &mut Peekable<impl Iterator<Item = Line>>,
    ) -> Result<Vec<Modification>> {
        let mut modifications = Vec::new();
        while let Some(line) = lines.next() {
            let (kind, at) = ["add", "delete", "replace"]
                .into_iter()
                .find_map(|kind| Some((kind, line.keyword(kind)?)))
                .ok_or_else(|| line.error(0))?;
            let at = line.fill(at);
            let name = description(&line, at)?;
            line.end(at + name.len())?;
            let mut values = self.attributes(lines, Some(name))?;
            match lines.next() {
                Some(dash) if dash.text == b"-" => {}
                Some(other) => return Err(other.error(0)),
                None => return Err(line.error(line.text.len())),
            }
            let attribute = Attribute {
                name: name.to_owned(),
                values: values.pop().map(|attribute| attribute.values).unwrap_or_default(),
            };
            modifications.push(match kind {
                "add" => Modification::Add(attribute),
                "delete" => Modification::Delete(attribute),
                _ => Modification::Replace(attribute),
            });
        }
        Ok(modifications)
    }

    fn attribute(&mut self, line: &Line) -> Result<(String, Vec<u8>)> {
        let name = description(line, 0)?;
        if line.text.get(name.len()) != Some(&b':') {
            return Err(line.error(name.len()));
        }
        let name = name.to_owned();
        let value = self.value(line, name.len() + 1)?;
        Ok((name, value))
    }

    fn value(&mut self, line: &Line, at: usize) -> Result<Vec<u8>> {
        match line.text.get(at) {
            Some(b'<') => {
                let at = line.fill(at + 1);
                let url = std::str::from_utf8(&line.text[at..]).map_err(|_| line.error(at))?;
                match self.resolve.as_mut() {
                    Some(resolve) => resolve(url),
                    None => Err(Error::Refused(
                        "a value that a URL names, with nothing to resolve it",
                    )),
                }
            }
            _ => inline(line, at),
        }
    }

    fn control(&mut self, line: &Line) -> Result<Control<'static>> {
        let start = line.fill(line.keyword("control").expect("a control line"));
        let oid = ldap_oid(&line.text[start..]);
        if oid == 0 {
            return Err(line.error(start));
        }
        let mut at = start + oid;
        let mut critical = false;
        if line.text.get(at) == Some(&b' ') {
            at = line.fill(at);
            let word = line.text[at..].iter().take_while(|&&byte| byte != b':').count();
            critical = match &line.text[at..at + word] {
                word if word.eq_ignore_ascii_case(b"true") => true,
                word if word.eq_ignore_ascii_case(b"false") => false,
                _ => return Err(line.error(at)),
            };
            at += word;
        }
        let value = match line.text.get(at) {
            Some(b':') => Some(Cow::Owned(self.value(line, at + 1)?)),
            _ => {
                line.end(at)?;
                None
            }
        };
        let oid =
            String::from_utf8(line.text[start..start + oid].to_vec()).expect("an OID of digits and dots");
        Ok(Control {
            oid: Cow::Owned(oid),
            critical,
            value,
        })
    }
}

impl std::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("at", &self.at)
            .field("resolving", &self.resolve.is_some())
            .finish_non_exhaustive()
    }
}

impl Iterator for Reader<'_> {
    type Item = Result<Record>;

    fn next(&mut self) -> Option<Result<Record>> {
        if self.ended {
            return None;
        }
        let record = self.record().transpose();
        if !matches!(record, Some(Ok(_))) {
            self.ended = true;
        }
        record
    }
}

fn ldap_oid(text: &[u8]) -> usize {
    let digits = |at: usize| text[at..].iter().take_while(|byte| byte.is_ascii_digit()).count();
    let mut at = digits(0);
    if at == 0 {
        return 0;
    }
    while text.get(at) == Some(&b'.') && digits(at + 1) > 0 {
        at += 1 + digits(at + 1);
    }
    at
}

fn description(line: &Line, at: usize) -> Result<&str> {
    let text = &line.text[at..];
    let mut length = match text.first() {
        Some(byte) if byte.is_ascii_alphabetic() => {
            1 + text[1..]
                .iter()
                .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'-')
                .count()
        }
        _ => ldap_oid(text),
    };
    if length == 0 {
        return Err(line.error(at));
    }
    while text.get(length) == Some(&b';') {
        let option = text[length + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_alphanumeric() || **byte == b'-')
            .count();
        if option == 0 {
            return Err(line.error(at + length + 1));
        }
        length += 1 + option;
    }
    Ok(std::str::from_utf8(&text[..length]).expect("an ASCII attribute description"))
}

fn safe(line: &Line, at: usize) -> Result<()> {
    if let Some(&first) = line.text.get(at)
        && matches!(first, b' ' | b':' | b'<')
    {
        return Err(line.error(at));
    }
    match line.text[at..]
        .iter()
        .position(|&byte| matches!(byte, 0 | b'\r' | b'\n'))
    {
        Some(offset) => Err(line.error(at + offset)),
        None => Ok(()),
    }
}

fn distinguished(line: &Line, at: usize) -> Result<String> {
    String::from_utf8(inline(line, at)?).map_err(|_| line.error(at))
}

fn inline(line: &Line, at: usize) -> Result<Vec<u8>> {
    match line.text.get(at) {
        Some(b':') => {
            let at = line.fill(at + 1);
            base64::decode(&line.text[at..]).ok_or_else(|| line.error(at))
        }
        _ => {
            let at = line.fill(at);
            safe(line, at)?;
            Ok(line.text[at..].to_vec())
        }
    }
}

/// Writes records as an LDIF file, which begins with the version line.
#[derive(Debug)]
pub struct Writer {
    out: Vec<u8>,
    changes: Option<bool>,
}

impl Default for Writer {
    fn default() -> Writer {
        Writer::new()
    }
}

impl Writer {
    /// A writer of a file that holds nothing yet but its version line.
    pub fn new() -> Writer {
        Writer {
            out: b"version: 1\n".to_vec(),
            changes: None,
        }
    }

    /// Write `record` after those written before it, which must be of its kind. A record that LDIF cannot
    /// hold is refused, and nothing of it is written. That is an entry or an add with no attributes or with
    /// an attribute of no values, and an attribute description or a control's OID outside the grammar. An
    /// entry whose first attribute is `changetype` or `control`, whatever its case, is refused too, since a
    /// reader takes that line for the start of a change record.
    pub fn write(&mut self, record: &Record) -> Result<()> {
        let changes = matches!(record, Record::Change(_));
        if self.changes.is_some_and(|kind| kind != changes) {
            return Err(Error::Refused("a file of both entries and changes"));
        }
        let mut lines = Vec::new();
        match record {
            Record::Entry(entry) => {
                if entry.attributes.first().is_some_and(|first| {
                    ["changetype", "control"]
                        .iter()
                        .any(|keyword| first.name.eq_ignore_ascii_case(keyword))
                }) {
                    return Err(Error::Refused(
                        "an entry whose first attribute LDIF reads as a change",
                    ));
                }
                put(&mut lines, "dn", entry.dn.as_bytes());
                put_attributes(&mut lines, &entry.attributes)?;
            }
            Record::Change(record) => put_change(&mut lines, record)?,
        }
        if self.changes.is_some() {
            self.out.push(b'\n');
        }
        self.out.extend_from_slice(&lines);
        self.changes = Some(changes);
        Ok(())
    }

    /// What has been written since the last take, so that a long file need not be held whole.
    pub fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }
}

fn put_attributes(lines: &mut Vec<u8>, attributes: &[Attribute]) -> Result<()> {
    if attributes.is_empty() {
        return Err(Error::Refused("a record of no attributes"));
    }
    for attribute in attributes {
        if attribute.values.is_empty() {
            return Err(Error::Refused("an attribute of no values"));
        }
        checked(&attribute.name)?;
        for value in &attribute.values {
            put(lines, &attribute.name, value);
        }
    }
    Ok(())
}

fn put_change(lines: &mut Vec<u8>, record: &ChangeRecord) -> Result<()> {
    put(lines, "dn", record.dn.as_bytes());
    for control in &record.controls {
        if ldap_oid(control.oid.as_bytes()) != control.oid.len() || control.oid.is_empty() {
            return Err(Error::Refused("a control whose OID LDIF cannot write"));
        }
        let mut line = format!("control: {}", control.oid).into_bytes();
        if control.critical {
            line.extend_from_slice(b" true");
        }
        if let Some(value) = &control.value {
            line.extend_from_slice(&value_spec(value));
        }
        fold(lines, &line);
    }
    match &record.change {
        Change::Add(attributes) => {
            fold(lines, b"changetype: add");
            put_attributes(lines, attributes)?;
        }
        Change::Delete => fold(lines, b"changetype: delete"),
        Change::Modify(modifications) => {
            fold(lines, b"changetype: modify");
            for modification in modifications {
                let (kind, attribute) = match modification {
                    Modification::Add(attribute) => ("add", attribute),
                    Modification::Delete(attribute) => ("delete", attribute),
                    Modification::Replace(attribute) => ("replace", attribute),
                };
                checked(&attribute.name)?;
                fold(lines, format!("{kind}: {}", attribute.name).as_bytes());
                for value in &attribute.values {
                    put(lines, &attribute.name, value);
                }
                fold(lines, b"-");
            }
        }
        Change::ModDn {
            new_rdn,
            delete_old_rdn,
            new_superior,
        } => {
            fold(lines, b"changetype: modrdn");
            put(lines, "newrdn", new_rdn.as_bytes());
            fold(
                lines,
                if *delete_old_rdn {
                    b"deleteoldrdn: 1"
                } else {
                    b"deleteoldrdn: 0"
                },
            );
            if let Some(superior) = new_superior {
                put(lines, "newsuperior", superior.as_bytes());
            }
        }
    }
    Ok(())
}

fn checked(name: &str) -> Result<()> {
    let line = Line {
        text: name.as_bytes().to_vec(),
        pieces: vec![(0, 0)],
    };
    match description(&line, 0) {
        Ok(found) if found.len() == name.len() => Ok(()),
        _ => Err(Error::Refused("an attribute description that LDIF cannot write")),
    }
}

fn value_spec(value: &[u8]) -> Vec<u8> {
    let plain = value
        .iter()
        .all(|&byte| matches!(byte, 0x01..=0x09 | 0x0b..=0x0c | 0x0e..=0x7f))
        && !matches!(value.first(), Some(b' ' | b':' | b'<'))
        && value.last() != Some(&b' ');
    match (value.is_empty(), plain) {
        (true, _) => b":".to_vec(),
        (false, true) => [b": ", value].concat(),
        (false, false) => format!(":: {}", base64::encode(value)).into_bytes(),
    }
}

fn put(lines: &mut Vec<u8>, name: &str, value: &[u8]) {
    let line = [name.as_bytes(), &value_spec(value)].concat();
    fold(lines, &line);
}

fn fold(lines: &mut Vec<u8>, line: &[u8]) {
    let mut rest = line;
    let mut width = WIDTH;
    loop {
        let (piece, more) = rest.split_at(rest.len().min(width));
        lines.extend_from_slice(piece);
        lines.push(b'\n');
        if more.is_empty() {
            return;
        }
        lines.push(b' ');
        rest = more;
        width = WIDTH - 1;
    }
}
