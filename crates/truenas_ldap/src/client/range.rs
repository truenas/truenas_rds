// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::error::{Error, Result};
use crate::owned::Entry;

/// The values that a part of an attribute holds, as zero-based indices, with no high end for the part that
/// holds the last value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    /// The index of the part's first value.
    pub low: u32,
    /// The index of the part's last value, or `None` where no value follows it.
    pub high: Option<u32>,
}

impl Entry {
    /// The range of the part of the attribute `name` that this entry holds, where the server gave only a
    /// part. [`Ldap::rest_of_values`](super::Ldap::rest_of_values) reads the rest.
    pub fn range(&self, name: &str) -> Option<Range> {
        self.attributes
            .iter()
            .find_map(|attribute| parse(&attribute.name, name))
    }
}

#[derive(Debug)]
pub(crate) struct Parts {
    attribute: String,
    step: Option<u32>,
    low: u32,
    values: Vec<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    All(Vec<Vec<u8>>),
    More,
}

impl Parts {
    pub(crate) fn new(attribute: &str, step: Option<u32>) -> Result<Parts> {
        if attribute.is_empty() || attribute.contains(';') {
            return Err(Error::Refused("an attribute name with options"));
        }
        if step == Some(0) {
            return Err(Error::Refused("a range of no values"));
        }
        Ok(Parts {
            attribute: attribute.to_owned(),
            step,
            low: 0,
            values: Vec::new(),
        })
    }

    pub(crate) fn asked(&self) -> String {
        let attribute = &self.attribute;
        let low = self.low;
        match self.step {
            None if low == 0 => attribute.clone(),
            None => format!("{attribute};range={low}-*"),
            Some(step) => match low.checked_add(step - 1) {
                Some(high) => format!("{attribute};range={low}-{high}"),
                None => format!("{attribute};range={low}-*"),
            },
        }
    }

    pub(crate) fn take(&mut self, entry: Option<Entry>) -> Result<Taken> {
        let Some(mut entry) = entry else {
            if self.low > 0 {
                return Err(Error::Malformed("the entry was not found for a later part"));
            }
            return Ok(Taken::All(std::mem::take(&mut self.values)));
        };
        let found = entry
            .attributes
            .iter()
            .enumerate()
            .find_map(|(at, given)| parse(&given.name, &self.attribute).map(|range| (at, range)));
        let Some((at, range)) = found else {
            if self.low > 0 {
                return Err(Error::Malformed("the server stopped giving parts of the values"));
            }
            if self.step.is_none()
                && let Some(whole) = entry
                    .attributes
                    .into_iter()
                    .find(|given| given.name.eq_ignore_ascii_case(&self.attribute))
            {
                self.values.extend(whole.values);
            }
            return Ok(Taken::All(std::mem::take(&mut self.values)));
        };
        if range.low != self.low {
            return Err(Error::Malformed("a part that does not follow the last"));
        }
        let part = entry.attributes.swap_remove(at);
        let count = part.values.len();
        self.values.extend(part.values);
        let Some(high) = range.high else {
            return Ok(Taken::All(std::mem::take(&mut self.values)));
        };
        let low = self.low;
        if high < low || u64::try_from(count).ok() != Some(u64::from(high) + 1 - u64::from(low)) {
            return Err(Error::Malformed("a part whose values do not fill its range"));
        }
        self.low = high
            .checked_add(1)
            .ok_or(Error::Malformed("a range past the last index"))?;
        Ok(Taken::More)
    }
}

pub(crate) fn parse(name: &str, attribute: &str) -> Option<Range> {
    let (head, option) = name.split_once(';')?;
    if !head.eq_ignore_ascii_case(attribute) {
        return None;
    }
    let bounds = option
        .get(..6)?
        .eq_ignore_ascii_case("range=")
        .then(|| &option[6..])?;
    let (low, high) = bounds.split_once('-')?;
    let number = |text: &str| -> Option<u32> {
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    };
    let low = number(low)?;
    let high = if high == "*" { None } else { Some(number(high)?) };
    Some(Range { low, high })
}

#[cfg(test)]
mod tests {
    use super::{Range, parse};

    /// [MS-ADTS] 3.1.1.3.1.3.3.
    #[test]
    fn range_options() {
        let range = |low, high| Some(Range { low, high });
        assert_eq!(parse("member;range=0-1499", "member"), range(0, Some(1499)));
        assert_eq!(parse("member;range=1500-*", "member"), range(1500, None));
        assert_eq!(parse("Member;Range=99-499", "member"), range(99, Some(499)));
        assert_eq!(
            parse("member;range=4294967295-*", "member"),
            range(u32::MAX, None)
        );
        for name in [
            "member",
            "memberOf;range=0-*",
            "member;range=",
            "member;range=1-",
            "member;range=-1",
            "member;range=a-b",
            "member;range=+1-2",
            "member;range=0-1-2",
            "member;range=4294967296-*",
            "member;binary",
            "member;ranges=0-*",
        ] {
            assert_eq!(parse(name, "member"), None, "{name}");
        }
    }
}
