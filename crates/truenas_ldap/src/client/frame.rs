// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use truenas_ros::net::Framing;

const MAX_LENGTH_BYTES: usize = 4;

pub(crate) fn delimit(buf: &[u8], sasl_max: Option<u32>) -> Framing {
    match sasl_max {
        Some(max) => sasl(buf, max),
        None => ber(buf),
    }
}

fn need(have: usize, n: usize) -> Framing {
    if have == 0 {
        Framing::Need(n)
    } else {
        Framing::NeedInMessage(n)
    }
}

fn ber(buf: &[u8]) -> Framing {
    if buf.len() < 2 {
        return need(buf.len(), 2 - buf.len());
    }
    if buf[0] != 0x30 {
        return Framing::Invalid;
    }
    let (header, length) = if buf[1] < 0x80 {
        (2, usize::from(buf[1]))
    } else {
        let count = usize::from(buf[1] & 0x7f);
        if count == 0 || count > MAX_LENGTH_BYTES {
            return Framing::Invalid;
        }
        if buf.len() < 2 + count {
            return Framing::NeedInMessage(2 + count - buf.len());
        }
        let length = buf[2..2 + count]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (2 + count, length)
    };
    Framing::Complete {
        header_len: 0,
        body_len: header + length,
    }
}

fn sasl(buf: &[u8], max: u32) -> Framing {
    if buf.len() < 4 {
        return need(buf.len(), 4 - buf.len());
    }
    let length = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if length == 0 || length > max {
        return Framing::Invalid;
    }
    Framing::Complete {
        header_len: 4,
        body_len: length as usize,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ber_frame(buf: &[u8]) -> Framing {
        delimit(buf, None)
    }

    fn sasl_frame(buf: &[u8], max: u32) -> Framing {
        delimit(buf, Some(max))
    }

    /// X.690 §8.1.3.4 and §8.1.3.5.
    #[test]
    fn x690_8_1_3_a_message_is_its_header_and_contents() {
        assert_eq!(
            ber_frame(&[0x30, 0x05, 0x02]),
            Framing::Complete {
                header_len: 0,
                body_len: 7
            }
        );
        assert_eq!(
            ber_frame(&[0x30, 0x81, 0x80]),
            Framing::Complete {
                header_len: 0,
                body_len: 3 + 0x80
            }
        );
        assert_eq!(
            ber_frame(&[0x30, 0x84, 0x00, 0x01, 0x02, 0x03]),
            Framing::Complete {
                header_len: 0,
                body_len: 6 + 0x0001_0203
            }
        );
    }

    #[test]
    fn a_header_begun_is_read_inside_the_message() {
        assert_eq!(ber_frame(&[]), Framing::Need(2));
        assert_eq!(ber_frame(&[0x30]), Framing::NeedInMessage(1));
        assert_eq!(ber_frame(&[0x30, 0x82, 0x01]), Framing::NeedInMessage(1));
        assert_eq!(sasl_frame(&[], 16), Framing::Need(4));
        assert_eq!(sasl_frame(&[0, 0], 16), Framing::NeedInMessage(2));
    }

    /// RFC 4511 §5.1.
    #[test]
    fn rfc4511_5_1_what_cannot_start_a_message_is_refused() {
        assert_eq!(ber_frame(&[0x31, 0x00]), Framing::Invalid);
        assert_eq!(ber_frame(&[0x30, 0x80]), Framing::Invalid);
        assert_eq!(ber_frame(&[0x30, 0x85, 0, 0, 0, 0, 1]), Framing::Invalid);
    }

    /// RFC 4422 §3.7.
    #[test]
    fn rfc4422_3_7_a_buffer_is_a_length_and_a_token() {
        assert_eq!(
            sasl_frame(&[0, 0, 1, 2, 9], 0x0102),
            Framing::Complete {
                header_len: 4,
                body_len: 0x0102
            }
        );
        assert_eq!(sasl_frame(&[0, 0, 1, 3], 0x0102), Framing::Invalid);
        assert_eq!(sasl_frame(&[0, 0, 0, 0], 16), Framing::Invalid);
    }
}
