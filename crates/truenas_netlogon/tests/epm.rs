// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The endpoint mapper's ept_map of MS-RPCE 2.2.1.2.5 and C706 Appendix O, and the towers of C706 Appendix L,
//! written out by hand.

mod common;

use truenas_netlogon::epm;
use truenas_netlogon::ndr::Malformed;
use truenas_netlogon::pdu::NETLOGON;
use truenas_testkit::hex;

use common::ept_map_answer;

const TOWER: &str = "
    05 00
    13 00 0d 78 56 34 12 34 12 cd ab ef 00 01 23 45 67 cf fb 01 00 02 00 00 00
    13 00 0d 04 5d 88 8a eb 1c c9 11 9f e8 08 00 2b 10 48 60 02 00 02 00 00 00
    01 00 0b 02 00 00 00
    01 00 07 02 00 c2 04
    01 00 09 04 00 c0 00 02 01";

const UNBOUND: &str = "
    05 00
    13 00 0d 78 56 34 12 34 12 cd ab ef 00 01 23 45 67 cf fb 01 00 02 00 00 00
    13 00 0d 04 5d 88 8a eb 1c c9 11 9f e8 08 00 2b 10 48 60 02 00 02 00 00 00
    01 00 0b 02 00 00 00
    01 00 07 02 00 00 00
    01 00 09 04 00 00 00 00 00";

/// C706 Appendix L: five floors, each a left side and a right side behind their lengths. The interface's and
/// NDR's floors hold the UUID and the major version on the left and the minor version on the right, then come
/// the connection-oriented protocol, the TCP port and the IPv4 address, the last two in network order.
#[test]
fn c706_appendix_l_a_tower_over_tcp() {
    assert_eq!(epm::tower(&NETLOGON, 49668, [192, 0, 2, 1]), hex(TOWER));
}

/// MS-RPCE 2.2.1.2.5: ept_map with no object UUID, the tower behind a full pointer as a conformant twr_t
/// whose max_count comes first, the 20 bytes of a null lookup handle on a 4-byte boundary, and max_towers.
#[test]
fn rpce_2_2_1_2_5_ept_map() {
    let mut expected = hex("00 00 00 00 00 00 02 00 4b 00 00 00 4b 00 00 00");
    expected.extend(hex(UNBOUND));
    expected.push(0);
    expected.extend([0; 20]);
    expected.extend(hex("04 00 00 00"));
    assert_eq!(epm::map(&NETLOGON), expected);
}

/// MS-RPCE 2.2.1.2.5: the answer's lookup handle and num_towers, the towers as a conformant and varying array
/// of full pointers whose twr_t referents follow on 4-byte boundaries, and the status. The port is the TCP
/// floor's. An answer without a tower, with a status other than 0 or with no TCP floor gives none.
#[test]
fn rpce_2_2_1_2_5_the_answer() {
    assert_eq!(epm::port(&ept_map_answer(&hex(TOWER), [0; 4])), Ok(49668));
    let not_registered = [0xd6, 0xa0, 0xc9, 0x16];
    assert_eq!(
        epm::port(&ept_map_answer(&hex(TOWER), not_registered)),
        Err(Malformed("an ept_map that did not find the interface"))
    );
    let mut none = vec![0; 20];
    none.extend(hex("00 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00 d6 a0 c9 16"));
    assert_eq!(epm::port(&none), Err(Malformed("an answer without a tower")));
    let mut udp = hex(TOWER);
    udp[61] = 0x08;
    assert_eq!(
        epm::port(&ept_map_answer(&udp, [0; 4])),
        Err(Malformed("a tower without a TCP floor"))
    );
}
