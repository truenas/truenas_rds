// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! [MS-ADTS] 3.1.1.3.4.1.5.

use truenas_ad::Sid;
use truenas_ad::extended_dn::{ExtendedDn, OID, control};

const GUID: [u8; 16] = [
    0xb3, 0xd4, 0xbf, 0xbd, 0x3c, 0x45, 0xee, 0x42, 0x98, 0xe2, 0x7b, 0x4a, 0x69, 0x8a, 0x61, 0xb8,
];

/// [MS-ADTS] 3.1.1.3.4.1.5, whose example for a `Flag` of 0 this is. Its example for a `Flag` of 1 gives the
/// same object's GUID as `bdbfd4b3-453c-42ee-98e2-7b4a698a61b8` and its SID as a string, [MS-DTYP] 2.3.4.3.
#[test]
fn the_example_of_a_flag_of_0() {
    let text = "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;\
                <SID=01050000000000051500000061eb5b8c50ef705befda808bf4010000>;\
                CN=Administrator, CN=Users,DC=Fabrikam,DC=com";
    let sid: Sid = "S-1-5-21-2354834273-1534127952-2340477679-500".parse().unwrap();
    assert_eq!(
        ExtendedDn::parse(text),
        Some(ExtendedDn {
            guid: GUID,
            sid: Some(sid),
            dn: "CN=Administrator, CN=Users,DC=Fabrikam,DC=com",
        })
    );
}

/// [MS-ADTS] 3.1.1.3.4.1.5, for an object that has no `objectSid`.
#[test]
fn a_dn_without_a_sid() {
    assert_eq!(
        ExtendedDn::parse("<GUID=B3D4BFBD3C45EE4298E27B4A698A61B8>;OU=Staff,DC=Fabrikam,DC=com"),
        Some(ExtendedDn {
            guid: GUID,
            sid: None,
            dn: "OU=Staff,DC=Fabrikam,DC=com",
        })
    );
}

#[test]
fn what_is_not_an_extended_dn() {
    for text in [
        "CN=Administrator,CN=Users,DC=Fabrikam,DC=com",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61>;CN=x",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b>;CN=x",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b800>;CN=x",
        "<GUID=bdbfd4b3-453c-42ee-98e2-7b4a698a61b8>;CN=x",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>CN=x",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;<SID=S-1-5-21-1-2-3-500>;CN=x",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;<SID=0105>;CN=x",
        "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;<SID=010500000000000515000000>CN=x",
    ] {
        assert_eq!(ExtendedDn::parse(text), None, "{text}");
    }
}

/// [MS-ADTS] 3.1.1.3.4.1.5, where a control without its value is a `Flag` of 0.
#[test]
fn the_control() {
    let control = control();
    assert_eq!(OID, "1.2.840.113556.1.4.529");
    assert_eq!(control.oid, OID);
    assert!(control.critical);
    assert_eq!(control.value, None);
}
