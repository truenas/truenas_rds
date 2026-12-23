// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Arguments that are refused before anything is sent.

use truenas_ipa::Error;
use truenas_ipa::client::Ipa;
use truenas_krb5::EncType;
use truenas_ldap::client::{Ldap, Loop, Resolver, Url};
use truenas_testkit::event_loop::{Answer, new_loop, wait};

const REALM: &str = "EXAMPLE.TEST";
const BASE: &str = "dc=example,dc=test";
const FQDN: &str = "nas.example.test";

fn nowhere(lp: &mut Loop) -> Ldap {
    let url: Url = "ldap://127.0.0.1:1".parse().unwrap();
    Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, |_, _| {})
}

fn ipa(lp: &mut Loop) -> Ipa {
    Ipa::new(nowhere(lp), REALM, BASE).unwrap()
}

fn refused<T: std::fmt::Debug>(result: Result<T, Error>) {
    match result {
        Err(Error::Invalid(_)) => {}
        other => panic!("not refused: {other:?}"),
    }
}

fn refuses<T: std::fmt::Debug + 'static>(
    lp: &mut Loop,
    start: impl FnOnce(&mut Loop, Answer<Result<T, Error>>),
) {
    refused(wait(lp, start));
}

#[test]
fn host_names() {
    let Some(mut lp) = new_loop() else { return };
    let ipa = ipa(&mut lp);
    let lp = &mut lp;
    for name in [
        "nas",
        "",
        ".example.test",
        "nas..example.test",
        "-nas.example.test",
        "nas-.example.test",
        "nas_1.example.test",
        "nas.exa mple.test",
        "nas,cn=x.example.test",
        "nas*.example.test",
        "n\u{e4}s.example.test",
        &format!("{}.example.test", "a".repeat(64)),
    ] {
        refuses(lp, |lp, done| ipa.host(lp, name, done));
        refuses(lp, |lp, done| ipa.join(lp, name, done));
        refuses(lp, |lp, done| ipa.disable_host(lp, name, done));
        refuses(lp, |lp, done| ipa.add_service(lp, "nfs", name, done));
        refuses(lp, |lp, done| ipa.add_smb_service(lp, name, "NAS", done));
    }
}

#[test]
fn services() {
    let Some(mut lp) = new_loop() else { return };
    let ipa = ipa(&mut lp);
    for kind in ["host", "", "n/fs", "nfs@", "nf s", "nfs)"] {
        refuses(&mut lp, |lp, done| ipa.add_service(lp, kind, FQDN, done));
    }
}

#[test]
fn principals() {
    let Some(mut lp) = new_loop() else { return };
    let ipa = ipa(&mut lp);
    let lp = &mut lp;
    for principal in [
        "alice@EXAMPLE.TEST",
        "alice",
        "nfs/nas.example.test@OTHER.TEST",
        "nfs/nas.example.test@example.test",
        "nfs/nas@EXAMPLE.TEST",
        "/nas.example.test",
        "nfs/",
    ] {
        refuses(lp, |lp, done| ipa.service(lp, principal, done));
        refuses(lp, |lp, done| ipa.delete_service(lp, principal, done));
        refuses(lp, |lp, done| ipa.regenerate_nt_hash(lp, principal, done));
        let aes = [EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96];
        refuses(lp, |lp, done| ipa.new_keys(lp, principal, &aes, None, done));
        refuses(lp, |lp, done| ipa.current_keys(lp, principal, done));
    }
}

#[test]
fn netbios_names() {
    let Some(mut lp) = new_loop() else { return };
    let ipa = ipa(&mut lp);
    for name in ["", "SIXTEENCHARACTER", "12345", "NAS$", "N@S", "N/S", "N S"] {
        refuses(&mut lp, |lp, done| ipa.add_smb_service(lp, FQDN, name, done));
    }
}

#[test]
fn realms() {
    let Some(mut lp) = new_loop() else { return };
    for realm in ["example.test", "", "EXAMPLE TEST", "EXAMPLE,TEST"] {
        refused(Ipa::new(nowhere(&mut lp), realm, BASE));
    }
}
