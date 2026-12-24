// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The join's bind as the machine against a scripted DC, with Kerberos of the suite's own whose configuration
//! names a KDC that does not answer. It needs the MIT KDC tools, and `TRUENAS_AD_REQUIRE_KDC=1` turns their
//! absence into a failure.

mod join;
mod peer;

use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::thread::JoinHandle;
use std::time::Duration;

use truenas_ad::computer::Computer;
use truenas_gssapi::{AcceptorCred, Context, OwningAcceptor, Step};
use truenas_ldap::ResultCode;
use truenas_ldap::message::{Authentication, BindResponse, LdapResult, Message, ModifyOperation, Op};
use truenas_testkit::event_loop::{new_loop, turn_until, wait};
use truenas_testkit::kdc::{REALM, Realm, Tools};

use peer::Peer;

const CHILD: &str = "TRUENAS_AD_MACHINE_CHILD";
const KDC: &str = "TRUENAS_AD_MACHINE_KDC";
const MACHINE_KEYTAB: &str = "TRUENAS_AD_MACHINE_KEYTAB";
const DC_KEYTAB: &str = "TRUENAS_AD_MACHINE_DC_KEYTAB";
const REQUIRE: &str = "TRUENAS_AD_REQUIRE_KDC";
const BASE: &str = "DC=example,DC=test";
const CONTAINER: &str = "CN=Computers,DC=example,DC=test";
const NAS1: &str = "CN=NAS1,CN=Computers,DC=example,DC=test";
const DC_SERVICE: &str = "ldap/127.0.0.1";

/// [MS-KILE] 2.2.7 and RFC 4120 §3.3, as `Directory::set_enctypes` has it: the machine's ticket for the DC's
/// `ldap` service comes from the DC of the join, named as the KDC, where the host's configuration names a KDC
/// that does not answer, and the DC takes the enctypes that the machine sets.
#[test]
fn the_machine_binds_with_tickets_from_the_dc_of_its_join() {
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        return truenas_testkit::skip!(REQUIRE, "the MIT KDC tools are not installed");
    };
    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path(), None);
    let machine = realm.dir.join("machine.keytab");
    let dc = realm.dir.join("dc.keytab");
    for query in [
        "addprinc -randkey NAS1$".to_owned(),
        format!("ktadd -k {} NAS1$", machine.display()),
        format!("addprinc -randkey {DC_SERVICE}"),
        format!("ktadd -k {} {DC_SERVICE}", dc.display()),
    ] {
        realm.kadmin(&query);
    }
    let _kdc = realm.start_kdc();
    let (silent_conf, _) = realm.silent_conf();
    let kdc = realm.kdc();
    let done = realm.run_child(
        "the_machine_binds_with_tickets_from_the_dc_of_its_join",
        CHILD,
        &[
            (KDC, kdc.as_ref()),
            (MACHINE_KEYTAB, machine.as_os_str()),
            (DC_KEYTAB, dc.as_os_str()),
            ("KRB5_CONFIG", silent_conf.as_os_str()),
        ],
    );
    assert!(done.exists(), "the child ran no test");
}

fn child() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(format!("FILE:{}", std::env::var(DC_KEYTAB).unwrap()));
    let server_name = addr.to_string();
    let dc = join::Dc {
        server: &server_name,
        domain: "example.test",
        realm: REALM,
        base: BASE,
    };
    let keytab = format!("FILE:{}", std::env::var(MACHINE_KEYTAB).unwrap());
    let kdc = std::env::var(KDC).unwrap();
    let principal = format!("NAS1$@{REALM}");
    let machine = join::bind_as_machine(&mut lp, &dc, &kdc, &principal, &keytab, "MEMORY:machine");
    let computer = Computer::new("nas1", "example.test", CONTAINER).unwrap();
    let set: truenas_ad::Result<()> = wait(&mut lp, |lp, done| {
        machine.set_enctypes(lp, NAS1, &computer, done)
    });
    set.unwrap();
    machine.ldap().close(&mut lp);
    turn_until(&mut lp, Duration::from_secs(10), || server.is_finished());
    server.join().unwrap();
}

impl Peer {
    /// RFC 4422 §3.7: one buffer of the security layer, after its length in four octets of network order.
    fn buffer(&mut self) -> Option<Vec<u8>> {
        let mut length = [0; 4];
        self.0.read_exact(&mut length).ok()?;
        let mut token = vec![0; usize::try_from(u32::from_be_bytes(length)).unwrap()];
        self.0.read_exact(&mut token).ok()?;
        Some(token)
    }

    fn bind(&mut self) -> (i32, Vec<u8>) {
        let bytes = self.request();
        let message = Message::decode(&bytes).unwrap();
        let Op::BindRequest(bind) = message.op else {
            panic!("not a bind: {:?}", message.op)
        };
        let Authentication::Sasl {
            mechanism,
            credentials,
        } = bind.auth
        else {
            panic!("not a SASL bind")
        };
        assert_eq!(mechanism, "GSSAPI");
        (message.id, credentials.map(Cow::into_owned).unwrap_or_default())
    }

    fn reply(&mut self, id: i32, code: ResultCode, creds: Option<&[u8]>) {
        let op = Op::BindResponse(BindResponse {
            result: LdapResult::new(code),
            server_sasl_creds: creds.map(Cow::Borrowed),
        });
        self.send(id, op);
    }
}

/// RFC 4752 §3.2: the server's side of a GSSAPI bind, with the security layer that the client chooses.
fn accept(peer: &mut Peer, keytab: &str) -> (Context, bool) {
    let mut acceptor = OwningAcceptor::new(AcceptorCred::from_keytab(keytab, None).unwrap());
    let (mut id, mut token) = peer.bind();
    let last = loop {
        match acceptor.step(&token).unwrap() {
            Step::Continue { token: next } => {
                peer.reply(id, ResultCode::SASL_BIND_IN_PROGRESS, Some(&next));
                (id, token) = peer.bind();
            }
            Step::Complete { token } => break token,
        }
    };
    let source = acceptor.source_name().unwrap().display().unwrap();
    assert_eq!(source, format!("NAS1$@{REALM}"));
    let mut context = acceptor.into_context().unwrap();
    if !last.is_empty() {
        peer.reply(id, ResultCode::SASL_BIND_IN_PROGRESS, Some(&last));
        (id, token) = peer.bind();
        assert!(token.is_empty(), "the answer to the last token carries data");
    }
    let (offer, _) = context.wrap(false, &[0b111, 0x01, 0x00, 0x00]).unwrap();
    peer.reply(id, ResultCode::SASL_BIND_IN_PROGRESS, Some(&offer));
    let (id, answer) = peer.bind();
    let layer = context.unwrap(&answer).unwrap().message[0];
    peer.reply(id, ResultCode::SUCCESS, None);
    (context, layer == 0b100)
}

fn serve(keytab: String) -> (SocketAddr, JoinHandle<()>) {
    peer::serve(move |peer| {
        let (mut context, sealed) = accept(peer, &keytab);
        let token = peer.buffer().expect("the modify");
        let opened = context.unwrap(&token).unwrap();
        let message = Message::decode(&opened.message).unwrap();
        let Op::ModifyRequest(modify) = message.op else {
            panic!("not a modify: {:?}", message.op)
        };
        assert_eq!(modify.dn, NAS1);
        let [change] = &modify.changes[..] else {
            panic!("{:?}", modify.changes)
        };
        assert_eq!(change.operation, ModifyOperation::Replace);
        assert_eq!(change.modification.name, "msDS-SupportedEncryptionTypes");
        // [MS-KILE] 2.2.7: AES128-CTS-HMAC-SHA1-96 (0x08) and AES256-CTS-HMAC-SHA1-96 (0x10).
        assert_eq!(change.modification.values, [&b"24"[..]]);
        let response = Message {
            id: message.id,
            op: Op::ModifyResponse(LdapResult::new(ResultCode::SUCCESS)),
            controls: Vec::new(),
        };
        let (token, _) = context.wrap(sealed, &response.encode()).unwrap();
        let length = u32::try_from(token.len()).unwrap().to_be_bytes();
        peer.0.write_all(&[&length[..], &token].concat()).unwrap();
        while peer.buffer().is_some() {}
    })
}
