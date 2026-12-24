// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Write;
use std::net::TcpStream;

use truenas_ldap::{Control, Message, Op};

pub fn send(stream: &mut TcpStream, id: i32, op: Op<'_>, controls: Vec<Control<'_>>) {
    stream.write_all(&Message { id, op, controls }.encode()).unwrap();
}
