# SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
# SPDX-License-Identifier: MIT
"""The client against the scripted daemon whose socket TRUENAS_DSD_SOCKET names."""

import errno
import os
import signal
import threading
import time
import unittest
from unittest import mock
import warnings

from truenas_dsd_client import Client, Domain, Group, Page, User
from truenas_dsd_client._library import load

SOCKET = os.environ["TRUENAS_DSD_SOCKET"]

ANN = User(
    domain="ad.test",
    name="AD\\ann",
    uid=11104,
    gid=10513,
    gecos="Ann Ås",
    home="/home/AD/ann",
    shell="/bin/sh",
    display_name="Ann Ås",
    principal="ann@AD.TEST",
    sid="S-1-5-21-1-2-3-1104",
    uuid="6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f",
)
BO = User(
    domain="ad.test",
    name="AD\\bo",
    uid=4294967294,
    gid=10513,
    gecos="",
    home="/",
    shell="",
    display_name="",
    principal=None,
    sid="S-1-5-21-1-2-3-1105",
    uuid=None,
)
CY = User(
    domain="ds.test",
    name="cy",
    uid=3001,
    gid=3000,
    gecos="Cy",
    home="/home/cy",
    shell="/bin/bash",
    display_name=None,
    principal=None,
    sid=None,
    uuid=None,
)
ADMINS = Group(
    domain="ad.test",
    name="AD\\admins",
    gid=10512,
    sid="S-1-5-21-1-2-3-512",
    uuid=None,
    members=["AD\\ann"],
)
STAFF = Group(
    domain="ad.test",
    name="AD\\staff",
    gid=10513,
    sid="S-1-5-21-1-2-3-513",
    uuid="0f0e0d0c-0b0a-4908-8706-050403020100",
    members=["AD\\ann", "AD\\bo"],
)
NOBODY = Group(domain="ds.test", name="nobody", gid=3000, sid=None, uuid=None, members=[])


def descriptors():
    return len(os.listdir("/proc/self/fd"))


def in_a_child(check):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        child = os.fork()
    if not child:
        signal.alarm(60)
        passed = False
        try:
            passed = check()
        finally:
            os._exit(0 if passed else 1)
    _, status = os.waitpid(child, 0)
    return os.waitstatus_to_exitcode(status)


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.client = Client(SOCKET, timeout=120)
        self.addCleanup(self.client.close)

    def test_users(self):
        self.assertEqual(self.client.user_by_name("AD\\ann"), ANN)
        self.assertEqual(self.client.user_by_uid(4294967294), BO)
        self.assertEqual(self.client.user_by_sid("S-1-5-21-1-2-3-1105"), BO)
        self.assertEqual(self.client.user_by_uuid("6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f"), ANN)
        self.assertIsNone(self.client.user_by_name("di"))
        self.assertIsNone(self.client.user_by_uid(0))

    def test_groups(self):
        self.assertEqual(self.client.group_by_name("AD\\staff"), STAFF)
        self.assertEqual(self.client.group_by_gid(3000), NOBODY)
        self.assertEqual(self.client.group_by_sid("S-1-5-21-1-2-3-513"), STAFF)
        self.assertEqual(self.client.group_by_uuid("0f0e0d0c-0b0a-4908-8706-050403020100"), STAFF)
        self.assertIsNone(self.client.group_by_name("AD\\ann"))

    def test_gids(self):
        gids = [10513, 10512, 4294967295]
        self.assertEqual(self.client.user_gids_by_name("AD\\ann"), gids)
        self.assertEqual(self.client.user_gids_by_uid(11104), gids)
        self.assertEqual(self.client.user_gids_by_sid("S-1-5-21-1-2-3-1104"), gids)
        self.assertEqual(self.client.user_gids_by_uuid("6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f"), gids)
        self.assertEqual(self.client.user_gids_by_uid(4294967294), [10513])
        self.assertEqual(self.client.user_gids_by_name("cy"), [])
        self.assertIsNone(self.client.user_gids_by_name("di"))
        self.assertIsNone(self.client.user_gids_by_uid(0))

    def test_domains(self):
        self.assertEqual(self.client.domains(), [Domain("ad.test"), Domain("ds.test")])

    def test_pages(self):
        self.assertEqual(self.client.users_page(), Page([ANN, BO], "AD\\bo"))
        self.assertEqual(self.client.users_page("AD\\bo"), Page([CY], None))
        self.assertEqual(self.client.users_page(limit=1), Page([ANN], "AD\\ann"))
        self.assertEqual(self.client.users_page("AD\\ann", "AD\\", 1), Page([BO], None))
        self.assertEqual(self.client.users_page(prefix="di"), Page([], None))
        self.assertEqual(self.client.groups_page(), Page([ADMINS, STAFF], "AD\\staff"))
        self.assertEqual(self.client.groups_page("AD\\admins", limit=1), Page([STAFF], "AD\\staff"))
        self.assertEqual(self.client.groups_page("AD\\admins", "no"), Page([NOBODY], None))

    def test_listings(self):
        self.assertEqual(list(self.client.users()), [ANN, BO, CY])
        self.assertEqual(list(self.client.users("AD\\")), [ANN, BO])
        self.assertEqual(list(self.client.users("di")), [])
        self.assertEqual(list(self.client.groups()), [ADMINS, STAFF, NOBODY])
        self.assertEqual(list(self.client.groups("no")), [NOBODY])

    def test_each_answer_is_freed(self):
        for call, free in (
            (self.client.domains, "dsd_domains_free"),
            (lambda: self.client.user_by_uid(11104), "dsd_users_free"),
            (self.client.users_page, "dsd_users_free"),
            (lambda: self.client.group_by_gid(10513), "dsd_groups_free"),
            (self.client.groups_page, "dsd_groups_free"),
            (lambda: self.client.user_gids_by_uid(11104), "dsd_gids_free"),
        ):
            with mock.patch.object(load(), free, wraps=getattr(load(), free)) as freed:
                call()
            self.assertEqual(freed.call_count, 1)

    def test_failures(self):
        for name, number, reason in (
            ("BadVersion", errno.EPROTONOSUPPORT, "refused as asked"),
            ("BadRequest", errno.EPROTO, "refused as asked"),
            ("BadArgument", errno.EINVAL, "refused as asked"),
            ("Unavailable", errno.EAGAIN, "refused as asked"),
            ("Ambiguous", errno.ENOTUNIQ, "refused as asked"),
            ("Unconfirmed", errno.ENOTUNIQ, "refused as asked"),
            ("Stopping", errno.EAGAIN, "refused as asked"),
            ("Failed", errno.EIO, "refused as asked"),
            ("TooLarge", errno.EMSGSIZE, "refused as asked"),
            ("Unasked", errno.EAGAIN, "refused as asked"),
            ("newer", errno.EPROTONOSUPPORT, "the daemon speaks version 2 of the protocol"),
        ):
            with self.subTest(name), self.assertRaises(OSError) as raised:
                self.client.user_by_name(name)
            self.assertEqual((raised.exception.errno, raised.exception.strerror), (number, reason))
            self.assertEqual(self.client.user_by_uid(11104), ANN)
        with self.assertRaises(ConnectionResetError):
            self.client.user_by_name("closed")

    def test_a_daemon_that_does_not_answer(self):
        with Client(SOCKET, timeout=0.05) as client, self.assertRaises(TimeoutError):
            client.user_by_name("silent")
        with Client(SOCKET + ".none") as client, self.assertRaises(FileNotFoundError):
            client.domains()

    def test_an_empty_path(self):
        with Client("") as client, self.assertRaises(OSError) as raised:
            client.domains()
        self.assertEqual(raised.exception.errno, errno.EINVAL)

    def test_arguments_that_no_request_holds(self):
        for call, argument in (
            (self.client.user_by_name, "AD\\ann\0"),
            (self.client.user_by_name, "\ud800"),
            (self.client.user_by_uid, -1),
            (self.client.user_by_uid, (1 << 32) + 11104),
            (self.client.group_by_gid, (1 << 32) + 10513),
            (self.client.user_gids_by_name, "AD\\ann\0"),
            (self.client.user_gids_by_uid, (1 << 32) + 11104),
            (self.client.users_page, "\0"),
            (Client, SOCKET + "\0"),
        ):
            with self.subTest(argument), self.assertRaises(ValueError):
                call(argument)
        for timeout in (0, -1, 1 << 32, float("nan"), float("inf")):
            with self.subTest(timeout), self.assertRaises(ValueError):
                Client(SOCKET, timeout)

    def test_a_closed_client(self):
        before = descriptors()
        with Client(SOCKET) as client:
            client.domains()
            self.assertEqual(descriptors(), before + 1)
        self.assertEqual(descriptors(), before)
        with self.assertRaises(ValueError):
            client.domains()
        client.close()

        client = Client(SOCKET)
        client.domains()
        del client
        self.assertEqual(descriptors(), before)

    def test_threads_share_a_client(self):
        wrong = []

        def ask(uid, user):
            for _ in range(100):
                if self.client.user_by_uid(uid) != user:
                    wrong.append(uid)

        threads = [
            threading.Thread(target=ask, args=asked)
            for asked in ((11104, ANN), (4294967294, BO), (3001, CY), (0, None))
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(wrong, [])

    def test_a_child(self):
        self.client.domains()
        self.assertEqual(in_a_child(lambda: self.client.user_by_uid(11104) == ANN), 0)
        self.assertEqual(self.client.user_by_uid(3001), CY)

    def test_a_child_that_begins_during_a_call(self):
        with Client(SOCKET) as other:
            held = threading.Thread(target=self.client.user_by_name, args=("held",))
            held.start()
            while other.user_by_name("is held") is None:
                time.sleep(0.001)
            handle = self.client._handle.value
            status = in_a_child(
                lambda: (
                    self.client.user_by_uid(11104) == other.user_by_uid(11104) == ANN
                    and self.client._handle.value != handle
                )
            )
            other.user_by_name("release")
            held.join()
        self.assertEqual(status, 0)
        self.assertEqual(self.client.user_by_uid(3001), CY)


if __name__ == "__main__":
    unittest.main()
