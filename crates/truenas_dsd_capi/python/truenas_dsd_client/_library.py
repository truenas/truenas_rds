# SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
# SPDX-License-Identifier: MIT
"""The structures and functions of truenas_dsd_client.h."""

from ctypes import CDLL, POINTER, Structure, c_char_p, c_int, c_size_t, c_uint32, c_void_p
import functools

SONAME = "libtruenas_dsd_client.so.0"


class dsd_domain(Structure):
    _fields_ = [
        ("name", c_char_p),
    ]


class dsd_domains(Structure):
    _fields_ = [
        ("entries", POINTER(dsd_domain)),
        ("count", c_size_t),
    ]


class dsd_user(Structure):
    _fields_ = [
        ("domain", c_char_p),
        ("name", c_char_p),
        ("uid", c_uint32),
        ("gid", c_uint32),
        ("gecos", c_char_p),
        ("home", c_char_p),
        ("shell", c_char_p),
        ("display_name", c_char_p),
        ("principal", c_char_p),
        ("sid", c_char_p),
        ("uuid", c_char_p),
    ]


class dsd_users(Structure):
    _fields_ = [
        ("entries", POINTER(dsd_user)),
        ("count", c_size_t),
        ("next", c_char_p),
    ]


class dsd_group(Structure):
    _fields_ = [
        ("domain", c_char_p),
        ("name", c_char_p),
        ("gid", c_uint32),
        ("sid", c_char_p),
        ("uuid", c_char_p),
        ("members", POINTER(c_char_p)),
        ("member_count", c_size_t),
    ]


class dsd_groups(Structure):
    _fields_ = [
        ("entries", POINTER(dsd_group)),
        ("count", c_size_t),
        ("next", c_char_p),
    ]


class dsd_gids(Structure):
    _fields_ = [
        ("entries", POINTER(c_uint32)),
        ("count", c_size_t),
    ]


CLIENT = c_void_p
DOMAINS = POINTER(dsd_domains)
USERS = POINTER(dsd_users)
GROUPS = POINTER(dsd_groups)
GIDS = POINTER(dsd_gids)

FUNCTIONS = {
    "dsd_client_new": (c_int, [c_char_p, c_uint32, POINTER(CLIENT)]),
    "dsd_client_free": (None, [CLIENT]),
    "dsd_client_error": (c_char_p, [CLIENT]),
    "dsd_domains_all": (c_int, [CLIENT, POINTER(DOMAINS)]),
    "dsd_domains_free": (None, [DOMAINS]),
    "dsd_user_by_name": (c_int, [CLIENT, c_char_p, POINTER(USERS)]),
    "dsd_user_by_uid": (c_int, [CLIENT, c_uint32, POINTER(USERS)]),
    "dsd_user_by_sid": (c_int, [CLIENT, c_char_p, POINTER(USERS)]),
    "dsd_user_by_uuid": (c_int, [CLIENT, c_char_p, POINTER(USERS)]),
    "dsd_users_page": (c_int, [CLIENT, c_char_p, c_char_p, c_uint32, POINTER(USERS)]),
    "dsd_users_free": (None, [USERS]),
    "dsd_group_by_name": (c_int, [CLIENT, c_char_p, POINTER(GROUPS)]),
    "dsd_group_by_gid": (c_int, [CLIENT, c_uint32, POINTER(GROUPS)]),
    "dsd_group_by_sid": (c_int, [CLIENT, c_char_p, POINTER(GROUPS)]),
    "dsd_group_by_uuid": (c_int, [CLIENT, c_char_p, POINTER(GROUPS)]),
    "dsd_groups_page": (c_int, [CLIENT, c_char_p, c_char_p, c_uint32, POINTER(GROUPS)]),
    "dsd_groups_free": (None, [GROUPS]),
    "dsd_user_gids_by_name": (c_int, [CLIENT, c_char_p, POINTER(GIDS)]),
    "dsd_user_gids_by_uid": (c_int, [CLIENT, c_uint32, POINTER(GIDS)]),
    "dsd_user_gids_by_sid": (c_int, [CLIENT, c_char_p, POINTER(GIDS)]),
    "dsd_user_gids_by_uuid": (c_int, [CLIENT, c_char_p, POINTER(GIDS)]),
    "dsd_gids_free": (None, [GIDS]),
}


@functools.cache
def load() -> CDLL:
    library = CDLL(SONAME)
    for name, (result, arguments) in FUNCTIONS.items():
        function = getattr(library, name)
        function.restype = result
        function.argtypes = arguments
    return library
