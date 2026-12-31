# SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
# SPDX-License-Identifier: MIT
"""The client and what it gives."""

from collections.abc import Callable, Iterator
from ctypes import byref
import math
import os
import threading
from typing import Any, NamedTuple, Self
import weakref

from ._library import (
    CLIENT,
    DOMAINS,
    GIDS,
    GROUPS,
    USERS,
    dsd_domains,
    dsd_gids,
    dsd_group,
    dsd_groups,
    dsd_user,
    dsd_users,
    load,
)


class Domain(NamedTuple):
    """A domain whose users and groups the daemon answers for."""

    name: str


class User(NamedTuple):
    """A user. What the directory does not give is None."""

    domain: str
    name: str
    uid: int
    gid: int
    gecos: str
    home: str
    shell: str
    display_name: str | None
    principal: str | None
    sid: str | None
    uuid: str | None


class Group(NamedTuple):
    """A group and the names of the users that are its members. What the directory does not give is None."""

    domain: str
    name: str
    gid: int
    sid: str | None
    uuid: str | None
    members: list[str]


class Page[T](NamedTuple):
    """Entries in the order of their names, and the `after` of the next page, or None where none follows."""

    entries: list[T]
    next: str | None


def _or_none(text: bytes | None) -> str | None:
    return None if text is None else text.decode()


def _user(user: dsd_user) -> User:
    return User(
        user.domain.decode(),
        user.name.decode(),
        user.uid,
        user.gid,
        user.gecos.decode(),
        user.home.decode(),
        user.shell.decode(),
        _or_none(user.display_name),
        _or_none(user.principal),
        _or_none(user.sid),
        _or_none(user.uuid),
    )


def _group(group: dsd_group) -> Group:
    return Group(
        group.domain.decode(),
        group.name.decode(),
        group.gid,
        _or_none(group.sid),
        _or_none(group.uuid),
        [name.decode() for name in group.members[: group.member_count]],
    )


def _domains(domains: dsd_domains) -> list[Domain]:
    return [Domain(domain.name.decode()) for domain in domains.entries[: domains.count]]


def _users(users: dsd_users) -> Page[User]:
    return Page([_user(user) for user in users.entries[: users.count]], _or_none(users.next))


def _groups(groups: dsd_groups) -> Page[Group]:
    return Page([_group(group) for group in groups.entries[: groups.count]], _or_none(groups.next))


def _gids(gids: dsd_gids) -> list[int]:
    return gids.entries[: gids.count]


class _Kind[T](NamedTuple):
    pointer: Any
    free: str
    read: Callable[[Any], T]


_DOMAINS = _Kind(DOMAINS, "dsd_domains_free", _domains)
_USERS = _Kind(USERS, "dsd_users_free", _users)
_GROUPS = _Kind(GROUPS, "dsd_groups_free", _groups)
_GIDS = _Kind(GIDS, "dsd_gids_free", _gids)


def _text(text: str) -> bytes:
    return _without_nul(text.encode())


def _without_nul(text: bytes) -> bytes:
    if 0 in text:
        raise ValueError("a text holds a NUL")
    return text


def _number(number: int) -> int:
    if not 0 <= number < 1 << 32:
        raise ValueError(f"{number} is not a number of 32 bits")
    return number


def _listing[T](page: Callable[[str, str], Page[T]], prefix: str) -> Iterator[T]:
    after: str | None = ""
    while after is not None:
        entries, after = page(after, prefix)
        yield from entries


class Client:
    """A client of the daemon that takes requests at `path`, or at its usual socket where that is None.

    A call that takes longer than `timeout` seconds raises a TimeoutError, and every call of a client whose
    `path` is empty raises an OSError of EINVAL. The client connects at its first call and keeps the
    connection. Threads may share it, and their calls then wait for one another. A child after a fork may use
    it too.

    The client believes whoever listens at `path`, so no user but the daemon's own and root may be able to put
    a socket there.
    """

    def __init__(self, path: str | os.PathLike[str] | None = None, timeout: float = 30) -> None:
        if not 0 < timeout < math.inf:
            raise ValueError(f"{timeout} seconds is no timeout")
        self._path = None if path is None else _without_nul(os.fsencode(path))
        self._timeout = _number(math.ceil(timeout * 1000))
        self._library = load()
        self._lock = threading.Lock()
        self._open()
        _clients.add(self)

    def _open(self) -> None:
        handle = CLIENT()
        status = self._library.dsd_client_new(self._path, self._timeout, byref(handle))
        if status:
            raise OSError(status, os.strerror(status))
        self._handle: CLIENT | None = handle
        self._free = weakref.finalize(self, self._library.dsd_client_free, handle)
        self._free.atexit = False

    def close(self) -> None:
        """Close the connection. A call of a closed client raises a ValueError."""
        with self._lock:
            self._handle = None
            self._free()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _after_fork(self) -> None:
        if self._lock.locked() and self._handle is not None:
            self._free.detach()
            self._open()
        self._lock = threading.Lock()

    def _ask[T](self, call: str, kind: _Kind[T], *arguments: bytes | int) -> T | None:
        answer = kind.pointer()
        with self._lock:
            if self._handle is None:
                raise ValueError("the client is closed")
            status = getattr(self._library, call)(self._handle, *arguments, byref(answer))
            if status:
                raise OSError(status, self._library.dsd_client_error(self._handle).decode())
        if not answer:
            return None
        try:
            return kind.read(answer.contents)
        finally:
            getattr(self._library, kind.free)(answer)

    def _one[T](self, call: str, kind: _Kind[Page[T]], key: bytes | int) -> T | None:
        found = self._ask(call, kind, key)
        return None if found is None else found.entries[0]

    def _page[T](self, call: str, kind: _Kind[Page[T]], after: str, prefix: str, limit: int) -> Page[T]:
        page = self._ask(call, kind, _text(after), _text(prefix), _number(limit))
        return Page([], None) if page is None else page

    def domains(self) -> list[Domain]:
        """Every domain whose users and groups the daemon answers for."""
        return self._ask("dsd_domains_all", _DOMAINS) or []

    def user_by_name(self, name: str) -> User | None:
        """The user of this name, in any form of it that the daemon of the user's domain takes."""
        return self._one("dsd_user_by_name", _USERS, _text(name))

    def user_by_uid(self, uid: int) -> User | None:
        """The user of this uid."""
        return self._one("dsd_user_by_uid", _USERS, _number(uid))

    def user_by_sid(self, sid: str) -> User | None:
        """The user of this SID."""
        return self._one("dsd_user_by_sid", _USERS, _text(sid))

    def user_by_uuid(self, uuid: str) -> User | None:
        """The user of this UUID."""
        return self._one("dsd_user_by_uuid", _USERS, _text(uuid))

    def users_page(self, after: str = "", prefix: str = "", limit: int = 0) -> Page[User]:
        """The users whose names follow `after` and begin with `prefix`.

        The page holds at most `limit` users, or as many as the daemon gives where that is 0.
        """
        return self._page("dsd_users_page", _USERS, after, prefix, limit)

    def users(self, prefix: str = "") -> Iterator[User]:
        """Every user whose name begins with `prefix`, asked for a page at a time."""
        return _listing(self.users_page, prefix)

    def group_by_name(self, name: str) -> Group | None:
        """The group of this name, in any form of it that the daemon of the group's domain takes."""
        return self._one("dsd_group_by_name", _GROUPS, _text(name))

    def group_by_gid(self, gid: int) -> Group | None:
        """The group of this gid."""
        return self._one("dsd_group_by_gid", _GROUPS, _number(gid))

    def group_by_sid(self, sid: str) -> Group | None:
        """The group of this SID."""
        return self._one("dsd_group_by_sid", _GROUPS, _text(sid))

    def group_by_uuid(self, uuid: str) -> Group | None:
        """The group of this UUID."""
        return self._one("dsd_group_by_uuid", _GROUPS, _text(uuid))

    def groups_page(self, after: str = "", prefix: str = "", limit: int = 0) -> Page[Group]:
        """The groups whose names follow `after` and begin with `prefix`, as `users_page` gives users."""
        return self._page("dsd_groups_page", _GROUPS, after, prefix, limit)

    def groups(self, prefix: str = "") -> Iterator[Group]:
        """Every group whose name begins with `prefix`, asked for a page at a time."""
        return _listing(self.groups_page, prefix)

    def user_gids_by_name(self, name: str) -> list[int] | None:
        """The gids of the groups of the user of this name, or None where there is no such user.

        The first is the gid of the user's primary group. The gids of the other groups that list the user
        among their members follow it in rising order.
        """
        return self._ask("dsd_user_gids_by_name", _GIDS, _text(name))

    def user_gids_by_uid(self, uid: int) -> list[int] | None:
        """The gids of the groups of the user of this uid, as `user_gids_by_name` gives them."""
        return self._ask("dsd_user_gids_by_uid", _GIDS, _number(uid))

    def user_gids_by_sid(self, sid: str) -> list[int] | None:
        """The gids of the groups of the user of this SID, as `user_gids_by_name` gives them."""
        return self._ask("dsd_user_gids_by_sid", _GIDS, _text(sid))

    def user_gids_by_uuid(self, uuid: str) -> list[int] | None:
        """The gids of the groups of the user of this UUID, as `user_gids_by_name` gives them."""
        return self._ask("dsd_user_gids_by_uuid", _GIDS, _text(uuid))


_clients: weakref.WeakSet[Client] = weakref.WeakSet()


def _after_fork() -> None:
    for client in list(_clients):
        client._after_fork()


os.register_at_fork(after_in_child=_after_fork)
