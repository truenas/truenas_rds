# SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
# SPDX-License-Identifier: MIT
"""The users and groups of a host's directories, from the daemon truenas_dsd.

    from truenas_dsd_client import Client

    with Client() as client:
        ann = client.user_by_name("AD\\\\ann")
        for user in client.users():
            print(user.name, user.uid)

A lookup that finds nothing gives None. A call that fails raises an OSError with the errno that the function
of truenas_dsd_client.h gives and the reason as its text, so one that takes too long raises a TimeoutError.
An argument that no request can hold raises a ValueError.
"""

from .client import Client, Domain, Group, Page, User

__all__ = ["Client", "Domain", "Group", "Page", "User"]
