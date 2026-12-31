// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

// The users and groups of a host's directories, from the daemon truenas_dsd. Link with -ltruenas_dsd_client.
//
// A function that gives an int gives 0, or an errno where it failed, and dsd_client_error() then has the
// reason. A lookup that finds nothing has not failed. It gives 0 and sets what it found to NULL.
//
//   EAGAIN           The daemon has not read the directories yet, or it is stopping, or its cache lacks the
//                    entry and it could not ask the directory in time.
//   EINVAL           An argument is not one that the function takes.
//   EIO              The daemon could not read its cache, or the library failed.
//   EMSGSIZE         The answer takes more than a reply of the daemon holds.
//   ENOTUNIQ         Several names differ from the one asked for in case alone, or the one that matches does
//                    so beyond ASCII case, which no domain controller has confirmed.
//   EPROTO           The daemon's answer does not follow the protocol.
//   EPROTONOSUPPORT  The daemon speaks another version of the protocol.
//   ETIMEDOUT        The daemon did not answer within the client's timeout.
//
// Any other errno is that of a call on the daemon's socket, such as ENOENT and ECONNREFUSED where no daemon
// runs.
//
// The library allocates every answer, and one call of the answer's own function frees all of it. Until then
// it stays as it is, even once its client is freed.
//
// The calls of one client may not overlap, so threads that ask at the same time each need a client of their
// own. No function is a cancellation point. A cancellation that comes while a thread is inside a function
// acts after the function has returned, so a thread that waits for the daemon ends no sooner than its call
// does.
//
// A client keeps its connection from one call to the next. The connection takes no descriptor below 3, even
// in a program that has closed its standard input, output or error. A child after fork() may use its parent's
// client, unless a call of it was under way at the fork. The library knows a child of fork() by a handler
// of pthread_atfork() and any other child by its pid, so a child that fork() did not make and that has its
// parent's pid needs a client of its own.
//
// A text is UTF-8 and ends in a NUL.

#ifndef TRUENAS_DSD_CLIENT_H
#define TRUENAS_DSD_CLIENT_H

// cbindgen writes this file from the source of truenas_dsd_capi. Change it there.

#include <stddef.h>
#include <stdint.h>

// A client of the daemon.
struct dsd_client;

// A domain whose users and groups the daemon answers for.
struct dsd_domain {
  // The DNS name.
  const char *name;
};

// The domains.
struct dsd_domains {
  // An array of `count` domains.
  const struct dsd_domain *entries;
  // How many domains there are.
  size_t count;
};

// A user.
struct dsd_user {
  // The DNS name of the user's domain.
  const char *domain;
  // The name, as the domain's daemon writes it.
  const char *name;
  // The uid.
  uint32_t uid;
  // The gid of the primary group.
  uint32_t gid;
  // The GECOS field.
  const char *gecos;
  // The home directory.
  const char *home;
  // The login shell.
  const char *shell;
  // The name for display, or NULL where the directory gives none.
  const char *display_name;
  // The principal in which the KDC issues the user's tickets, or NULL where there is none.
  const char *principal;
  // The SID, such as "S-1-5-21-1-2-3-1104", or NULL where the directory gives none.
  const char *sid;
  // The UUID, an `objectGUID`, `ipaUniqueID` or `entryUUID`, or NULL where the directory gives none.
  const char *uuid;
};

// Users in the order of their names.
struct dsd_users {
  // An array of `count` users.
  const struct dsd_user *entries;
  // How many users there are.
  size_t count;
  // The `after` with which `dsd_users_page` gives the next page, or NULL where no user follows.
  const char *next;
};

// A group.
struct dsd_group {
  // The DNS name of the group's domain.
  const char *domain;
  // The name, as the domain's daemon writes it.
  const char *name;
  // The gid.
  uint32_t gid;
  // The SID, such as "S-1-5-21-1-2-3-513", or NULL where the directory gives none.
  const char *sid;
  // The UUID, an `objectGUID`, `ipaUniqueID` or `entryUUID`, or NULL where the directory gives none.
  const char *uuid;
  // An array of the names of the `member_count` users that are members, sorted.
  const char *const *members;
  // How many members there are.
  size_t member_count;
};

// Groups in the order of their names.
struct dsd_groups {
  // An array of `count` groups.
  const struct dsd_group *entries;
  // How many groups there are.
  size_t count;
  // The `after` with which `dsd_groups_page` gives the next page, or NULL where no group follows.
  const char *next;
};

// The gids of a user's groups.
struct dsd_gids {
  // An array of `count` gids. The first is the gid of the user's primary group. The gids of the other
  // groups that list the user among their members follow it in rising order.
  const uint32_t *entries;
  // How many gids there are.
  size_t count;
};

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

// Set `client` to a client of the daemon that takes requests at `path`, or at its usual socket where `path`
// is NULL. A call of the client that takes longer than `timeout_ms` milliseconds fails, and 0 is refused.
// The client connects at its first call, and every call of a client whose `path` is empty fails with EINVAL.
//
// The client believes whoever listens at `path`, so no user but the daemon's own and root may be able to put
// a socket there.
int dsd_client_new(const char *path, uint32_t timeout_ms, struct dsd_client **client);

// Free `client`, which may be NULL. The answers that it gave stay.
void dsd_client_free(struct dsd_client *client);

// The reason why a call of `client` last failed, in a line for a person to read. It holds until the next
// call of `client`. It is empty where no call has failed, and where `client` is NULL.
const char *dsd_client_error(const struct dsd_client *client);

// Set `found` to every domain whose users and groups the daemon answers for.
int dsd_domains_all(struct dsd_client *client, struct dsd_domains **found);

// Free `domains`, which may be NULL, and all that they point to.
void dsd_domains_free(struct dsd_domains *domains);

// Set `found` to the user named `name`, in any form of the name that the daemon of the user's domain takes,
// or to NULL where there is none.
int dsd_user_by_name(struct dsd_client *client, const char *name, struct dsd_users **found);

// Set `found` to the user of the uid `uid`, or to NULL where there is none.
int dsd_user_by_uid(struct dsd_client *client, uint32_t uid, struct dsd_users **found);

// Set `found` to the user of the SID `sid`, or to NULL where there is none.
int dsd_user_by_sid(struct dsd_client *client, const char *sid, struct dsd_users **found);

// Set `found` to the user of the UUID `uuid`, or to NULL where there is none.
int dsd_user_by_uuid(struct dsd_client *client, const char *uuid, struct dsd_users **found);

// Set `page` to the users whose names come after `after`, in the order of the names. `after` is the `next`
// of the page before, or NULL for the first page. Where `prefix` is not NULL, every name on the page begins
// with it. The page holds no more than `limit` users, and as many as the daemon gives where `limit` is 0.
int dsd_users_page(struct dsd_client *client,
                   const char *after,
                   const char *prefix,
                   uint32_t limit,
                   struct dsd_users **page);

// Free `users`, which may be NULL, and all that they point to.
void dsd_users_free(struct dsd_users *users);

// Set `found` to the group named `name`, in any form of the name that the daemon of the group's domain
// takes, or to NULL where there is none.
int dsd_group_by_name(struct dsd_client *client, const char *name, struct dsd_groups **found);

// Set `found` to the group of the gid `gid`, or to NULL where there is none.
int dsd_group_by_gid(struct dsd_client *client, uint32_t gid, struct dsd_groups **found);

// Set `found` to the group of the SID `sid`, or to NULL where there is none.
int dsd_group_by_sid(struct dsd_client *client, const char *sid, struct dsd_groups **found);

// Set `found` to the group of the UUID `uuid`, or to NULL where there is none.
int dsd_group_by_uuid(struct dsd_client *client, const char *uuid, struct dsd_groups **found);

// Set `page` to the groups whose names come after `after`, as `dsd_users_page` does for users.
int dsd_groups_page(struct dsd_client *client,
                    const char *after,
                    const char *prefix,
                    uint32_t limit,
                    struct dsd_groups **page);

// Free `groups`, which may be NULL, and all that they point to.
void dsd_groups_free(struct dsd_groups *groups);

// Set `found` to the gids of the groups of the user named `name`, in any form of the name that the daemon of
// the user's domain takes, or to NULL where there is no such user.
int dsd_user_gids_by_name(struct dsd_client *client, const char *name, struct dsd_gids **found);

// Set `found` to the gids of the groups of the user of the uid `uid`, or to NULL where there is no such
// user.
int dsd_user_gids_by_uid(struct dsd_client *client, uint32_t uid, struct dsd_gids **found);

// Set `found` to the gids of the groups of the user of the SID `sid`, or to NULL where there is no such
// user.
int dsd_user_gids_by_sid(struct dsd_client *client, const char *sid, struct dsd_gids **found);

// Set `found` to the gids of the groups of the user of the UUID `uuid`, or to NULL where there is no such
// user.
int dsd_user_gids_by_uuid(struct dsd_client *client, const char *uuid, struct dsd_gids **found);

// Free `gids`, which may be NULL.
void dsd_gids_free(struct dsd_gids *gids);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* TRUENAS_DSD_CLIENT_H */
