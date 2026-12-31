/* SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS */
/* SPDX-License-Identifier: MIT */

/*
 * The protocol of truenas_dsd's request socket, in the language of RFC 4506.
 *
 * A client sends a dsd_request, and the daemon answers it with a dsd_reply. Before each message comes its
 * length in bytes, which is an unsigned int and does not count itself. The daemon answers the requests of a
 * connection one at a time and in order.
 *
 * Every message of every version begins with vers and id. A reply gives the version that the daemon speaks
 * and the id of the request that it answers. A request that is longer than DSD_REQUEST_MAX, or too short to
 * hold both, closes the connection unanswered. No reply is longer than DSD_REPLY_MAX, and a request whose
 * answer would make one so is refused as DSD_TOO_LARGE.
 *
 * The daemon answers from its cache. It may hold a DSD_USER, a DSD_GROUP or a DSD_USER_GIDS that finds
 * nothing there until a run of its own has asked the directory, and it refuses one as DSD_UNASKED where no
 * run has done so in time.
 */

const DSD_VERSION = 1;
const DSD_REQUEST_MAX = 65536;
const DSD_REPLY_MAX = 67108864;

typedef string dsd_text<>;          /* UTF-8 without a NUL */

enum dsd_op {
    DSD_DOMAINS = 1,
    DSD_USER = 2,
    DSD_GROUP = 3,
    DSD_USERS = 4,
    DSD_GROUPS = 5,
    DSD_USER_GIDS = 6
};

enum dsd_key_kind {
    DSD_BY_NAME = 1,
    DSD_BY_ID = 2,
    DSD_BY_SID = 3,
    DSD_BY_UUID = 4
};

union dsd_key switch (dsd_key_kind kind) {
case DSD_BY_NAME:
    dsd_text name;                  /* in each form that the daemon of the entry's domain takes */
case DSD_BY_ID:
    unsigned int id;                /* the uid of a user, the gid of a group */
case DSD_BY_SID:
    dsd_text sid;                   /* [MS-DTYP] 2.4.2.1 */
case DSD_BY_UUID:
    dsd_text uuid;                  /* RFC 4122 3 */
};

struct dsd_range {
    dsd_text after;                 /* the name after which the page starts, empty for the first page */
    dsd_text prefix;                /* the start that every name of the page has, which may be empty */
    unsigned int limit;             /* how many entries the page holds at most, 0 for as many as may be */
};

union dsd_call switch (dsd_op op) {
case DSD_DOMAINS:
    void;
case DSD_USER:
    dsd_key user;
case DSD_GROUP:
    dsd_key group;
case DSD_USERS:
    dsd_range users;
case DSD_GROUPS:
    dsd_range groups;
case DSD_USER_GIDS:
    dsd_key gids_of;                /* the user, as DSD_USER takes one */
};

struct dsd_request {
    unsigned int vers;              /* DSD_VERSION */
    unsigned int id;                /* any number, which the reply repeats */
    dsd_call call;
};

struct dsd_domain {
    dsd_text name;                  /* the DNS name */
};

/* What the directory does not give an entry is absent. */

struct dsd_user {
    dsd_text domain;                /* the DNS name of the user's domain */
    dsd_text name;                  /* as the domain's daemon writes it */
    unsigned int uid;
    unsigned int gid;               /* of the primary group */
    dsd_text gecos;
    dsd_text home;
    dsd_text shell;
    dsd_text *display_name;
    dsd_text *principal;            /* in which the KDC issues the user's tickets */
    dsd_text *sid;
    dsd_text *uuid;                 /* objectGUID, ipaUniqueID or entryUUID */
};

struct dsd_group {
    dsd_text domain;                /* the DNS name of the group's domain */
    dsd_text name;                  /* as the domain's daemon writes it */
    unsigned int gid;
    dsd_text *sid;
    dsd_text *uuid;                 /* objectGUID, ipaUniqueID or entryUUID */
    dsd_text members<>;             /* the users' names, sorted */
};

/*
 * A page holds its entries in the order of their names. It ends before an entry that would make its reply
 * longer than DSD_REPLY_MAX.
 */

struct dsd_users_page {
    dsd_user entries<>;
    dsd_text *next;                 /* the `after` of the next page, absent where no entry follows */
};

struct dsd_groups_page {
    dsd_group entries<>;
    dsd_text *next;                 /* the `after` of the next page, absent where no entry follows */
};

/*
 * The gids of a user's groups. The first is the gid of the user's primary group. The gids of the other groups
 * that list the user among their members follow it, sorted as numbers.
 */

typedef unsigned int dsd_gids<>;

union dsd_answer switch (dsd_op op) {
case DSD_DOMAINS:
    dsd_domain domains<>;
case DSD_USER:
    dsd_user *user;                 /* absent where no domain has it */
case DSD_GROUP:
    dsd_group *group;               /* absent where no domain has it */
case DSD_USERS:
    dsd_users_page users;
case DSD_GROUPS:
    dsd_groups_page groups;
case DSD_USER_GIDS:
    dsd_gids *gids;                 /* absent where no domain has the user */
};

enum dsd_status {
    DSD_OK = 0,
    DSD_BAD_VERSION = 1,            /* the daemon does not speak the version of the request */
    DSD_BAD_REQUEST = 2,            /* the request does not decode */
    DSD_BAD_ARGUMENT = 3,           /* the text of a SID or a UUID is none */
    DSD_UNAVAILABLE = 4,            /* no build of the cache has been kept yet */
    DSD_AMBIGUOUS = 5,              /* several names differ from the one asked for in case alone */
    DSD_UNCONFIRMED = 6,            /* the name matches beyond ASCII case, which no DC has confirmed */
    DSD_STOPPING = 7,               /* the daemon is stopping */
    DSD_FAILED = 8,                 /* the daemon could not read the cache, and its log gives the reason */
    DSD_TOO_LARGE = 9,              /* the answer takes more than DSD_REPLY_MAX */
    DSD_UNASKED = 10                /* the cache lacks the entry, and the directory was not asked in time */
};

union dsd_outcome switch (dsd_status status) {
case DSD_OK:
    dsd_answer answer;
default:
    dsd_text reason;                /* a line for a person to read */
};

struct dsd_reply {
    unsigned int vers;              /* the version that the daemon speaks */
    unsigned int id;                /* the id of the request */
    dsd_outcome outcome;
};
