// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include <truenas_dsd_client.h>

#define CHECK(condition)                                               \
  do {                                                                 \
    if (!(condition)) {                                                \
      fprintf(stderr, "calls.c:%d: %s\n", __LINE__, #condition);       \
      exit(1);                                                         \
    }                                                                  \
  } while (0)

static const uint32_t PATIENT = 120000;

static int same(const char *text, const char *expected) {
  return expected ? text && !strcmp(text, expected) : !text;
}

static struct dsd_client *client_of(const char *path, uint32_t timeout_ms) {
  struct dsd_client *client;
  CHECK(!dsd_client_new(path, timeout_ms, &client));
  CHECK(client && same(dsd_client_error(client), ""));
  return client;
}

static void check_ann(const struct dsd_user *ann) {
  CHECK(same(ann->domain, "ad.test"));
  CHECK(same(ann->name, "AD\\ann"));
  CHECK(ann->uid == 11104);
  CHECK(ann->gid == 10513);
  CHECK(same(ann->gecos, "Ann \xc3\x85s"));
  CHECK(same(ann->home, "/home/AD/ann"));
  CHECK(same(ann->shell, "/bin/sh"));
  CHECK(same(ann->display_name, "Ann \xc3\x85s"));
  CHECK(same(ann->principal, "ann@AD.TEST"));
  CHECK(same(ann->sid, "S-1-5-21-1-2-3-1104"));
  CHECK(same(ann->uuid, "6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f"));
}

static void check_bo(const struct dsd_user *bo) {
  CHECK(same(bo->domain, "ad.test"));
  CHECK(same(bo->name, "AD\\bo"));
  CHECK(bo->uid == 4294967294);
  CHECK(bo->gid == 10513);
  CHECK(same(bo->gecos, ""));
  CHECK(same(bo->home, "/"));
  CHECK(same(bo->shell, ""));
  CHECK(same(bo->display_name, ""));
  CHECK(same(bo->principal, NULL));
  CHECK(same(bo->sid, "S-1-5-21-1-2-3-1105"));
  CHECK(same(bo->uuid, NULL));
}

static void check_admins(const struct dsd_group *admins) {
  CHECK(same(admins->domain, "ad.test"));
  CHECK(same(admins->name, "AD\\admins"));
  CHECK(admins->gid == 10512);
  CHECK(same(admins->sid, "S-1-5-21-1-2-3-512"));
  CHECK(same(admins->uuid, NULL));
  CHECK(admins->member_count == 1);
  CHECK(same(admins->members[0], "AD\\ann"));
}

static void check_staff(const struct dsd_group *staff) {
  CHECK(same(staff->domain, "ad.test"));
  CHECK(same(staff->name, "AD\\staff"));
  CHECK(staff->gid == 10513);
  CHECK(same(staff->sid, "S-1-5-21-1-2-3-513"));
  CHECK(same(staff->uuid, "0f0e0d0c-0b0a-4908-8706-050403020100"));
  CHECK(staff->member_count == 2);
  CHECK(same(staff->members[0], "AD\\ann"));
  CHECK(same(staff->members[1], "AD\\bo"));
}

static void check_nobody(const struct dsd_group *nobody) {
  CHECK(same(nobody->domain, "ds.test"));
  CHECK(same(nobody->name, "nobody"));
  CHECK(nobody->gid == 3000);
  CHECK(same(nobody->sid, NULL));
  CHECK(same(nobody->uuid, NULL));
  CHECK(nobody->member_count == 0);
}

static void one_user(int status, struct dsd_users *found, void (*check)(const struct dsd_user *)) {
  CHECK(!status);
  CHECK(found && found->count == 1 && !found->next);
  check(&found->entries[0]);
  dsd_users_free(found);
}

static void one_group(int status, struct dsd_groups *found, void (*check)(const struct dsd_group *)) {
  CHECK(!status);
  CHECK(found && found->count == 1 && !found->next);
  check(&found->entries[0]);
  dsd_groups_free(found);
}

static void users(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_users *found;
  int status;
  status = dsd_user_by_name(client, "AD\\ann", &found);
  one_user(status, found, check_ann);
  status = dsd_user_by_uid(client, 11104, &found);
  one_user(status, found, check_ann);
  status = dsd_user_by_uid(client, 4294967294, &found);
  one_user(status, found, check_bo);
  status = dsd_user_by_sid(client, "S-1-5-21-1-2-3-1105", &found);
  one_user(status, found, check_bo);
  status = dsd_user_by_uuid(client, "6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f", &found);
  one_user(status, found, check_ann);
  CHECK(!dsd_user_by_name(client, "di", &found) && !found);
  CHECK(same(dsd_client_error(client), ""));
  dsd_client_free(client);
}

static void gids_of_ann(int status, struct dsd_gids *found) {
  CHECK(!status);
  CHECK(found && found->count == 3);
  CHECK(found->entries[0] == 10513);
  CHECK(found->entries[1] == 10512);
  CHECK(found->entries[2] == 4294967295);
  dsd_gids_free(found);
}

static void gids(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_gids *found, *kept;
  int status;
  status = dsd_user_gids_by_name(client, "AD\\ann", &found);
  gids_of_ann(status, found);
  status = dsd_user_gids_by_uid(client, 11104, &found);
  gids_of_ann(status, found);
  status = dsd_user_gids_by_sid(client, "S-1-5-21-1-2-3-1104", &found);
  gids_of_ann(status, found);
  status = dsd_user_gids_by_uuid(client, "6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f", &found);
  gids_of_ann(status, found);
  CHECK(!dsd_user_gids_by_uid(client, 4294967294, &found));
  CHECK(found && found->count == 1 && found->entries[0] == 10513);
  dsd_gids_free(found);
  CHECK(!dsd_user_gids_by_name(client, "cy", &found));
  CHECK(found && found->count == 0);
  dsd_gids_free(found);
  CHECK(!dsd_user_gids_by_name(client, "di", &found) && !found);
  CHECK(same(dsd_client_error(client), ""));

  found = NULL;
  CHECK(!dsd_user_gids_by_uid(client, 11104, &kept));
  found = kept;
  CHECK(dsd_user_gids_by_uid(NULL, 11104, &found) == EINVAL && !found);
  CHECK(dsd_user_gids_by_uid(client, 11104, NULL) == EINVAL);
  CHECK(same(dsd_client_error(client), "the place for the answer is NULL"));
  found = kept;
  CHECK(dsd_user_gids_by_name(client, NULL, &found) == EINVAL && !found);
  CHECK(same(dsd_client_error(client), "a text is NULL that may not be"));
  found = kept;
  CHECK(dsd_user_gids_by_sid(client, "\xff", &found) == EINVAL && !found);
  found = kept;
  CHECK(dsd_user_gids_by_uuid(client, "\xff", &found) == EINVAL && !found);
  CHECK(same(dsd_client_error(client), "a text is not UTF-8"));
  dsd_client_free(client);
  CHECK(kept->count == 3 && kept->entries[2] == 4294967295);
  dsd_gids_free(kept);
  dsd_gids_free(NULL);
}

static void groups(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_groups *found;
  int status;
  status = dsd_group_by_name(client, "AD\\staff", &found);
  one_group(status, found, check_staff);
  status = dsd_group_by_gid(client, 3000, &found);
  one_group(status, found, check_nobody);
  status = dsd_group_by_sid(client, "S-1-5-21-1-2-3-513", &found);
  one_group(status, found, check_staff);
  status = dsd_group_by_uuid(client, "0f0e0d0c-0b0a-4908-8706-050403020100", &found);
  one_group(status, found, check_staff);
  CHECK(!dsd_group_by_name(client, "AD\\ann", &found) && !found);
  dsd_client_free(client);
}

static void domains(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_domains *found;
  CHECK(!dsd_domains_all(client, &found));
  CHECK(found->count == 2);
  CHECK(same(found->entries[0].name, "ad.test"));
  CHECK(same(found->entries[1].name, "ds.test"));
  dsd_domains_free(found);
  dsd_client_free(client);
}

static void pages(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_users *users, *rest;
  CHECK(!dsd_users_page(client, NULL, NULL, 0, &users));
  CHECK(users->count == 2 && same(users->next, "AD\\bo"));
  check_ann(&users->entries[0]);
  check_bo(&users->entries[1]);
  CHECK(!dsd_users_page(client, users->next, NULL, 0, &rest));
  CHECK(rest->count == 1 && !rest->next && same(rest->entries[0].name, "cy"));
  dsd_users_free(users);
  dsd_users_free(rest);

  CHECK(!dsd_users_page(client, "", "", 1, &users));
  CHECK(users->count == 1 && same(users->next, "AD\\ann"));
  dsd_users_free(users);
  CHECK(!dsd_users_page(client, "AD\\ann", "AD\\", 1, &users));
  CHECK(users->count == 1 && !users->next);
  check_bo(&users->entries[0]);
  dsd_users_free(users);
  CHECK(!dsd_users_page(client, NULL, "di", 0, &users));
  CHECK(users && users->count == 0 && !users->next);
  dsd_users_free(users);

  struct dsd_groups *groups;
  CHECK(!dsd_groups_page(client, NULL, NULL, 0, &groups));
  CHECK(groups->count == 2 && same(groups->next, "AD\\staff"));
  check_admins(&groups->entries[0]);
  check_staff(&groups->entries[1]);
  dsd_groups_free(groups);
  CHECK(!dsd_groups_page(client, "AD\\admins", NULL, 1, &groups));
  CHECK(groups->count == 1 && same(groups->next, "AD\\staff"));
  check_staff(&groups->entries[0]);
  dsd_groups_free(groups);
  CHECK(!dsd_groups_page(client, "AD\\admins", "no", 0, &groups));
  CHECK(groups->count == 1 && !groups->next);
  check_nobody(&groups->entries[0]);
  dsd_groups_free(groups);
  dsd_client_free(client);
}

static void failures(const char *path) {
  static const struct {
    const char *name;
    int status;
    const char *reason;
  } all[] = {
      {"BadVersion", EPROTONOSUPPORT, "refused as asked"},
      {"BadRequest", EPROTO, "refused as asked"},
      {"BadArgument", EINVAL, "refused as asked"},
      {"Unavailable", EAGAIN, "refused as asked"},
      {"Ambiguous", ENOTUNIQ, "refused as asked"},
      {"Unconfirmed", ENOTUNIQ, "refused as asked"},
      {"Stopping", EAGAIN, "refused as asked"},
      {"Failed", EIO, "refused as asked"},
      {"TooLarge", EMSGSIZE, "refused as asked"},
      {"Unasked", EAGAIN, "refused as asked"},
      {"closed", ECONNRESET, "the daemon's socket: "},
      {"garbled", EPROTO, "the daemon's reply is malformed: "},
      {"newer", EPROTONOSUPPORT, "the daemon speaks version 2 of the protocol"},
  };
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_users *found;
  for (size_t at = 0; at < sizeof all / sizeof *all; at++) {
    int status = dsd_user_by_name(client, "AD\\ann", &found);
    one_user(status, found, check_ann);
    status = dsd_user_by_name(client, all[at].name, &found);
    const char *reason = dsd_client_error(client);
    if (status != all[at].status || found || strncmp(reason, all[at].reason, strlen(all[at].reason))) {
      fprintf(stderr, "%s gives %d, %s\n", all[at].name, status, reason);
      exit(1);
    }
  }
  dsd_client_free(client);

  client = client_of(path, 50);
  CHECK(dsd_user_by_name(client, "silent", &found) == ETIMEDOUT && !found);
  dsd_client_free(client);

  char nowhere[4096];
  snprintf(nowhere, sizeof nowhere, "%s.none", path);
  client = client_of(nowhere, PATIENT);
  CHECK(dsd_user_by_uid(client, 11104, &found) == ENOENT && !found);
  dsd_client_free(client);

  client = client_of("", PATIENT);
  CHECK(dsd_user_by_uid(client, 11104, &found) == EINVAL && !found);
  CHECK(!strncmp(dsd_client_error(client), "the daemon's socket: ", 21));
  dsd_client_free(client);
}

static void arguments(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT), *none = client;
  CHECK(dsd_client_new(path, 0, &none) == EINVAL && !none);
  CHECK(dsd_client_new(path, PATIENT, NULL) == EINVAL);
  CHECK(!dsd_client_new(NULL, PATIENT, &none) && none);
  dsd_client_free(none);
  CHECK(same(dsd_client_error(NULL), ""));

  struct dsd_users *found = NULL, *users;
  CHECK(!dsd_users_page(client, NULL, NULL, 0, &users));
  found = users;
  CHECK(dsd_user_by_uid(NULL, 11104, &found) == EINVAL && !found);
  CHECK(dsd_user_by_uid(client, 11104, NULL) == EINVAL);
  CHECK(same(dsd_client_error(client), "the place for the answer is NULL"));
  found = users;
  CHECK(dsd_user_by_name(client, NULL, &found) == EINVAL && !found);
  CHECK(same(dsd_client_error(client), "a text is NULL that may not be"));
  found = users;
  CHECK(dsd_user_by_name(client, "\xff", &found) == EINVAL && !found);
  CHECK(same(dsd_client_error(client), "a text is not UTF-8"));
  CHECK(dsd_users_page(client, "\xff", NULL, 0, &found) == EINVAL);
  CHECK(dsd_users_page(client, NULL, "\xff", 0, &found) == EINVAL);
  dsd_users_free(users);

  size_t length = 1 << 16;
  char *name = malloc(length + 1);
  CHECK(name);
  memset(name, 'a', length);
  name[length] = 0;
  CHECK(dsd_user_by_name(client, name, &found) == EINVAL);
  CHECK(same(dsd_client_error(client), "the request is longer than the daemon takes"));
  free(name);
  dsd_client_free(client);

  dsd_client_free(NULL);
  dsd_domains_free(NULL);
  dsd_users_free(NULL);
  dsd_groups_free(NULL);
}

static void lifetimes(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_users *users;
  struct dsd_groups *groups;
  CHECK(!dsd_user_by_uid(client, 11104, &users));
  CHECK(!dsd_group_by_gid(client, 10513, &groups));
  dsd_client_free(client);
  check_ann(users->entries);
  check_staff(groups->entries);
  dsd_groups_free(groups);
  check_ann(users->entries);
  dsd_users_free(users);
}

static void a_child(const char *path) {
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_users *found;
  int status = dsd_user_by_uid(client, 11104, &found);
  one_user(status, found, check_ann);
  pid_t child = fork();
  CHECK(child >= 0);
  status = dsd_user_by_sid(client, "S-1-5-21-1-2-3-1105", &found);
  one_user(status, found, check_bo);
  dsd_client_free(client);
  if (!child) {
    _exit(0);
  }
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
}

struct cancelled {
  struct dsd_client *client;
  struct dsd_client *of_nobody;
  int came_back;
};

static void *is_cancelled(void *argument) {
  struct cancelled *held = argument;
  struct dsd_users *found;
  CHECK(!pthread_cancel(pthread_self()));
  CHECK(dsd_user_by_uid(held->of_nobody, 11104, &found) == ENOENT && !found);
  dsd_client_free(held->of_nobody);
  int status = dsd_user_by_uid(held->client, 11104, &found);
  one_user(status, found, check_ann);
  dsd_client_free(held->client);
  held->came_back = 1;
  pthread_testcancel();
  return NULL;
}

static void a_cancelled_thread(const char *path) {
  char nowhere[4096];
  snprintf(nowhere, sizeof nowhere, "%s.none", path);
  struct cancelled held = {client_of(path, PATIENT), client_of(nowhere, PATIENT), 0};
  pthread_t thread;
  void *how;
  CHECK(!pthread_create(&thread, NULL, is_cancelled, &held));
  CHECK(!pthread_join(thread, &how));
  CHECK(how == PTHREAD_CANCELED && held.came_back);
}

static void a_closed_standard_input(const char *path) {
  CHECK(!close(STDIN_FILENO));
  struct dsd_client *client = client_of(path, PATIENT);
  struct dsd_users *found;
  int status = dsd_user_by_uid(client, 11104, &found);
  one_user(status, found, check_ann);
  CHECK(fcntl(STDIN_FILENO, F_GETFD) == -1 && errno == EBADF);
  dsd_client_free(client);
}

int main(int argc, char **argv) {
  static const struct {
    const char *name;
    void (*run)(const char *path);
  } cases[] = {
      {"users", users},       {"groups", groups},       {"domains", domains},     {"pages", pages},
      {"failures", failures}, {"arguments", arguments}, {"lifetimes", lifetimes}, {"a_child", a_child},
      {"gids", gids},
      {"a_cancelled_thread", a_cancelled_thread},
      {"a_closed_standard_input", a_closed_standard_input},
  };
  for (size_t at = 0; argc == 3 && at < sizeof cases / sizeof *cases; at++) {
    if (!strcmp(argv[2], cases[at].name)) {
      cases[at].run(argv[1]);
      return 0;
    }
  }
  fprintf(stderr, "usage: calls SOCKET CASE\n");
  return 2;
}
