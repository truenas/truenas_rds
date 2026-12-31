// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pthread.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(condition)                                               \
  do {                                                                 \
    if (!(condition)) {                                                \
      fprintf(stderr, "nss.c:%d: %s\n", __LINE__, #condition);         \
      exit(1);                                                         \
    }                                                                  \
  } while (0)

#define MEMBERS 20000
#define ROUNDS 20

static const char **socket_of_the_module;
static enum nss_status (*user_of_the_module)(uid_t, struct passwd *, char *, size_t, int *);
static int came_back;

static int same(const char *text, const char *expected) { return text && !strcmp(text, expected); }

static void use_the_module(const char *socket) {
  void *module;
  CHECK(!__nss_configure_lookup("passwd", "truenas_dsd"));
  CHECK(!__nss_configure_lookup("group", "truenas_dsd"));
  CHECK(!__nss_configure_lookup("initgroups", "truenas_dsd"));
  module = dlopen("libnss_truenas_dsd.so.2", RTLD_NOW);
  CHECK(module);
  socket_of_the_module = dlsym(module, "truenas_dsd_nss_socket");
  CHECK(socket_of_the_module && !*socket_of_the_module);
  *socket_of_the_module = socket;
  *(void **)&user_of_the_module = dlsym(module, "_nss_truenas_dsd_getpwuid_r");
  CHECK(user_of_the_module);
}

static int sockets(void) {
  struct stat status;
  int descriptor, count = 0;
  for (descriptor = 0; descriptor < 256; descriptor++) {
    if (!fstat(descriptor, &status) && S_ISSOCK(status.st_mode)) {
      count++;
    }
  }
  return count;
}

static void check_ann(const struct passwd *ann) {
  CHECK(ann && same(ann->pw_name, "AD\\ann"));
  CHECK(same(ann->pw_passwd, "*"));
  CHECK(ann->pw_uid == 11104);
  CHECK(ann->pw_gid == 10513);
  CHECK(same(ann->pw_gecos, "Ann \xc3\x85s"));
  CHECK(same(ann->pw_dir, "/home/AD/ann"));
  CHECK(same(ann->pw_shell, "/bin/sh"));
}

static void check_bo(const struct passwd *bo) {
  CHECK(bo && same(bo->pw_name, "AD\\bo"));
  CHECK(same(bo->pw_passwd, "*"));
  CHECK(bo->pw_uid == 4294967294);
  CHECK(bo->pw_gid == 10513);
  CHECK(same(bo->pw_gecos, ""));
  CHECK(same(bo->pw_dir, "/"));
  CHECK(same(bo->pw_shell, ""));
}

static void check_cy(const struct passwd *cy) {
  CHECK(cy && same(cy->pw_name, "cy"));
  CHECK(cy->pw_uid == 3001 && cy->pw_gid == 3000);
  CHECK(same(cy->pw_gecos, "Cy") && same(cy->pw_dir, "/home/cy") && same(cy->pw_shell, "/bin/bash"));
}

static void check_admins(const struct group *admins) {
  CHECK(admins && same(admins->gr_name, "AD\\admins"));
  CHECK(same(admins->gr_passwd, "*"));
  CHECK(admins->gr_gid == 10512);
  CHECK(same(admins->gr_mem[0], "AD\\ann") && !admins->gr_mem[1]);
}

static void check_staff(const struct group *staff) {
  CHECK(staff && same(staff->gr_name, "AD\\staff"));
  CHECK(same(staff->gr_passwd, "*"));
  CHECK(staff->gr_gid == 10513);
  CHECK(same(staff->gr_mem[0], "AD\\ann") && same(staff->gr_mem[1], "AD\\bo") && !staff->gr_mem[2]);
}

static void check_big(const struct group *big) {
  char name[16];
  int at;
  CHECK(big && same(big->gr_name, "big") && big->gr_gid == 70000);
  for (at = 0; at < MEMBERS; at++) {
    snprintf(name, sizeof name, "member%05d", at);
    CHECK(same(big->gr_mem[at], name));
  }
  CHECK(!big->gr_mem[MEMBERS]);
}

static void check_nobody(const struct group *nobody) {
  CHECK(nobody && same(nobody->gr_name, "nobody") && nobody->gr_gid == 3000);
  CHECK(!nobody->gr_mem[0]);
}

static void users(void) {
  struct passwd pw, *found;
  char buffer[256];
  CHECK(!getpwnam_r("AD\\ann", &pw, buffer, sizeof buffer, &found) && found == &pw);
  check_ann(found);
  CHECK(!getpwuid_r(4294967294, &pw, buffer, sizeof buffer, &found) && found == &pw);
  check_bo(found);
  check_cy(getpwnam("cy"));
  check_ann(getpwuid(11104));
  CHECK(!getpwnam_r("di", &pw, buffer, sizeof buffer, &found) && !found);
  CHECK(!getpwuid_r(1, &pw, buffer, sizeof buffer, &found) && !found);
  CHECK(!getpwnam_r("\xff", &pw, buffer, sizeof buffer, &found) && !found);

  CHECK(getpwnam_r("AD\\ann", &pw, buffer, 37, &found) == ERANGE && !found);
  CHECK(!getpwnam_r("AD\\ann", &pw, buffer, 38, &found) && found == &pw);
  check_ann(found);
}

static void groups(void) {
  struct group gr, *found;
  char buffer[256];
  CHECK(!getgrnam_r("AD\\staff", &gr, buffer, sizeof buffer, &found) && found == &gr);
  check_staff(found);
  CHECK(!getgrgid_r(10512, &gr, buffer, sizeof buffer, &found) && found == &gr);
  check_admins(found);
  check_nobody(getgrgid(3000));
  CHECK(!getgrnam_r("AD\\ann", &gr, buffer, sizeof buffer, &found) && !found);
  CHECK(!getgrgid_r(1, &gr, buffer, sizeof buffer, &found) && !found);
  CHECK(!getgrnam_r("\xff", &gr, buffer, sizeof buffer, &found) && !found);

  CHECK(getgrnam_r("AD\\staff", &gr, buffer, 16, &found) == ERANGE && !found);
  CHECK(!getgrnam_r("AD\\staff", &gr, buffer, sizeof buffer, &found) && found == &gr);
  check_staff(found);

  CHECK(getgrnam_r("AD\\staff", &gr, buffer, 16, &found) == ERANGE && !found);
  CHECK(!getgrgid_r(10512, &gr, buffer, sizeof buffer, &found) && found == &gr);
  check_admins(found);
  CHECK(!getgrnam_r("AD\\staff", &gr, buffer, sizeof buffer, &found) && found == &gr);
  check_staff(found);
}

static void a_large_group(void) {
  check_big(getgrnam("big"));
  check_big(getgrgid(70000));
}

static void gids(void) {
  gid_t list[8];
  int count = 8;
  CHECK(getgrouplist("AD\\ann", 10513, list, &count) == 3 && count == 3);
  CHECK(list[0] == 10513 && list[1] == 10512 && list[2] == 4294967295);
  count = 2;
  CHECK(getgrouplist("AD\\ann", 10513, list, &count) == -1 && count == 3);
  count = 8;
  CHECK(getgrouplist("AD\\bo", 10513, list, &count) == 1 && count == 1 && list[0] == 10513);
  count = 8;
  CHECK(getgrouplist("AD\\bo", 5, list, &count) == 2 && count == 2 && list[0] == 5 && list[1] == 10513);
  count = 8;
  CHECK(getgrouplist("cy", 5, list, &count) == 1 && count == 1 && list[0] == 5);
  count = 8;
  CHECK(getgrouplist("di", 5, list, &count) == 1 && count == 1 && list[0] == 5);
  count = 8;
  CHECK(getgrouplist("Unasked", 5, list, &count) == 1 && count == 1 && list[0] == 5);
  count = 8;
  CHECK(getgrouplist("root", 0, list, &count) == 1 && count == 1 && list[0] == 0);
}

static void listings(void) {
  struct passwd pw, *user;
  struct group gr, *group;
  char small[8], buffer[256];

  setpwent();
  check_ann(getpwent());
  check_bo(getpwent());
  check_cy(getpwent());
  CHECK(!getpwent());
  CHECK(!getpwent());
  setpwent();
  check_ann(getpwent());
  endpwent();
  check_ann(getpwent());
  endpwent();

  setpwent();
  CHECK(getpwent_r(&pw, small, sizeof small, &user) == ERANGE && !user);
  CHECK(!getpwent_r(&pw, buffer, sizeof buffer, &user) && user == &pw);
  check_ann(user);
  CHECK(!getpwent_r(&pw, buffer, sizeof buffer, &user) && user == &pw);
  check_bo(user);
  endpwent();

  setgrent();
  check_admins(getgrent());
  check_staff(getgrent());
  check_big(getgrent());
  check_nobody(getgrent());
  CHECK(!getgrent());
  endgrent();
  check_admins(getgrent());
  endgrent();

  setgrent();
  CHECK(getgrent_r(&gr, small, sizeof small, &group) == ERANGE && !group);
  CHECK(!getgrent_r(&gr, buffer, sizeof buffer, &group) && group == &gr);
  check_admins(group);
  endgrent();
}

static void failures(void) {
  static const struct {
    const char *name;
    int error;
  } cases[] = {
      {"Unavailable", EAGAIN},
      {"Stopping", EAGAIN},
      {"Unasked", EAGAIN},
      {"Ambiguous", 0},
      {"Unconfirmed", 0},
      {"BadVersion", EPROTONOSUPPORT},
      {"BadRequest", EPROTO},
      {"BadArgument", EINVAL},
      {"Failed", EIO},
      {"TooLarge", EMSGSIZE},
      {"closed", ECONNRESET},
      {"garbled", EPROTO},
      {"newer", EPROTONOSUPPORT},
  };
  const char *socket = *socket_of_the_module;
  struct passwd pw, *user;
  struct group gr, *group;
  char buffer[256], none[4096];
  size_t at;
  for (at = 0; at < sizeof cases / sizeof *cases; at++) {
    user = &pw;
    CHECK(getpwnam_r(cases[at].name, &pw, buffer, sizeof buffer, &user) == cases[at].error && !user);
    group = &gr;
    CHECK(getgrnam_r(cases[at].name, &gr, buffer, sizeof buffer, &group) == cases[at].error && !group);
  }
  check_ann(getpwuid(11104));

  CHECK((size_t)snprintf(none, sizeof none, "%s.none", socket) < sizeof none);
  *socket_of_the_module = none;
  CHECK(getpwnam_r("AD\\ann", &pw, buffer, sizeof buffer, &user) == ENOENT && !user);
  CHECK(getgrgid_r(10513, &gr, buffer, sizeof buffer, &group) == ENOENT && !group);
  setpwent();
  CHECK(!getpwent());
  *socket_of_the_module = socket;
  check_ann(getpwent());
  endpwent();
  check_ann(getpwuid(11104));
}

static void a_silent_daemon(void) {
  struct passwd pw, *user = &pw;
  struct timespec before, after;
  char buffer[256];
  CHECK(!clock_gettime(CLOCK_MONOTONIC, &before));
  CHECK(getpwnam_r("silent", &pw, buffer, sizeof buffer, &user) == ETIMEDOUT && !user);
  CHECK(!clock_gettime(CLOCK_MONOTONIC, &after));
  CHECK((after.tv_sec - before.tv_sec) * 1000000000LL + (after.tv_nsec - before.tv_nsec) >= 10000000000LL);
  check_ann(getpwuid(11104));
}

static void a_child(void) {
  pid_t child;
  int status;
  check_ann(getpwuid(11104));
  setpwent();
  check_ann(getpwent());
  child = fork();
  CHECK(child >= 0);
  if (!child) {
    check_bo(getpwent());
    check_staff(getgrgid(10513));
    _exit(0);
  }
  CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
  check_bo(getpwent());
  endpwent();
}

static void *is_cancelled(void *unused) {
  struct passwd pw;
  char buffer[256];
  int error = 0;
  (void)unused;
  CHECK(!pthread_cancel(pthread_self()));
  CHECK(user_of_the_module(11104, &pw, buffer, sizeof buffer, &error) == NSS_STATUS_SUCCESS);
  check_ann(&pw);
  came_back = 1;
  pthread_testcancel();
  return NULL;
}

static void a_cancelled_thread(void) {
  pthread_t thread;
  void *how;
  CHECK(dlopen("libgcc_s.so.1", RTLD_NOW));
  CHECK(!pthread_create(&thread, NULL, is_cancelled, NULL));
  CHECK(!pthread_join(thread, &how));
  CHECK(how == PTHREAD_CANCELED && came_back);
}

static void *asks(void *number) {
  struct passwd pw, *user;
  struct group gr, *group;
  gid_t list[8];
  char buffer[256];
  int round, count;
  for (round = 0; round < ROUNDS; round++) {
    if (*(int *)number % 2) {
      CHECK(!getpwuid_r(11104, &pw, buffer, sizeof buffer, &user) && user == &pw);
      check_ann(user);
      CHECK(!getgrgid_r(10512, &gr, buffer, sizeof buffer, &group) && group == &gr);
      check_admins(group);
    } else {
      CHECK(!getpwnam_r("AD\\bo", &pw, buffer, sizeof buffer, &user) && user == &pw);
      check_bo(user);
      CHECK(getgrnam_r("AD\\staff", &gr, buffer, 16, &group) == ERANGE && !group);
      CHECK(!getgrnam_r("AD\\staff", &gr, buffer, sizeof buffer, &group) && group == &gr);
      check_staff(group);
    }
    count = 8;
    CHECK(getgrouplist("AD\\ann", 10513, list, &count) == 3 && list[2] == 4294967295);
  }
  return NULL;
}

static void threads(void) {
  pthread_t thread[4];
  int number[4], at;
  for (at = 0; at < 4; at++) {
    number[at] = at;
    CHECK(!pthread_create(&thread[at], NULL, asks, &number[at]));
  }
  for (at = 0; at < 4; at++) {
    CHECK(!pthread_join(thread[at], NULL));
  }
}

int main(int count, char **arguments) {
  static const struct {
    const char *name;
    void (*run)(void);
  } cases[] = {
      {"users", users},
      {"groups", groups},
      {"a_large_group", a_large_group},
      {"gids", gids},
      {"listings", listings},
      {"failures", failures},
      {"a_silent_daemon", a_silent_daemon},
      {"a_child", a_child},
      {"a_cancelled_thread", a_cancelled_thread},
      {"threads", threads},
  };
  size_t at;
  int open_before;
  CHECK(count == 3);
  use_the_module(arguments[1]);
  open_before = sockets();
  for (at = 0; at < sizeof cases / sizeof *cases; at++) {
    if (!strcmp(arguments[2], cases[at].name)) {
      cases[at].run();
      CHECK(sockets() == open_before);
      return 0;
    }
  }
  fprintf(stderr, "nss.c: no case %s\n", arguments[2]);
  return 2;
}
