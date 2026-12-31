# `truenas_dsd`

A daemon that owns a host's cache of directory users and groups. It keeps the cache of `truenas_ds_cache` up
to date and answers for it over two Unix sockets, one for requests and one for control messages. The crate is
one binary and has no library.

- [`options`](src/options.rs) reads the command line.
- [`reload`](src/reload.rs) asks the daemon that runs to read its configuration again.
- [`notify`](src/notify.rs) tells the service manager that the daemon is ready, that it stops and that it is
  alive.
- [`lookups`](src/lookups.rs) keeps the daemon's own lookups of users and groups to the host's files.
- [`socket`](src/socket.rs) claims the directory of the sockets.
- [`peer`](src/peer.rs) says where a peer stands to the daemon by the namespaces of its process.
- [`server`](src/server.rs) runs the sockets, the cache's loop and the signals on one thread.
- [`request`](src/request.rs) tells the messages of the request socket apart and refuses what is no request.
- [`control`](src/control.rs) does so for the control socket, and holds what its methods take and give.
- [`answer`](src/answer.rs) is the place of an answer, which is given at once or later.
- [`places`](src/places.rs) keeps the places of the request socket's connections and says which of them give
  way.
- [`reads`](src/reads.rs) answers requests from the cache and keeps the turns of the long reads.
- [`misses`](src/misses.rs) says what a lookup that finds nothing does.
- [`daemon`](src/daemon.rs) keeps the state, runs the refreshes and carries out what is asked for.

The daemon does not authenticate anyone, and it does not say whether an account may be used.

## Sockets

- Both are stream sockets under the run directory, which is `/run/truenas_dsd` unless `--run-dir` gives
  another.
- `request` has mode 0666 and lets in every user of the host.
- `private/control` has mode 0600 in a directory of mode 0700 and lets in root and the user that the daemon
  runs as. The daemon also checks the peer's uid itself and lets in no stranger.
- The daemon makes both directories where they are missing. It does not start where either belongs to another
  user, where another user may write to the run directory, or where one may enter `private`.
- It locks `private/lock` for as long as it runs, so a second daemon over the same directory does not start.
- A socket that an earlier daemon left is replaced, and any other file at the path of a socket stops the
  start. The sockets are removed as the daemon stops.

### Peers

- A peer is known by the credentials that the kernel holds for its socket, which are those of the process
  that connected.
- The server also reads the user namespace and the PID namespace of that process through its pidfd.
- It takes the credentials and the pidfd through io_uring as it accepts a connection, which needs Linux
  6.18.16 or later, and the daemon does not start without them. The daemon does not look at a peer again.
- A peer is beside the daemon where both namespaces are the daemon's own. Any other peer is a stranger,
  whatever its uid.
- A peer whose process has exited when the daemon looks is a stranger, and so is one whose first thread has.
- A client of the control socket must live until the daemon has accepted its connection, which an answer
  shows and nothing shows for a notification.
- A peer of which a namespace was not read for another reason is a stranger, with one exception.
- A daemon without `CAP_SYS_PTRACE` takes a peer that the kernel keeps from it by the peer's uid alone, and
  it logs a warning as it starts.
- The kernel keeps a process from such a daemon unless the process has the daemon's uid and gids, is
  dumpable and holds no capability that the daemon lacks. A process that it keeps stays kept after it has
  exited, until it is reaped.
- Root and the daemon's own user are meant in these notes only where they are beside the daemon. On the
  request socket the strangers together are one user that is neither.
- The unit that starts the daemon must leave it in the user namespace and the PID namespace of its clients.
  A unit that starts it as root must leave it `CAP_SYS_PTRACE`. Under `PrivateUsers=` and under
  `PrivatePIDs=` each process of a unit has a namespace of its own, so the daemon would obey no one, its own
  `--reload` included.
- A connection that is refused is logged with the pid and the uid of its peer and the reason, and with what
  made the peer a stranger. It is logged as a notice on the control socket and as information on the request
  socket.

### Connections

- The daemon raises its soft limit of open files to the hard one, which bounds the server's table of
  connections. It holds 16384 connections, or as many as that limit where it is lower, and it logs a warning
  there. It does not start under a limit of 1024.
- 32 of the connections are kept for the control socket, and the others are the places of the request socket.
- The last 64 places are kept for root and the daemon's own user. Any other user holds at most a 16th of the
  places that are not kept, which is 1018 where the daemon holds 16384 connections. The strangers hold as
  many between them.
- A connection holds its place until the server has closed it. A new connection that finds no place within
  these limits is closed unanswered.
- A connection is idle from an answer until its next request. A new connection that leaves fewer than a 64th
  of the places free closes the connections that have been idle longest, two at most.
- A new connection of a user other than root and the daemon's own also does so among the connections of those
  users where it leaves them fewer than that many places, and among its own user's where that user then holds
  more than half of what one may.
- A connection that has asked nothing and one that waits for an answer are not closed for another.
- The server closes a connection once the answers to it are sent. A request that arrives on it before that is
  not answered.
- A connection of a user other than root and the daemon's own is owed a long answer while it waits for a read
  that runs on the pool, and from an answer of more than 64 KiB until its next request. A user has at most 64
  such connections. A read that finds 32 of them or more closes the idlest whose last answer was that long,
  and one that finds 64 closes its own connection unanswered.
- A connection is closed once it has been idle for 60 seconds, where a message stalls for 5 seconds or takes
  more than 15 to arrive, and where its peer takes in nothing of an answer for 30. One that waits for an
  answer is not idle.
- A connection that waits for an answer keeps its place until the answer is ready, also where its peer has
  left.
- The server's pool of receive buffers stays off, and the server puts no message in memory apart from its
  connection's. Each connection has a zeroed buffer of its own, 4 KiB until a message needs more, whose bytes
  memcheck follows.

## Requests

- The request socket speaks the protocol of `truenas_dsd_client`, whose
  [`truenas_dsd.x`](../truenas_dsd_client/truenas_dsd.x) says what each request takes and gives. The daemon
  takes its messages from that crate and has none of its own.
- The requests of a connection are answered one at a time and in order.
- A request of another version, and one that does not decode, is refused under its id, and the connection goes
  on. One that is too long, or too short to hold an id, closes the connection unanswered.
- A request reads the cache from one snapshot, so a page never holds entries of two builds. Two pages of a
  listing may come from two builds.
- A name is looked up under `Case::Daemon`, in each form that the domain's own daemon takes.
- A name that matches an Active Directory entry beyond ASCII case is refused as `DSD_UNCONFIRMED`. Such a
  match holds only once a DC has confirmed it, and the daemon asks none.
- The gids of a user's groups are asked for by the user, who is found as the lookup of a user finds one. The
  gid of the primary group comes first and is the one of the user's entry. The gids of the groups that list
  the user's name follow it in rising order, without that of the primary group.
- The reason of `DSD_FAILED` points to the log, which holds the cause.
- An answer that would take more than the 64 MiB of a reply is refused as `DSD_TOO_LARGE`, and the reason
  names its entry. The daemon logs each such entry once until a run keeps a build.

One thread serves every connection, so the reads whose cost grows with the directory do not run on it. These
are the lookup of a group and both listings, which run on the pool of the cache's loop. A user has one of them
under way at a time, two users have theirs at once, and the others wait for their turns. The lookup of a user,
the gids of a user's groups and the list of the domains are answered on the thread of the sockets. The gids
come from an index of the cache, where a read takes one key for each of the user's groups and reads no group.
A stop refuses the reads that still wait as `DSD_STOPPING`, and those that are asked for after it.

A page holds as many entries as were asked for and never more than 1000, and it ends early once its entries
take 1 MiB. The read goes on to the entry behind the page, so `next` is there only where another page is. A
page also ends before an entry with which its reply would pass 64 MiB, and an entry that passes it alone is
refused as `DSD_TOO_LARGE`.

### Lookups that find nothing

- A lookup of a user or a group that finds nothing is answered as absent only where a run has asked the
  directory lately. Any other such lookup is held for a run or refused as `DSD_UNASKED`.
- A request for the gids of a user's groups that finds no user is such a lookup of a user.
- A run has asked lately where it kept a build under the configuration that holds now, and where it began
  less than 15 seconds ago or ended less than ten times its own length ago. `--miss-apart` gives another
  number of seconds than 15.
- A lookup is held for the run that is under way. Where none is, it starts a refresh and is held for that.
- It is held until its run is 5 seconds old and no longer, and `--miss-wait` gives another number of seconds.
  A run that is older holds no lookup.
- Once its run has kept a build, the lookup is read again, and what it finds then is its answer.
- It is refused as `DSD_UNASKED` where its run failed, where the run did not end in time, and where the
  configuration was read again during the run.
- After a run that failed, no lookup is held and none starts a refresh until a run has kept a build. Each
  lookup that finds nothing is refused as `DSD_UNASKED` at once meanwhile.
- A run that began before the configuration was read again holds no lookup, and a reload forgets what the
  last run asked.
- `--miss-wait 0` holds no lookup, and each one that finds nothing is answered as absent.
- A stop refuses the lookups that are held as `DSD_STOPPING`. A lookup that finds nothing during a stop is
  refused so too, unless a run has asked lately.
- A lookup that is held keeps a copy of its request, and its connection waits for an answer.
- The refresh that a lookup starts is logged as information with the pid and the uid of its peer. The lookups
  that are refused after they were held are logged as information by their number.

## Control messages

- A message is a JSON-RPC 2.0 request. It ends where its object closes, with or without a newline, and each
  answer ends in one.
- Whitespace between two messages is taken as it arrives and is not answered, so its connection is idle
  behind it.
- The messages of a connection are answered one at a time and in order, so one that comes after a
  `cache.refresh` waits for that run.
- A notification is carried out and not answered.
- A batch is refused with -32600.
- Bytes that cannot begin a message are answered with an error, and the connection is then closed.
- Parameters go by name, and one that the method does not know is an error. A method without parameters
  also takes an empty array.
- The server takes 64 KiB and 4 bytes for a message on either socket, which are a request and its length, and
  a longer message closes the connection.

The codes of JSON-RPC 2.0 §5.1 keep their meaning, and two are the daemon's own.

- -32000 says that a run or a reload failed, and `data` gives the reason.
- -32001 says that the daemon is stopping.

### Methods

- `daemon.status` gives `version`, `config`, `log_level`, the `connections` of each socket and `cache`, which
  is described below.
- `daemon.stop` stops the daemon as SIGTERM does.
- `cache.refresh` runs a refresh, and `cache.rebuild` reads every domain whole. Each is answered once its run
  has ended, with what the run kept.
- `config.reload` reads the configuration and the passwords again as SIGHUP does, and is answered before the
  refresh that follows.
- `log.set_level` takes the `level` of the log until the daemon stops.

Each control message is logged with the pid and the uid of its sender. One that is refused before it is a
call is logged with the reason too.

What a run kept is the `Report` of `truenas_ds_cache`. It has `domains`, `trusts_passed_over` and `derived`.
Each domain has its `name`, how many `users` and `groups` it holds, how many entries were `changed` and
`passed_over`, and the `pass` that read it, which is `whole`, `changes` or `changes_and_presence`.

The `cache` of a status has these fields, and one that does not apply is null.

- `path` is the directory of the cache, and `serving` says whether a build is open there.
- `under_way` names the run that is under way, `refresh` or `rebuild`.
- `waiting` is how many lookups are held for it.
- `next_in` is how many seconds are left until the next refresh.
- `last` is the last run that ended. It has the name of the `run`, the time that it `ended` in seconds since
  1970, and its `error`.
- `kept` is what the last run that did not fail kept, since the daemon started or the cache moved.

## The runs of the cache

- The daemon opens the last build as it starts and answers from it while the first refresh runs.
- One run is under way at a time. A run asked for during another begins after it, so the answer covers every
  change made before the run was asked for. Those who ask in the meantime share that one run, which is a
  rebuild where any of them asked for one.
- The next refresh begins the configuration's `refresh` seconds after a run ends. After a run that failed it
  begins after 5 seconds, and twice as long after each failure in a row, but no later than `refresh` seconds.
- A run that fails leaves the last build in place.
- A reload that cannot read a file changes nothing. One that moves the cache opens the build at the new path,
  and requests are refused as `DSD_UNAVAILABLE` where there is none until a run has kept one.
- A request that finds the cache cleared or rewritten by a build of another version is refused as
  `DSD_UNAVAILABLE`, and the daemon opens the cache again.
- Each entry that is passed over is logged by the run that derives the cache, and a trusted domain that is not
  read is logged when the set of them changes.

## The process

- One thread runs the server's ring, and a reader on that ring turns the cache's loop when its own ring has
  completions. The loop's pool takes the work of a build that blocks and the long reads.
- The configuration is the INI file of `truenas_ds_cache`, `/etc/truenas_dsd.conf` unless `--config` gives
  another, and `--secrets` names the file of passwords. That format refuses what it does not know, so the
  daemon's own settings are options of the command line.
- SIGHUP reloads. SIGTERM and SIGINT stop the daemon once the answers under way are sent, which may take 10
  seconds, and a second one stops it at once. A run that is under way is given up.
- The exit status is 0 after a stop that was asked for, 1 after a failure, 2 for a wrong command line and 78
  where the configuration cannot be read at the start.
- The log goes to the journal where the service manager connects one, and to standard error otherwise.
- The daemon never asks itself. As it starts, it has glibc take `files` alone for the `passwd`, `group` and
  `initgroups` databases of its process, so a library in it that looks a user or a group up reaches neither
  the module of `truenas_dsd_nss` nor nscd. It does not start where glibc refuses that.
- glibc reads `nsswitch.conf` no more for the process after that, so a change to the file's other lines
  reaches the daemon with its next start.
- `--reload` asks the daemon of `--run-dir` for `config.reload` on its control socket and exits. It waits 30
  seconds for the answer. Its status is 0 once the daemon has read the configuration. It is 1 where the daemon
  has not, with the daemon's reason on standard error, and where the daemon does not answer.

## The service manager

- The daemon speaks the protocol of `sd_notify(3)` where `NOTIFY_SOCKET` names a Unix socket, by its path or
  by an abstract name behind `@`. It does not start where that variable holds anything else, or where a
  `WATCHDOG_USEC` or a `WATCHDOG_PID` that it would use is no number.
- It says `READY=1` once both sockets listen, which is before the first refresh has ended.
- It says `STOPPING=1` as a stop begins.
- It says `WATCHDOG=1` every half of `WATCHDOG_USEC` where that is set and `WATCHDOG_PID` is unset or names
  the daemon. The thread that serves every connection says it. It says nothing of the pool, so a read or a
  build that hangs there stops no keep-alive.
- The daemon never waits for the service manager. A state that the manager's socket does not take at once is
  dropped and logged as a warning.
- [`truenas_dsd.service`](truenas_dsd.service) is the unit for systemd. It starts the daemon as root with
  `CAP_SYS_PTRACE` alone, so the configuration, the passwords and the cache must belong to root.
- The unit starts a daemon again one second after it failed and after 30 seconds without a keep-alive, with
  no limit on the starts. It does not start one again that exited with 2 or 78.
- A reload of the unit runs `--reload`, so it fails where the daemon does not take the configuration.
- `TRUENAS_DSD_OPTIONS` in `/etc/default/truenas_dsd` gives the daemon its options, and `--reload` the same.
- Where a domain uses TLS, the kernel's `tls` module must be loaded before the daemon starts. The kernel
  loads it on demand only for a caller with `CAP_NET_ADMIN`, which the unit does not leave the daemon.

## Tests

- The unit tests of each module need nothing.
- [`tests/daemon.rs`](tests/daemon.rs) runs the daemon as a process over a scripted LDAP directory on a
  loopback port. It asks through the client of `truenas_dsd_client` and in bytes of its own on the request
  socket, and in JSON on the control socket. It covers what both sockets answer, how they tell messages apart,
  the longest message of each socket and one a byte longer, a connection left idle behind a newline, the
  bounds of a page, a lookup beside many long reads, a start under 1023 and under 1024 open files, connections
  that give way to new ones, a peer whose process has exited, the warning of a daemon without
  `CAP_SYS_PTRACE`, runs that are asked for during a run, reloads, a reload asked for by `--reload`, a cache
  that moves, a restart without the directory, a stop by message and by signal, what a service manager is
  told, lookups that find nothing, the gids of a user's groups, and the exit status of each. The time that a
  stop takes is held to a bound only without memcheck.
- The test of the places starts the daemon through `sh` under a hard limit of 1024 open files and holds 1000
  connections of its own, so it needs a hard limit of 4096. It does not run under memcheck, which refuses a
  change of the hard limit.
- For the peer whose process has exited, a child of the test connects a socket that the test holds too, and
  it exits while the daemon is stopped by SIGSTOP. Every other peer of the suite is beside its daemon.
- No test of the suite makes a peer in another namespace, which takes root or leave to make a user
  namespace, or a peer of another user. The unit tests of `peer` and `daemon` hold the rule for both.
- The test of the warning expects it where the `CapEff` of the daemon's process lacks `CAP_SYS_PTRACE`, and
  expects none where it holds it.
- No test looks a user up from inside the daemon. Every test of the suite starts it, which glibc's refusal
  of its own lookups would stop.
- The service manager of the suite is a datagram socket of the test. No test runs the unit, which takes
  systemd. A unit test of `peer` holds the unit to the namespaces and the capability that the daemon needs.
- The keep-alives are held to come no sooner than every half of the time that was set. That they come that
  often is held by a unit test of `notify` alone.
- The tests of the lookups that find nothing hold the directory silent or closed, and they set `--miss-wait`
  and `--miss-apart` so that no answer they expect depends on the time that a step takes. Each begins what it
  tests with a reload, which forgets the run before it.
- The test of a lookup that starts a refresh asks until the entry is there, with the next refresh of the
  configuration 300 seconds away.
- The suite skips without io_uring or where io_uring does not give a peer's credentials and namespaces, and
  `TRUENAS_REQUIRE_IO_URING=1` turns either into a failure.
