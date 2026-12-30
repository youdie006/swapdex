# Changelog

All notable changes to swapdex are documented here. This project follows
[Semantic Versioning](https://semver.org) and
[Keep a Changelog](https://keepachangelog.com).

## Unreleased

- **`swapdex shim` no longer says that it added a line that was there.** Run
  again over ssh, or before a new terminal was opened, it reported "added it to
  ~/.zshrc" and had changed nothing. It says that the file already has it now.

## 0.167.63

- **A launch that is interrupted during an update does not break the next ones.**
  Without the background service, the first launch after an update asks the old
  proxy to stop and starts the new one. Ended in between, with Ctrl-C or by
  closing its terminal, it left the old proxy finishing an answer on a port that
  nobody knew to be taken, and every launch failed for up to a minute. A proxy
  that is finishing says so now, and the next launch waits for its port. In the
  update to this version the old proxy is still one that does not (#247).

- **The port is taken over sooner in an update without the service.** The new
  proxy looked for it every 50 ms, and a request in between was refused. It
  looks every 5 ms now.

## 0.167.62

- **`swapdex pause` moves the turns that the proxy had moved to that account.**
  They went on there until its login lapsed or it refused one, hours later. Each
  turn is offered to another account now, the one that you chose first. Only
  what that one does not serve goes on with the paused account, as before, and
  it is asked again ten minutes later at the earliest. Nobody is asked that has
  the model only from extra usage, or is past the threshold. `swapdex resume`
  brings the turns back (#239).

- **A paused account that had turns takes one that would fail otherwise.** Once
  the turns had moved on from it, they failed when nobody else was left. It is
  asked once then, if its login works and its usage is included, until you
  resume it or choose another account (#239).

- **Dependencies:** tiny_http 0.12.2 and rustix 1.1.7, after three advisories.
  Released versions of swapdex are not affected by those of tiny_http
  (RUSTSEC-2026-0729 and 0730: line breaks in header values, and requests with
  an ambiguous length): the proxy reads and writes HTTP with hyper, and takes
  only the types for a header and a response from tiny_http. The one of rustix
  (RUSTSEC-2026-0486) is in calls that nothing here makes.

## 0.167.61

- **The log says once where the turns of a benched account go.** When the turns
  for two models went to two accounts, "a is benched - turns go to ..." was
  printed at each change between the models. It names the model now if the
  turns for another one go elsewhere (#240).

- **An account that has been back does not send its turns to the same stand-in
  as before.** If it had served only another model in between, the old one was
  kept, also when somebody else had more room (#240).

- **`swapdex serve` on a second copy of a login does not send a spent token.**
  It tries a failed renewal at once since 0.167.60. If the login had been
  renewed through another slot, which could not save it, that sent the old
  token once more (#240).

- **`swapdex refresh` and the keep-alive sweeps stop when the login server is in
  trouble.** It can spend a refresh token and still answer with an error, and
  they went on to the next account after each one: one `swapdex refresh` in an
  outage could cost every login. After two such failures within an hour the
  rest is left alone, and named. `swapdex refresh <name>` tries one all the
  same. Without a network nothing is sent, and that does not count (#223).

- **A proxy that starts again in the middle of such an outage remembers it.** It
  took the refusal of a token that had been spent for the account's own fault,
  and put the next account at risk in the same turn (#223).

- **Another account is tried also when messages are more than an hour apart.**
  If the login server failed for the chosen account only, each message started
  anew with that one, and no other was ever tried (#223).

- **A renewal does not wait for the lock of one that is over.** A process that
  was being started at that moment still held it, and the renewal took the
  outcome of the one before for its own.

- **On a Mac, `swapdex use` no longer says that it switched Antigravity.** `agy`
  keeps its login in the macOS Keychain there, and swapdex wrote a token file
  that nobody reads. It says so now and switches nothing; the other tools of the
  profile are switched as before. `swapdex add` names the reason too (#214).

- **A paused account that you choose by name afterwards stays in use.** `pause`
  says that `serve` and `use` still work. Once a turn had moved on from such an
  account, say because it refused one model, it was out like any other paused
  one, and turns failed that it could have served. The later word counts: said
  after you chose it, `pause` puts it out (#229).

Proxies that run without the background service, and launches after an update
(#216):

- **An update does not cut the answer that is being written.** Two launches
  right after it each asked the old proxy to stop, and the second request ended
  it at once. Launches take turns now, and only Ctrl-C ends a proxy that is
  finishing. In the update to this version the old proxy is still one that a
  second request ends.

- **A launch finds the proxy that has its port.** When a proxy that had been
  started by hand on another port ended, nothing named the first one any more,
  and every launch failed until it was killed. The same when a proxy died that
  had been waiting for the port. A proxy with `--account` is not taken for
  that; the launch says so and ends.

- **After an update with `serve --off`, open sessions keep their proxy.** The
  first launch stopped it and started no other.

- **A proxy with `--account` is not replaced by one without at an update.** Its
  clients were paid for by another account from then on. It keeps its build
  until you start it again.

- **A pid that has gone to another program is not taken for the proxy.** After a
  hard kill, launches got a dead port, or an update stopped that program.

- **A launch says why it waits and why it is refused.** It waits up to a minute
  for the service's old proxy after an update, and it was given the port of a
  service that has no login to serve with, where the session then hung. The
  launcher shows what `swapdex proxy --ensure` has to say now.

- **A Codex window opened during an update shows the right usage.** It was not
  told where to ask, and showed its own account for as long as it ran.

- **`service install` stops the proxy that has the service's port** as well, if
  another one is named. The service could not start then.

## 0.167.60

- **Over ssh, a Mac's idle accounts are `idle` and not `unreadable`.** An
  account that nobody has used for eight hours has a lapsed access token, and
  the proxy takes no new reading of it until its next use. An hour after its
  last reading `quota --json` over ssh called it `unreadable`, as if something
  were wrong. The proxy notes which accounts are idle now, and the note is
  what such a session goes by.

- **Every screen names the account that pays.** While the account you chose with
  `swapdex serve` is held out, `ls`, `serve` and the status line named it all
  the same, with its usage; only the dashboard said where turns go. They name
  the one the proxy serves from, and `serve` says both. The dashboard was wrong
  as well if that account had been paying before the choice.

- **"choose a again to try it" goes away once you have.** It came with the usage
  reading and stayed for up to 45 seconds. Codex accounts have it too now.

- **The dashboard asks before it switches an Antigravity account, and `y` is the
  answer.** A second press of the same key was, told from a key held down by
  the time between them. With a slow redraw one long press could switch.

- **An account on its 1-year token that was reset by hand is noticed within a
  quarter of an hour.** On the last day before the scheduled reset its usage
  was not read again until then, as the refusal had asked for.

- **A team seat is not let back in by its own refusal.** The usage endpoint says
  0% for a seat it does not count, and the refusal's reset was added to that.
  Once the seat ran on its 1-year token, that passed for a reading with room.

- **Turns stay with the account that has taken them over.** While the account
  you chose is signed out, or does not serve a model, its turns went to whoever
  had the most room at the moment. That changed every few messages, each time
  without the prompt cache. They stay with one account for each model now,
  until it passes your threshold or refuses.

- **`swapdex serve <name>` tries a failed renewal again at once.** For half a
  minute it got the old failure instead.

## 0.167.59

- **An account that is out of one model goes on serving the others.** Some
  models have a weekly allowance of their own, and some need usage credits on
  some plans. With automatic switching on, a refusal for one of them held the
  account out for every model, up to the reset the refusal had named: when the
  other accounts ran out as well, a turn for a model it could serve got a 429.
  A refusal now counts for the model that was asked for, unless it names the
  account's own 5-hour or weekly window. As before, all turns move on to the
  next account together; the one that refused is there for the other models
  when they need it. It is asked for the refused model again at its reset, or
  after five hours if that is sooner, and at once after `swapdex serve <name>`
  (#212).

- **The fallback model is asked for when it is needed, and no longer.** With
  `swapdex fallback-model` set:
  - A turn no account could serve failed, and only the next one asked for the
    fallback. It is now asked for within the same turn, of an account that can
    serve it, whether that is the one you chose or not. If that is refused too,
    the session is told about the model it had asked for.
  - The proxy went on asking for the fallback until it restarted or another
    refusal came, also when an account could serve your model again. That is
    now worked out for each turn.
  - With a threshold set, a reading with room ended the fallback after a turn,
    so that a model refused on its own allowance failed again and again.
  - It was also asked for while another account was measured below the
    threshold, only not by enough to be worth a switch. You now keep your model
    there. An account that was never measured takes the turn itself.

- **`hold_seconds` waits for the account and the model that come back first.** A
  turn waited for the next 5-hour or weekly reset of any account on file, also
  for one that was paused or signed out, for a second slot of the same account,
  or when a model's own allowance was gone. It now waits until the first of the
  accounts can serve the model again, and goes to that one.

- **Over ssh, a Mac's accounts are no longer reported as offline.** macOS keeps
  the login keychain closed to a session that came in over ssh, so `swapdex
  quota --json` could not read the logins and said `offline`, without a number,
  for accounts that the proxy was serving. It now gives the proxy's own reading
  with the time it was taken (`observed_at`), as long as that is less than an
  hour old, and says `unreadable` otherwise. `swapdex quota` shows the last
  reading with its age (#227).

- **`quota --json` says `offline` only when the endpoint could not be reached.**
  It was also the word for a login that had run out, was missing, damaged or
  idle. Those are `expired`, `no login`, `unusable` and `idle` now, with the
  reason in `detail` as before. An idle account comes with its last reading.

- **`ls --json` keeps apart what is wrong with an account and what this session
  cannot see.** A keychain that is closed to the session was a `warning`; it is
  a `note` now.

- **A login renewed a moment ago is not held out for an older refusal.** Of
  several requests refused together, one renews the login; the answer to
  another can come in after that. It was taken for a refusal of the new login,
  so the turns left a good account for ten minutes and lost the prompt cache.
  The request is sent again with the login that is there now, as Codex turns
  already were.

- **`r` in the dashboard goes back to the last account.** It ran `swapdex serve
  -`, which knew no `-`, and never switched. `serve -` now hands the turns to
  whoever paid before.

- **A reading without a reset time ends with its window.** One proxy still said
  "5h 100% left (read 2447h31m ago)" for an account nobody had used in months.
  Such a number is dropped after five hours, or seven days for the week.

- **A renewal that got no answer names the host that was asked.** For Codex it
  said "no response from api.anthropic.com".

- **A refusal is answered as one, also when the next account has no login.**
  When an account was out of its limit and the next one could not be renewed,
  the client got the 403 of the second. It asks again after a 429 and gives up
  on a 403, so it gets the 429 now.

- **An account that has used up its week says so.** Without a 5-hour window,
  100% of the week read as "usage unread" in the status line, and `ls` and the
  dashboard had no number either.

- **With a threshold set, the log says "staying on a" only of turns that do.**

- Update tokio from 1.54.2 to 1.55.0 (#233) and libc from 0.2.191 to 0.2.192
  (#234). tokio has fixes for wakeups in the kind of runtime the proxy's server
  uses. Nothing changes in how swapdex uses either.

## 0.167.58

- **swapdex warns about switching between Antigravity accounts.** In December
  2026 people reported that Google suspended their Antigravity access after they
  moved between their own accounts, by hand and in the official app, and
  Google's forum support would not confirm that it is allowed. `swapdex use` and
  `swapdex restore` now say so when they switched one, and `swapdex login
  --tool antigravity` before it asks whether to go on. In `swapdex ui` the first
  press of the key says it and the second one switches. Nothing is refused. The
  README has the sources, and notes that on macOS current `agy` releases keep
  the login in the Keychain, which swapdex does not switch.

- **An account that has room again is used again.** With automatic switching on,
  one that had refused a turn could stay out long after it could serve:
  - An account you reset by hand on claude.ai was held out until the reset its
    refusal had named, up to a week away ("is benched"). A usage reading taken
    after the refusal now ends that when the window that refused is at most 90%
    used and has a reset time (#203). Turns that had moved stay where they are
    until you choose the account again, or until the access token of the account
    they moved to lapses: within eight hours for a Claude login that no session
    of its own keeps renewing, and not at all for one on its 1-year token. Then
    they go back by themselves if the account you chose can take them.
  - `swapdex serve <name>`, `swapdex use <name>` or Enter in `swapdex ui` now
    gives the account a try, whatever is on record against it: a refusal, or
    with a threshold set a reading from before you chose it. If it refuses
    again, that turn goes to another account and it is held out again. This is
    also the way back for accounts no reading can clear: a team seat whose use
    the endpoint does not count, one held out for longer than the eight hours
    its access token lives, and one whose refusal named another window, such as
    the week of a single model.
  - A burst limit that outlasts the retries names no window. It held an account
    out until the soonest reset its last good answer had stated: hours with a
    5-hour window, up to a week without one. It is now the 15 minutes meant for
    it.
  - An access token lives eight hours, and an account left alone for longer was
    taken for a spent one: naming it changed nothing until another account
    refused or `swapdex refresh` renewed it. It is renewed and serves, if its
    login states when it ends, as current ones do. If that fails because there
    is no network or the login server is in trouble, an account whose login
    still works takes the turn, and the renewal is tried again on the side, at
    most every two minutes. No other account is renewed for that turn: a refresh
    token is good once, and a server in trouble can spend it and answer with an
    error. If nobody's login works, the next turns try the same account again,
    and one more once that has failed for two minutes or the server has refused
    it; more than an hour after the last try this starts anew. The error then
    says that accounts not tried were left alone, and how to try one at once. A
    login whose renewal the server refused stays out until you sign it in again.
  - An account the proxy had moved to by itself lost the turns when its token
    lapsed, to whichever account had the most room at that moment. With three or
    more accounts the conversation then changed account every few turns. It is
    renewed and keeps them unless the account you chose can take them back.
  - The turns of an account that is signed out now go to another account
    instead of failing, and to the one you chose if no other is left: you may
    have signed it in again since it was refused.
  - With a threshold set, the first turn after a break went by the last reading
    even if the window it was about had reset since, and stayed away from an
    account that was free again.
  - The dashboard said an account you asked for "cannot serve" for as long as
    turns stayed where its refusal had moved them. It now says where they went,
    and that choosing the account again tries it if it has a login that works.

- **One message in an outage no longer takes every login along.** When the
  provider refuses all logins and cannot renew one either, a single message went
  from account to account and tried to renew each. A login server in trouble can
  spend a refresh token and still answer with an error, so that message could
  sign out all of them. It now tries one, and a second only if the server
  refuses the first outright. Later messages try the same one again, and another
  only after two minutes of trouble or once the server has refused the first, so
  a long outage of that kind can still cost several.

- **A login is not renewed when the new one could not be saved.** On a full disk
  the refresh token was spent and its successor lost, which signed the account
  out. Room for it is now taken first, and without any nothing is sent.

- **A refused usage read no longer moves a Codex conversation.** Codex asks the
  backend for its usage to draw the status line. With automatic switching on, a
  429 from that endpoint, which throttles on its own account, was taken for the
  account being out: the conversation went to another account, without its
  prompt cache, while the first could still serve. The refusal now goes back to
  Codex and nothing else changes. A login the backend no longer accepts is still
  acted on.

- **A restart no longer cuts the end of an answer.** A stopping proxy finishes
  the answers it is streaming, but took one for finished when its last part was
  queued for the connection, not when it had been sent. If nothing else was
  running it exited within 50 ms, and what was still queued was lost: the
  session saw its connection close at the very end of a response. It now also
  finishes a login renewal it has begun. A stop between spending the refresh
  token and saving its successor signed that account out, and under systemd,
  which signals every process of a service, no waiting could have helped.

- **Updating swapdex during an answer no longer leaves the port dead.** Without
  the background service, the next `claude` or `codex` after an update replaces
  the running proxy. The old one keeps the port until the answer it is streaming
  is done, for up to a minute, and since 0.167.19 the new one gave up at once
  because it could not have it. That launch failed ("managed proxy startup
  failed"), and once the answer was done nothing listened on the port the open
  sessions use. The new proxy now waits for the port, and launches in the
  meantime are given it. A tool whose port the background service holds was not
  affected.

## 0.167.57

- **Codex hooks and command rules now work on every account.** Codex reads
  `hooks.json` and `rules/` from CODEX_HOME, which for an account is its slot,
  and slots shared only `config.toml` and `AGENTS.md`. A hook installed in
  `~/.codex/hooks.json` never ran in a session on another account, and a command
  allowed once was asked about again on each one. Both are now linked into every
  Codex slot, including slots made earlier and files added later: the check that
  runs before each `codex` launch adds what is missing. A slot with its own
  `hooks.json` or `rules` keeps it. Codex asks once to review hooks it has not
  run before.
- **The Claude proxy logs account usage when it changes, not every minute.**
  Each measuring round logged the whole block even when only the age of a
  reading had moved ("read 14m ago", then "read 15m ago"). On one Mac that
  was 34,470 of the 35,974 lines logged in five and a half days, and the log
  had reached 37 MB; 71 of those 6,894 blocks said something new. The block is
  now logged when a figure, a reset time, a refusal or the reason a reading
  failed changes, and once an hour otherwise, so the log still shows that
  readings are being taken.
- Update tokio from 1.54.1 to 1.54.2 (#197). Its fixes keep the runtime
  consistent when a task's waker panics; the io_uring fixes are in an
  unstable feature swapdex does not enable.
- Update httpdate from 1.0.3 to 1.0.4 (#198). swapdex parses the HTTP-date
  form of the usage endpoint's `Retry-After` with it. An RFC 850 date with
  invalid separators is now rejected, so such an answer gets swapdex's own
  backoff.
- Update memchr from 2.8.3 to 2.8.4 (#196). Its fix is for the
  `x86_64-unknown-none` target, which no release builds.

## 0.167.56

- **A proxy under launchd or systemd that has no login to serve with waits
  for one instead of being restarted every 10 s, and `swapdex service install`
  gives its real reason.** On a Mac whose only Claude login had ended, the
  agent exited at every start with "no account has a readable login" and
  launchd started it again 12,624 times in 35 hours, logging the same line each
  time (4 MB). `service install` then said the proxy did not start and blamed
  the Keychain, sending the user to start it from a terminal, which fails the
  same way (#194).

  Now a proxy started by the supervisor looks again every 10 s for up to five
  minutes before exiting, starts serving as soon as a login can be read (or
  serving is turned off with `swapdex serve --off`), and
  logs a reason only when it differs from the one it last recorded. The reason
  is kept beside the proxy's marker, and `service install` reports it ("the
  unit is written, but the proxy is not serving: ..."), naming the Keychain
  only when that is what the proxy found. With no recorded reason it points to
  the proxy's log instead of guessing. A proxy started from a terminal still
  refuses at once, as before.

## 0.167.55

- **An account on its 1-year token shows its usage even when it is not
  serving.** The usage endpoint refuses such a token (403, "OAuth token does
  not meet scope requirement user:profile"), so swapdex only knew what the
  turns it served stated, and an idle account on its token showed "usage shows
  once the proxy serves a turn with it" in `swapdex ui`, `swapdex quota` and
  the proxy's usage line. When an account on its token has no reading from the
  last 15 minutes, swapdex now sends one one-token request with it (Haiku,
  about 23 tokens) and reads the `anthropic-ratelimit-unified-*` headers of
  the answer. An account in use is never asked, since its served turns keep
  the reading fresh. If that request fails, the last reading is shown with its
  age, or the HTTP status is named when there is none, and the account is not
  asked again for 15 minutes, or longer if the answer's `Retry-After` says so;
  that wait moves with the account on `swapdex rename` and goes with it on
  `swapdex rm`.
  These headers carry only the 7-day window today, so no 5-hour figure appears
  for these accounts.

## 0.167.54

- **`swapdex service install` on macOS registers an upgraded agent again when
  macOS refuses its new binary, instead of waiting on launchd.** After the
  0.167.53 upgrade on one Mac, launchd kept retrying every 10 s with the
  agent's old launch constraint and failed each time with exit 78 (EX_CONFIG),
  so the proxies stayed down until the agents were booted out and bootstrapped
  again by hand, about a minute later. The install also ended with the
  Keychain message again (#191).

  Now, right after `kickstart -k` restarts the agent (the old proxy still
  drains on SIGTERM), swapdex checks launchd's state. If the start was refused
  for code signing or ended with exit 78, it boots the agent out, waits until
  launchd lets go of it, and bootstraps it from its plist, which registers the
  new binary at once; if launchd will not take the agent back, it says so and
  asks for `swapdex service install` to be run again rather than leaving the
  agent unloaded without a word. This also removes the 10 s gap the refused
  start cost at 0.167.52. The install's verdict reads exit 78 as a refusal
  too, so the Keychain is named only when that is not the reason.

## 0.167.53

- **`swapdex service install` no longer calls an upgraded proxy on macOS a
  failed start.** When an upgrade replaces the binary of an approved launchd
  agent, macOS refuses the first start of the new binary (launchd records
  `OS_REASON_CODESIGNING`), and launchd starts it again only after its 10 s
  throttle. The install waited 4 s, said the proxy did not start, blamed the
  Keychain and exited 2, while the proxy came up a few seconds later (#189).
  It now waits up to 15 s on macOS, says when macOS refused the first start,
  and gives that reason instead of the Keychain if the proxy is still down.
  Connections made during those 10 s wait in the socket's queue and are served
  when the proxy starts; the old proxy still gets SIGTERM and finishes the
  responses it is streaming.

## 0.167.52

- **`codex` no longer prints a warning for every compressed rollout.** Codex
  compresses old rollouts to `.jsonl.zst`, and the session repair the `codex`
  shim runs before each launch warned about each of them, `--quiet` or not: 542
  lines on every launch on one machine (#185). swapdex now reads the first line
  of a compressed rollout without changing the file, and warns only when it
  still names a swapdex provider, which swapdex cannot rewrite in a compressed
  file. A clean file is remembered by its size and modification time and is
  not decoded again. With 542 compressed rollouts the first launch after the
  update spends about 1.2 s reading them; later launches do not.
- Update ureq from 3.5.2 to 3.6.0 for the proxy's outbound requests. It reuses
  a connection after reading a response of exactly its Content-Length and
  keeps connection deadlines during CONNECT and TCP fallback. ureq 3.6 makes
  aws-lc-rs its default TLS backend; swapdex still uses ring and now names it
  itself, since without one the first HTTPS request would have panicked.
- Update rusqlite from 0.43.0 to 0.44.0 (#180), which moves the bundled
  SQLite that swapdex uses to repair Codex's state database from 3.54.1 to
  3.55.0.
- Update hyper from 1.13.0 to 1.13.1 (#183). On the proxy's HTTP/1 side it
  keeps a `100 Continue` in order behind a response body that is still
  buffered, and drops a pending upgrade when the response rejects it.
- Update hyper-util from 0.1.21 to 0.1.22 (#181) and rcgen from 0.14.11 to
  0.14.12 (#184). swapdex uses only hyper-util's Tokio adapters and rcgen's
  certificate generation, which these versions do not change.

## 0.167.51

- **An open account picker uses about 1% of a core instead of about 8%.**
  0.167.49 made the picker (`swapdex` with no arguments) reuse its check of
  the running sessions. That cut its read calls from about 4,600 to 570 a
  second but left its CPU almost where it was. The rest went on re-reading and
  re-parsing every account's login files each second: `.claude.json` about 30
  times a second on one machine, among them the 374 KB `~/.claude.json`. The
  picker now also reuses each account's status, email and login check for five
  seconds, and reads them afresh straight after you switch, sign in, pause,
  rename or delete from it. On that machine it went from 8.2% of a core and
  7 MB read a second to 1.3% and 1.5 MB. `ls`, `doctor`, switching and renewal
  still read everything as it is.

## 0.167.50

- Update serde, serde_core and serde_derive from 1.0.229, which was yanked
  from crates.io, to 1.0.230, and pin-project-lite from 0.2.17, also yanked,
  to 0.2.19. pin-project-lite 0.2.19 rejects macro input that earlier
  versions accepted by mistake; swapdex uses it only through tokio and hyper.
  `cargo audit` now reports no yanked crates.

## 0.167.49

- **An open account picker no longer keeps part of a CPU core busy.** Left
  open, the picker (`swapdex` with no arguments) checked the running Claude and
  Codex sessions once a second for every account row, each check walking every
  process and reading every Claude and Codex environment. On a machine with
  seven rows and about thirty sessions it used 17% of a core and read 10 MB a
  second while nothing on screen changed. An open picker now checks once and
  reuses that for five seconds; switching and renewal still check the sessions
  as they are.
- Update the serde_json dependency from 1.0.154 to 1.0.157 for two advisories
  published on 2026-12-07. JSON built around serde_json's private RawValue key
  got past the parser's nesting limit and overflowed the stack
  (RUSTSEC-2026-0650), so a crafted request body, upstream response or session
  file would crash the proxy or the command reading it. The other advisory, a
  RawValue taken from a map without validation (RUSTSEC-2026-0649), does not
  reach swapdex, which reads RawValue only from JSON text. `cargo audit` in CI
  failed on the old version.

## 0.167.48

- **Updating swapdex no longer interrupts every Claude session.** With the
  proxy running as a service, an update (or `swapdex service install`) stopped
  the proxy and systemd started the next one five seconds later. For those
  seconds nothing listened on 8787, so every open Claude session showed
  "Connection refused (ECONNREFUSED) - retrying in 15s". The service now
  has its supervisor hold the proxy's port: a systemd `swapdex-<tool>.socket`
  unit on Linux, a `Sockets` entry in the launchd agent on macOS. A restarting
  proxy finishes the responses it is streaming and stops accepting, and new
  connections wait in the socket for the next proxy instead of being refused.
  Re-installing a service that already has the socket restarts it through the
  supervisor. A shim no longer starts a proxy of its own beside a held port,
  and a proxy refuses a passed socket that is not on loopback. Run
  `swapdex service install` once per tool to switch an existing service; that
  first switch still has the short gap.

## 0.167.47

- **A turn no longer fails with 403 "account 'bureau' has no usable login"
  while the account is signed in.** Before using an account's token, the proxy
  read the account's `.claude.json` before and after, and refused the turn if
  the two reads differed at all. Claude Code rewrites that file often (project
  state, counters) without changing who is signed in, so a rewrite in between
  answered a turn with 403 and Claude Code's "Please run /login" - nine times
  in one day on one machine, for an account that served every turn around
  them. The proxy now compares only the signed-in account (`accountUuid` and
  `organizationUuid`), and still refuses a turn whose account changed while
  its token was read.

## 0.167.46

- **A proxy pinned to one account no longer takes over plain `claude`.**
  `swapdex proxy --port 18890 --account kilo`, started while the service proxy
  was running, rewrote the shim's marker to itself and printed "a plain
  `claude` now goes through it", so every new plain `claude` on the machine
  would have run on kilo until it stopped. It also recorded kilo as the account
  serving plain `claude`. A pinned proxy on another port now leaves both to the
  running proxy and says "a plain `claude` stays on the proxy at port 8787".
  Only clients pointed at its own port use it. An unpinned proxy still takes
  over, as before.
- **A stopping proxy removes the marker only if it is still its own.** Ctrl-C
  or SIGTERM used to delete the marker whatever it named, so a proxy stopped
  after another had taken the marker over left the running one unannounced.

## 0.167.45

- **The `swapdex ui` picker keeps an account a saved 1-year token covers
  ready.** The token's note, "claude-code 1-year token takes over by 8:19pm,
  when the login ends; /login in a ...", and later "running on its 1-year
  token", took the row's status column in place of `active` or `ready`. It
  pushed that account's 5h and 7d bars off the row, and the heading counted it
  as unable to serve (`1/2 ready`), although it served throughout. The row now
  shows its status and bars as any other account's. `swapdex ls` and
  `swapdex doctor` still say when the token takes over and that claude.ai
  connectors stop until a `/login`, and a token whose year is nearly up still
  flags the row.

## 0.167.44

- **The status line no longer names an account's saved 1-year token.** Once a
  token was saved, the status line said `<name> moves to 1-year token by Fri
  8:19pm` for the three days before the sign-in's end, and then
  `<name> on 1-year token, connectors off` for the token's whole year: a
  permanent addition to a line in view all day, about something that needs
  nothing done. The status line now names a sign-in's end only when nothing
  covers it. `swapdex ls` and `swapdex doctor` still say when the token takes
  over and that claude.ai connectors stop there until a `/login`.

## 0.167.43

- **A sign-in that a saved 1-year token covers no longer reads as about to
  lapse.** After `swapdex token <name>`, the status line still said
  `<name> login ends Fri 8:19pm`, word for word what it says when nothing
  covers the end, and `ls` and `doctor` opened with the same "login ends", so
  saving the token looked like it had done nothing. The status line now says
  `<name> moves to 1-year token by Fri 8:19pm`, and `ls` and `doctor` lead with
  the token taking over at that time, followed by the /login that keeps
  claude.ai connectors. `doctor` still counts that /login as something to do
  for the account plain `claude` runs in, since its connectors stop once the
  token takes over.
- **Dependency auto-merge accepts the titles Dependabot uses here.** Dependabot
  titles its pull requests `build(deps): bump X from A to B`, and
  `build(deps-dev):` for a development dependency. The gate matched only
  `Bump X from A to B`, so it held every update for review, including the
  patch updates #156, #157, #159 and #160. A title with any other prefix is
  still held, and the version and file checks are unchanged.

## 0.167.42

- **An account that only pays runs on its 1-year token without a word.**
  0.167.41 warned about every account with a saved token: the status line named
  its sign-in's end and, once the token took over, "connectors off", and `ls`
  and `doctor` counted both as something to do. That is true only of the
  account plain `claude` runs in, where sessions and their claude.ai connectors
  live. An account that only pays through the proxy needs nothing from it but
  model requests, which the token makes, so the status line and `ls` now say
  nothing about it and `doctor` lists it as fine. A `swapdex run <name>`
  session in an account on its token says at launch that claude.ai connectors
  are off there.
- **An account on its 1-year token shows its usage instead of a login to
  renew.** The usage endpoint needs the `user:profile` scope, which a 1-year
  token does not carry, and its refusal read as a rejected login: `swapdex
  quota` and the dashboard said "expired", and the proxy could not measure the
  account, so its threshold could not apply. swapdex no longer asks the
  endpoint about such an account. Each response the proxy serves with it states
  the 5-hour and 7-day use, and that is now its reading for the status line,
  the dashboard, `quota` and the threshold. Until it has served a turn it says
  its usage shows once it does.

## 0.167.41

- **A saved 1-year token no longer hides the sign-in's end.** With a token
  saved, the status line dropped the three-day warning and `swapdex doctor`
  counted the end as fine, so nothing prompted the `/login` that keeps claude.ai
  connectors and Remote Control, and the account slid onto the inference-only
  token unnoticed. Once the token had taken over, the status line said nothing
  either. Now the status line names the end as it does without a token, `ls`
  and `doctor` say a `/login` before then keeps connectors and that the token
  takes over otherwise, and an account running on its token shows "on 1-year
  token, connectors off" in the status line and as a problem in `doctor`.
- Update the ureq dependency from 3.5.1 to 3.5.2 (#150): a response body's
  size limit now applies after it is decompressed and accepts a body exactly
  at the limit, and a connection that fails with "network down" tries the
  host's next address.
- Update the rusqlite dependency from 0.41.1 to 0.42.0 (#151). The bundled
  SQLite stays at 3.54.1; the fixes in this version are to features swapdex
  does not use (sessions, collations, scalar functions, SQLCipher).

## 0.167.40

- **`swapdex token` reads all of a pasted token.** Claude Code wraps the token
  `claude setup-token` prints at the terminal's width with real line breaks, so
  a copy of it arrives as two or three lines. 0.167.39 read the first line only:
  it saved the first 60 characters of a wrapped token, which would have been
  refused once it took over, and the rest of a paste that arrived in two bursts
  was printed back to the terminal after swapdex exited. On a terminal the paste
  is now read as it arrives, with echo off. A line break with more of the paste
  right behind it is part of the token, and one followed by a pause ends it.
  From a pipe, all of stdin is read. Line breaks and spaces are taken out, and
  the message says how many characters were saved.

## 0.167.39

- **A Claude account can keep working past its sign-in's end, on a one-year
  token.** A Claude sign-in ends about 27 days after it is made and no renewal
  moves that end, so each account needed a browser `/login` every month, and
  an account whose end passed unnoticed stopped every session in it with
  "Login expired". `swapdex token <name>` now takes the token `claude
  setup-token` prints (on stdin, never in argv or the log) and keeps it beside
  the account. About 45 minutes before the sign-in's end the proxy's sweep
  puts it where the login was, in the shape Claude Code builds for
  `CLAUDE_CODE_OAUTH_TOKEN` (no refresh token, no expiry), under Claude
  Code's own refresh lock; a proxy that starts after the end does it at
  startup. The proxy then serves the account with it and sessions carry on.
  The token is inference-only, so claude.ai connectors and Remote Control
  stay off until the next `/login`, which `swapdex ls` says. With a token
  saved, the three-day "sign in again" warning says the token takes over
  instead, and the status line drops it.

## 0.167.38

- **`swapdex shim` no longer writes the proxy address into Claude's
  settings, and links accounts back to the shared settings file.** Claude
  reads that address once, at startup, so a session started while the proxy
  was down could not start at all. Run inside an account's session, the pin
  also replaced that account's link to the shared `~/.claude/settings.json`
  with a copy that stopped following it: on a real machine both accounts in
  use had missed two weeks of shared permissions, model settings and
  environment variables. The shim already passes the address to every session
  it starts, starting the proxy first, so it no longer pins, and it takes out
  the address older versions wrote. A `claude` started outside the shim (an
  editor extension, a script with its own PATH) now uses its config dir's own
  login instead of the proxy. Each account's own copy is linked back to the
  shared file and kept as `settings.json.before-sharing`, and the keys only
  the copy set are named. An account whose dir is the shared one under another
  name is left alone, and a session for an adopted account still finds the
  shared dir. `doctor`'s `sharing` row points to `swapdex shim`.
- Update the ureq dependency from 3.5.0 to 3.5.1 (#144): fixes to connection
  reuse and chunked transfer encoding, Cookie headers that carry only names
  and values, and on macOS a response that stays readable when the system
  rejects a timeout change on a closed socket.
- Build and test on the `macos-15` runner, and build the macOS release
  binaries there. GitHub retired `macos-14` from Actions on 2026-11-02, so
  the macOS CI leg and the two macOS release builds would be cancelled before
  they start, and the next release would ship without its macOS archives.

## 0.167.37

- **An open dashboard keeps showing usage after swapdex is updated, and says
  why it is older.** On Linux an update removes the executable an open
  `swapdex` screen reads usage with. Every read then failed without a word:
  the bars kept their last numbers with no age, retried every half second and
  never moved again, while the status bar went on updating. The Claude bars
  now fall back to the readings the proxy keeps recording, with their age and
  "close this screen and reopen swapdex"; the Codex bars, which never needed
  the executable, keep refreshing. A usage read that runs but prints no
  answer is reported on the bars the same way.
- Update the rusqlite dependency from 0.40.2 to 0.41.1 (#139), which moves the
  bundled SQLite from 3.53.2 to 3.54.1. Repairing a copy of a real Codex state
  database left the same rows and rollouts with both versions.
- Update the unicode-width dependency from 0.2.2 to 0.2.3 (#138). Characters
  added in Unicode 17 are measured at their assigned widths instead of one
  column, and the half-width katakana sound marks U+FF9E and U+FF9F count one
  column instead of none. Hangul, Latin, common CJK and earlier emoji measure
  as before.

## 0.167.36

- **A lapsed Claude login renews while a current Claude Code session holds
  it.** swapdex renews alongside an open session only when that session's
  Claude Code takes the same refresh locks, and it trusted only releases
  2.1.271-2.1.274. Every later release counted as unverified, so with any
  session open in the account - a menu bar app that starts `claude` every
  five minutes is enough - renewal waited for an exit that never came, and
  each turn was refused until the login ran out. A release after 2.1.274 now
  counts when its executable carries Claude's lock settings: the
  `.oauth_refresh.lock` directory with the 60 s stale and 5 s update timing
  swapdex follows. 2.1.312, 2.1.314, 2.1.316 and 2.1.317 each renewed twice
  under a live session. A release run as its version number (`2.1.317`)
  rather than `claude` is now recognised as Claude Code too. A release
  without those settings still waits.

## 0.167.35

- **`swapdex shim` puts the shim back in front from a shell without `claude`
  on PATH.** `doctor` names a later `~/.zshrc` line that puts another `claude`
  or `codex` ahead of the shim, from any shell, and says `swapdex shim` fixes
  it. Run where neither is on PATH, as over `ssh host swapdex shim`, the
  command stopped with "install Claude Code or Codex" before it reached the
  profile. It now keeps the shims it installed earlier and still adds their
  line again at the end. With no shim installed, it stops as before.

## 0.167.34

- **The status bar names a Claude sign-in that ends soon.** `ls` and
  `doctor` name a sign-in's fixed end three days ahead, but only when run;
  the status line is what is in view all day. `serve --quiet` now adds
  "<name> login ends <time>", or "login ended", after the usage for the
  account paying and for the account the sessions belong to - either one
  ending stops a session. It joins the part after the last " - ", which a
  status line script shows as the account's state. It reads only those two
  credentials, so the line stays as quick to redraw.
- **The status bar reads the paying account when its name has a space.**
  It looked the payer up by the first word of its label, so for `work
  account` it showed no usage, or the usage of an account called `work`.
- **A session on a separate login of the same account no longer stops its
  slot from being renewed.** On one Mac a plain `claude` had started on a
  native login of the same account that had already died. Renewing the
  account's slot waited for that session to exit, because a session of the
  same account might hold the slot's refresh token; the slot's access token
  lapsed, and the proxy refused every turn with "selected account has no
  usable Claude access token: renewal deferred". A session whose own login
  is readable and holds a different refresh token, or none, holds nothing a
  renewal could retire, so it no longer counts. One holding the slot's
  refresh token, or whose login cannot be read, still makes renewal wait.

## 0.167.33

- **`ls` and `doctor` name a Claude sign-in's end before it arrives, and
  after.** A Claude login ends at a time fixed when it was signed in - 27
  days later on the logins measured - and renewing does not move it: one
  account signed in on 10-21 was due to end on 11-17 at 23:27, and a renewal
  ten days later came back ending at 23:26. When the end passed, every
  session of the account said "Login expired · Please run /login" with no
  warning beforehand: keep-alive had seen it coming for days but wrote only
  "renewal deferred" to the proxy's log, and went quiet once the end had
  passed, while the access token in hand kept working for five more hours.
  `ls` and `doctor` now say "login ends <time> - sign in again before then"
  from three days out, and "login ended <time>" once it has passed, with the
  `swapdex run <name>` that opens a session of that account for `/login`.
- **Keep-alive no longer renews a Claude login in the three days before its
  end.** It did so on the belief that renewing kept the login alive. It does
  not, so each of those renewals only spent a refresh token, and one the
  server processes but answers with an error strands the new token. A login
  that states no end is still renewed once its access token lapses.
- **A Claude login past its end is no longer called idle.** The message said
  "'<name>' has been idle too long to renew", but an account in use all day
  reaches its end too. It now says the sign-in reached its end, which
  renewing cannot move.
- **A shell profile line that puts the real `claude` back ahead of the shim
  is found and fixed.** On one Mac the profile added swapdex's shim, and a
  line another installer added later put `~/.local/bin` - where the real
  `claude` lives - in front of it again. Every new terminal then ran the
  real binary on a login swapdex was no longer renewing, so every session
  said "Login expired" right after a sign-in that had gone to swapdex's
  slot. `doctor`, run over ssh, called the shim "set up ... open a new
  terminal", and `swapdex shim` found its line present and changed nothing.
  `doctor` now names the line ("line 162 comes after it and puts
  ~/.local/bin/claude first"), and `swapdex shim` adds its line again at the
  end of the profile, once.

## 0.167.32

- **A name whose last tool was removed can be used again.** `rm <name>
  --tool <tool>` on an account's only tool left its folder behind, empty:
  `ls` no longer showed the name and `rm` answered "no account named", yet
  `rename` refused it with "a profile named '<name>' already exists", so
  the name could not be taken by any command. One machine had two such
  names. Removing the last tool now removes the folder, and `rename` treats
  an empty folder an older version left as free. A folder with anything in
  it is still refused.
- **A usage window that has reset no longer keeps its old number in the
  proxy.** When the proxy could not re-read an account - its token had
  lapsed while idle, or the usage endpoint throttled - it kept the last
  reading as it was, past the reset of the window it described. The usage
  log showed "5h 69% left, resets now" on one machine, and with `auto` and
  a threshold on, an idle account whose 5h window had reset while nearly
  spent stayed "past the threshold": the proxy said "every account is past
  the threshold - staying on" the one about to run out. A window is now
  dropped from a reading once its reset passes, as the quota cache already
  did on load.
- **A refused Codex turn goes to the account with Codex quota left.** With
  `auto` on, a Codex turn an account refused was handed to the next account
  in order of room left, but the room came from Claude's usage readings,
  matched by account name: of three Codex accounts, the turn could go to
  one with 2% of its Codex week left because the Claude account of that
  name was nearly unused. The order now comes from Codex's own readings.
- **With `auto` off, `hold_seconds` waits only for the spent account's own
  reset.** When an account hit its limit and `hold_seconds` was set, the
  proxy held the turn until the earliest reset of any account, then retried
  it on the same spent account - with `auto` off (or `--account` set) the
  turn cannot move anywhere else. On one machine a turn was held 18 minutes
  for another account's 7-day reset and then got the same 429. The hold
  now waits for the account's own reset, and only if that falls within
  `hold_seconds`; the log says the turn cannot move, rather than "every
  account is spent". With `auto` on it still waits for the earliest reset
  of any account, which frees somewhere to move to.
- **`usage` and `sessions` keep their columns in line with a long account
  name.** The name column was a fixed 11 and 20 characters, and the
  `(removed: <name>)` label from 0.167.30 is longer: `@(removed: youdie)`
  and `(removed: work-codex)` pushed their numbers out of line. The column is
  now as wide as the longest name.

## 0.167.31

- **A command hint for an account whose name has spaces or quotes now runs
  as printed.** An account name may hold spaces and quotes, but the hints put
  it into commands bare: for an account `my work`, `serve` answered "`swapdex
  run my work --tool codex` signs it in once", and running that made a new
  Claude account called `my` and launched Claude with `work --tool codex` as
  its arguments; the `use`, `serve`, `add --update` and `rm` hints stopped
  at "unexpected argument". Every hint that names an account now quotes the
  name when a shell needs it (`swapdex run 'my work' --tool codex`), and
  `add` says so for any such name, not only one with spaces.
- **A reset time no longer reads a minute early, or differently for two
  windows that reset together.** The usage endpoint gives the same reset as
  06:59:59 on one read and 07:00:00 on the next, and times were cut down to
  the minute: `quota` showed one account's 7d and Fable windows as "Mon
  3:59pm" and "Mon 4:00pm", and the proxy's usage log changed between the
  two every few minutes. A reset time is now rounded up to the minute, so it
  is never earlier than the reset itself.

## 0.167.30

- **An account removed or renamed before 0.156.0 no longer reads as a live
  one, or passes its sessions to the next account of that name.** Since
  0.156.0 `rm` and `rename` move an account's name in the switch ledger, but
  entries written before stayed under the bare name: `sessions` and `usage`
  listed accounts that no longer exist (on one machine `codex` with 506
  sessions and `work-codex` with 48, on another `work2` and `work3`), and
  adding, adopting or renaming into one of those names credited the new
  account with the old one's sessions and tokens. A name no account holds is
  now shown as `(removed: <name>)`, and an account that takes such a name
  retires the old entries first.
- **Two swapdex commands writing the switch ledger at once no longer drop
  each other's entries.** Each write rewrote the whole of `timeline.jsonl`
  under a different lock, or none (`use` under the store lock, a new slot
  under the registry's, `rm` and `rename` after letting go of it), so one
  could write back a copy missing the other's switch. In a test, 8 writers
  of 40 switches each lost some on every run. Ledger writes now take a lock
  of their own.
- **The status line counts accounts, not removed ones.** "4491 across 7
  account(s)" counted each removed account's bucket as an account; it now
  says "across 3 account(s), 888 from removed accounts".

## 0.167.29

- **`doctor` names an account that no longer shares `~/.claude/settings.json`.**
  Each Claude account is meant to link the shared settings, but an account
  can end up with its own copy - on one machine both accounts in use had one,
  holding the proxy address the default file lacks. An edit to
  `~/.claude/settings.json` (hooks, permissions, the status line) then never
  reaches that account's sessions, while `doctor` said everything was healthy.
  A new `sharing` row names each such account and file and the copies to edit.
- **README: a Claude Code status line that shows usage, and keeps it current.**
  `swapdex serve --quiet` prints the paying account and what it has left, and
  the example sets `refreshInterval`: Claude Code re-runs a status line only
  when the conversation changes, so during a long tool call the numbers sat
  unchanged while swapdex's readings moved on.

## 0.167.28

- **`doctor` says when a plain `codex` would open the sign-in screen.** With
  no Codex default, a plain `codex` runs in `~/.codex`. When that dir held an
  older copy of an account's login - the account had refreshed in its own
  space since, so the copy could not be renewed - `doctor` called it a live
  login and every row passed, while `codex` asked to sign in. It is a
  problem row now, naming `swapdex use <name> --tool codex`.
- **`rm` says when it removes the default.** Removing the account a plain
  `claude` or `codex` launches on also removes the default, and the next
  launch runs in the tool's own dir on whatever login is left there. `rm`
  now says so and how to pick another default.

## 0.167.27

- **Your own subagents, slash commands and skills work in every account.**
  An account's config dir shared settings, `CLAUDE.md` and conversations,
  but not `~/.claude/agents`, `commands` or `skills`. A session in that
  account could call none of your subagents, and `/swap` was missing. These
  three are shared now. Accounts made earlier get them on the next
  `swapdex run <name>`, `share-history`, or `service install` (which every
  upgrade runs). A directory an account already has of its own is left
  alone. A new account made from inside a running session also linked its
  shared files from that session's account rather than from `~/.claude`, so
  it got only what that account had. It now links from the directory that
  account's own links come from (`~/.claude` unless you keep your config
  elsewhere).

## 0.167.26

- **The copy-switch refusal follows where a plain launch really reads.** An
  empty `CODEX_HOME` / `CLAUDE_CONFIG_DIR` counts as unset, as the shim
  treats it. One that names a slot is refused, because the copy would be
  written over that slot's login (0.167.24 let it through). An installed shim
  that another binary outranks on PATH no longer counts as controlling the
  launch.
- **A stopping proxy no longer exits while a request is still uploading.** The
  request was counted only once its body had arrived, so a stop with nothing
  else running cut it.

## 0.167.25

- **Codex no longer shows "unexpected status 503 ... swapdex proxy is
  restarting" while the proxy restarts.** Since 0.167.19 a stopping proxy
  finishes the responses it is streaming, for up to a minute, and turns new
  requests away with a retryable 503. Claude Code retries until the new proxy
  answers; Codex gives up within seconds, so every Codex request in that
  minute failed. The Codex proxy now keeps answering new requests until it
  exits. Claude's are still refused for Claude Code to retry.

## 0.167.24

- **The 0.167.23 refusal no longer blocks copy switches that do take effect.**
  It refused whenever a slot was the default, but a plain launch follows the
  slot only through the shim, and the shim honors an explicit `CODEX_HOME` /
  `CLAUDE_CONFIG_DIR` over it. Without the shim, or with that variable set,
  the copy switch works again.
- **A partly refused `use` no longer says "nothing was changed" when a slot
  half did switch.** A name that is a slot for one tool and a saved copy for
  another moved the slot's default, then printed that nothing changed and
  hid `swapdex restore`.
- **`ls` and `doctor` offer `swapdex rm <name> --tool <tool>` for a copy only
  when that is safe.** That command also unregisters a slot of the same name,
  so it is no longer offered when a slot by that name holds a different
  account. It is not offered either when the slot holding the account was
  made by `migrate` and has not been signed into yet, so the copy is still
  the only login.
- **A usage reading stamped in the future is no longer reused as current.**
  After the clock was set back (a WSL resume, a time correction), every
  dashboard refresh reused the same stored reading until the clock caught up,
  possibly for hours rather than 45 seconds.
- **Security:** `rustls-webpki` 0.103.16 and `webpki-roots` 1.0.10, for
  RUSTSEC-2026-0382 (certificate verification could accept distrusted
  intermediates) and RUSTSEC-2026-0381 (bundled roots trusted distrusted
  emSign intermediates).

## 0.167.23

- **`use` no longer reports switching to a saved copy that cannot take
  effect.** With a slot as the tool's default, a plain launch and the proxy
  both run from that slot, but `use <saved-copy> --tool codex` wrote the copy
  into the tool's own folder, said "switched codex -> ...", and exited 0,
  while `ls`, the next launch and the payer all stayed on the slot. Where
  the default slot is that folder itself, it overwrote the slot's login. It
  now refuses and says what to do instead: switch to the slot that holds
  that account, or `swapdex migrate --tool <tool>` to give the copy a slot.

## 0.167.22

- **A Claude account bound to the native `~/.claude` login no longer dies when
  `claude` is run directly in its slot directory.** Such a run (for example
  `CLAUDE_CONFIG_DIR=<slot> claude mcp remove ...`) tries to renew with the
  slot's retired token, is refused, and writes the slot's copy back with no
  refresh token. swapdex then treated the account as signed in again: the
  proxy answered every turn with 403 "has no usable login", and the suggested
  `swapdex run <name>` refused with "credential authority needs
  reconciliation", which nothing could do. A copy with no refresh token holds
  no login of its own, so the account keeps using the native login. A copy
  signed in to a different token is still refused.
- **`doctor` no longer calls a bound Claude account healthy while the proxy
  refuses it.** It read the slot's old copy and printed "login idle ~20746d"
  as ok, then "everything looks healthy". It now asks the same reader the
  proxy uses and reports the account as a problem.
- **`quota` no longer tells you to re-save a Codex copy of an account a slot
  holds.** It now gives `swapdex rm <name> --tool codex`, as `ls` and
  `doctor` do since 0.167.21.

## 0.167.21


- **A switch that changed nothing no longer tells you to run `swapdex
  restore`.** When every selected tool was refused (for example a saved login
  whose refresh token another holder had already renewed), or on a
  `--dry-run`, `use` still said "the tools above did switch - `swapdex
  restore` undoes this switch entirely". Nothing had switched, and `restore`
  would have undone an earlier, unrelated switch. It now says nothing was
  changed. The undo is still offered when another tool did switch.
- **`ls` and `doctor` no longer tell you to re-save a saved copy of an
  account a slot already holds.** When such a copy went stale, both said to
  sign in and run `swapdex add <name> --tool <tool> --update`. That only
  wrote another copy of the slot's login, which the slot's next renewal
  retired again, so the warning came back. They now name the slot and give
  `swapdex rm <name> --tool <tool>` to drop the copy, as `migrate` already did.
- **A refused switch to a saved login whose token was retired now names the
  slot that holds the current one** (`swapdex use <slot> --tool <tool>`),
  instead of "switch to the slot that holds the current token".

## 0.167.20

- **`swapdex service install` no longer cuts the responses 0.167.19 lets the
  proxy finish.** It stopped the running proxy and moved on as soon as the
  proxy withdrew its marker, which a stopping proxy now does first; the
  supervisor's restart then signalled it a second time, and a second signal
  makes it exit at once. It now waits for the proxy to exit. A proxy taking
  the port over from another swapdex proxy likewise waits for that one to
  finish and release it, instead of giving up after two seconds and being
  restarted by its supervisor into the same failure.

## 0.167.19

- **Restarting the proxy no longer cuts the responses it is streaming.** The
  proxy exited the moment it was asked to stop, and every release restarts
  it, so each running Claude session's response was cut and showed
  "API Error: Connection lost mid-response". On one machine that error
  followed almost every release for two months. A stopping proxy now
  finishes the responses already streaming (for up to 60 seconds), answers
  any request that arrives meanwhile with a retryable 503, and then exits; a
  second Ctrl-C still exits at once. The launchd job and systemd unit give it
  90 seconds before killing it - run `swapdex service install` once to
  rewrite them.

## 0.167.18

- **Usage numbers keep moving while dashboards are open.** Every open
  `swapdex` dashboard re-read every Claude account's usage every 45 seconds,
  and the proxy reads the same endpoint on its own schedule. With three
  dashboards open, the endpoint throttled 189 of one day's 592 proxy
  readings, and the paying account's numbers stayed unchanged for up to an
  hour. A dashboard now uses a reading that another swapdex process took
  within its refresh interval instead of asking again, so each account is
  read about once per interval however many dashboards are open.

- **`doctor` reads a bound slot's login from the login it is bound to.** A
  Claude slot bound to the native `~/.claude` login is served from that
  login, and its own copy stops being renewed on the day it is bound.
  `doctor` read the copy, so the paying account, serving every day, was
  reported as `login idle ~31d` with advice to run it once from that copy.
  It now reads the bound login, and still reports it when that login is idle.

## 0.167.17

- **`sync-mcp` no longer deletes an account's own MCP servers.** It replaced
  each slot's whole `mcpServers` block with the one in `~/.claude.json`, so a
  server an account had added for itself was removed; on 2026-10-19 one run
  dropped codex, real-estate and building-register from two slots. It now
  merges: a server `~/.claude.json` has is added or refreshed, a server only
  the slot has is kept and counted in the output. Removing a server from every
  slot is no longer something `sync-mcp` does.
- **`sync-mcp` reads `~/.claude.json` even when run from inside a slot.** With
  `CLAUDE_CONFIG_DIR` set - any session launched through a slot - its source
  was that slot's own config, so one account's private servers were copied to
  every other account.

## 0.167.16

- **rustls 0.23.46.** Fixes RUSTSEC-2026-0346, -0347, -0348 and -0349 in the
  TLS library the proxy's Codex usage listener and upstream connections use.

- **A throttle is no longer held as if every account were spent.** With
  `hold_seconds` set, a burst 429 that outlasted its three retries - one that
  names no spent window - was logged as "every account is spent; holding
  421s for the earliest window to reset", and the turn waited minutes while
  the accounts had 97% and 100% left. The hold also ran before rotation, so
  with `--auto` a spent account's turn waited on its reset even when another
  account was free. A turn is now held only when the refusal names a spent
  window and no other account can take it.

## 0.167.15

- **The proxy no longer asks for usage with an expired token.** An idle
  Claude account's access token lapses between renewals, and the usage
  endpoint rejects it. The proxy's "lapsed" check looked only at whether the
  token could be quoted, so it sent the expired token for every idle account
  on every round - about every two minutes, for days. Each round earned a 401
  and then a 429, the log blamed the endpoint ("usage endpoint throttled"),
  and the wasted requests count against the same endpoint the active account
  is read from. The proxy now skips an expired token and says
  `token lapsed - serving renews it, measuring does not`, as `quota` does.

## 0.167.14

- **Codex rows name the ChatGPT plan, the same one `quota` shows.** `ls`,
  `status` and `doctor` printed `[chatgpt]` - the kind of login, not its plan -
  while `quota` printed `[pro]` for the same account. The plan is now read
  from the login's own id token, and `chatgpt` is shown only when the token
  names no plan.
- **`quota` prints a Codex credit balance without its trailing zeros.** The
  usage endpoint sends a fixed-scale decimal, and `quota` printed
  `credits: 62500.0000000000`; it now prints `credits: 62500`. The value is
  trimmed as text, so nothing is rounded.

- **`status`, `doctor`, `use` and `add` name the same plan as `ls`.** 0.167.8
  taught `ls` and `quota` which Max a Claude login holds, but the other
  screens kept printing the bare `max`, and `status` showed no plan at all
  for an account selected by its slot - its JSON said `"tier": null` where
  `ls --json` said `"max 20x"` or `"chatgpt"`. Every screen now reads the
  plan from the login itself, so `status --json`, `ls --json` and the MCP
  `tier` field agree (a 20x Max login is `"max 20x"`, no longer `"max"`).
  `ls` also names the plan of a Codex slot that has no saved copy.

- **The proxy log records what Codex usage reads answered.** A Codex window
  shows the usage the backend returns through the proxy, but the log kept
  only the status code, so a number that stayed stale for hours after a
  limit reset could not be traced to the backend or to the window. The proxy
  now logs one line per account when the reported percentage or reset time
  changes, for example `work: usage 7d 95% left, resets ... (was 7d 5% left,
  ...)`. Repeated identical readings are not logged, and the window still
  receives the backend's response unchanged.

## 0.167.13

- **Stopping the npm-installed command stops swapdex.** The npm launcher ran
  the binary with a blocking call that cannot pass a signal on, so a SIGTERM
  or SIGHUP to the `swapdex` command - from a process manager or `kill` -
  ended only the launcher. The binary kept running with no parent: a
  `swapdex proxy` started that way kept its port, so the next start failed.
  The launcher now forwards SIGINT, SIGTERM and SIGHUP to the binary and
  exits with its status once it has stopped. The installed shims call the
  binary directly and were not affected.

## 0.167.12

- **Looking for another Codex account no longer renews the others.** 0.167.11
  stopped the proxy's account check from renewing every idle Claude login;
  the Codex half did the same for every Codex slot whose access token had
  lapsed, chosen or not, even one paused out of rotation. A lapsed Codex
  login with a refresh token that was not refused now counts as usable, and
  only the slot that serves the turn is renewed, just before it goes out.

## 0.167.11

- **Looking for another account no longer renews every idle Claude login.**
  When a turn was refused and the proxy checked which accounts could take
  it, it renewed every idle Claude slot whose access token had lapsed - an
  idle account's normal state since 0.167.7 - silently, and whether or not
  that account was chosen, even one paused out of rotation. On the
  workstation a single burst-limit 429 renewed two idle accounts that
  served nothing. Every renewal rotates a refresh token and risks losing it
  to a 5xx, so the check now treats a lapsed login with a live refresh token
  as usable, and only the account that serves the turn is renewed, just
  before its turn goes out.

## 0.167.10

- **`quota` no longer calls an idle Claude login a failed renewal.** Since
  0.167.7 keep-alive renews a Claude login near its refresh token's end, so an
  idle account's eight-hour access token lapses between renewals while the
  login stays good - the proxy renews it the moment the account is used.
  `quota` reported that state as "slot access expired - renewal has not
  completed ... sign in to this slot". It now says the account is idle and
  renews on next use, and shows its last reading. A login whose refresh token
  is past its end or was refused still gets the sign-in remedy.
- **A refused renewal says why.** The login server names its reason -
  `refresh_token_reused` (used elsewhere), `refresh_token_invalidated`
  (revoked by a newer sign-in or a sign-out), `refresh_token_expired` - and
  that code is what tells one cause from another. swapdex dropped it, so
  every refusal read the same and the cause of repeated Codex refusals could
  not be told apart. It is now recorded with the refusal and shown by `ls`
  (`codex refresh rejected (refresh_token_reused) - re-login required`),
  `doctor`, and the keep-alive log line, for Codex and Claude.
- **Codex session repair no longer fails on a lock held for a moment.** A
  process forked while repair's lock file was open keeps a copy of it until
  it execs, so a repair right after another one could report "another Codex
  session repair is running" when none was. Repair now waits up to two
  seconds for the lock before reporting it taken.
- **A renewal that could not be saved is kept instead of lost.** Renewing a
  login retires the refresh token that was sent, so the server's answer is
  the only live copy. When saving it failed - a locked keychain, a full disk,
  a slot that refused the write - swapdex dropped that answer, and the next
  renewal sent the retired token and signed the account out. The answer is
  now kept in swapdex's own store and saved by the next renewal without
  asking the server again, for Claude and Codex alike. A kept answer is tied
  to the token it renewed, so it never overwrites a newer sign-in. The same
  safeguard claude-swap uses.

## 0.167.9

- **Only a re-login code counts as a refused login.** Claude recorded every
  HTTP 400 from the token endpoint as a refusal, and Codex any OAuth error
  code, but the endpoint answers a request it cannot parse with the same 400.
  Since 0.167.7 a recorded refusal also stops the keep-alive sweep, so one
  such answer could leave a live login to age out. A refusal is now recorded
  only for a 401, or a 400/403 naming `invalid_grant`, `refresh_token_reused`,
  `refresh_token_expired`, `refresh_token_invalidated` or a similar re-login
  code - the rule claude-swap, clauth and codex-pooler use.
- **The sweep checks a refused login again after a day.** A recorded refusal
  kept the sweep away for good; now it does for 24 hours, so a verdict the
  server did not mean costs one request a day instead of the login.

## 0.167.8

- **A Claude login with its tokens emptied is no longer listed as fine.**
  When Claude Code's own renewal is refused it empties both tokens but leaves
  the refresh token's stated end in the file. 0.167.7 took that end as proof
  the login lived, so `ls` showed such an account with no note at all. A
  missing or empty refresh token now counts as not live, and the row says
  "claude-code expired - needs refresh" again.
- **Keep-alive stops resending a refused Codex refresh token.** Once the login
  server refused a Codex refresh token, every sweep sent it again - nine
  requests in one morning for an account that needed a sign-in. The sweep now
  skips a token whose refusal is recorded, as it does for Claude since 0.167.7;
  `swapdex refresh <name>` still re-checks it.
- **Claude rows name which Max plan.** `ls` said only `max`, and `quota`
  named no plan for Claude at all while its Codex rows showed `[pro]`. Both
  now read the plan from the credential, including the Max tier it carries
  (`[max 20x]`, `[max 5x]`, `[team]`), and an account that lives in a slot
  shows its slot's current plan rather than the saved copy's. `ls --json`
  carries the same label in `tier`; `status --json` keeps the plain value.
- **`ls` no longer tells a refused login to re-save its snapshot.** The
  footnote under the list read any note naming a tool as a stale copy, so an
  account marked "refresh rejected - re-login required" was also told
  `swapdex add <name> --tool codex --update`, which re-saves the refused
  login. Only expired or stale copies are listed there now; the refused row
  keeps its own sign-in remedy, as `doctor` gives it.

## 0.167.7

- **Keep-alive no longer renews idle Claude accounts every two hours.** The
  sweep renewed any account whose access token was near expiry. Claude access
  tokens now last eight hours, so every idle account was renewed several times
  a day, and every renewal rotates the single-use refresh token. One of those
  renewals was processed by the login server, which then answered 503; the new
  refresh token was never delivered and the account was signed out. The sweep
  now renews by the refresh token's own stated end (about 20 days), within
  three days of it. An account with no stated end is renewed only once its
  access token has lapsed.
- **A refused Claude refresh is recorded and shown.** When the login server
  refused a Claude refresh token, the sweep logged it and tried again every
  pass, and `ls` could not tell that account from an idle one. The refusal is
  now recorded for that token: `ls` says "refresh rejected - re-login
  required", `doctor` fails that slot, and the sweep stops retrying it.
  `swapdex refresh <name>` still checks again, and signing in clears it. An
  idle account whose access token lapsed but whose refresh token is known to
  be live is no longer called "expired".

- **`whereis` lists a shared conversation once.** With shared history every
  account's `projects` (Claude) or `sessions` (Codex) is one directory,
  and `whereis` read it once per account - so each conversation appeared once
  per account that links to it, four times on a machine with three Claude
  accounts and the default store, and its fifteen rows held about four
  conversations. Stores that are the same directory are now read once, and
  the row names every account sharing it (`rnd, bureau, kilo, (default
  ~/.claude)`). The Codex conversations those duplicates crowded out show again.

## 0.167.6

- **`quota` shows the last reading when the usage endpoint declines.** A
  throttled Claude account's row said only that the endpoint "declined to
  answer just now", while the reading taken minutes earlier sat in swapdex's
  cache and the proxy's own log printed it. The row now keeps that note and
  adds the last reading with its age ("last reading, 10m ago:") and its 5h and
  7d bars. Readings whose window has reset are not shown, and another
  account's reading never stands in.

- **`swapdex serve` with no name answers for every tool.** Asked "who pays",
  it answered for Claude only - the default of a command that switches one
  tool - so right after `serve <name> --tool codex` moved the turns it still
  named no Codex payer. With no `--tool` it now prints one line per tool
  (`turns are served by 'kilo' (claude)`, `... 'youdie' (codex)`); with
  `--tool` it answers for that tool alone. The "no account is directing turns"
  answer also lost the source code's indentation it printed on its second
  line.

- **`doctor` names the Codex windows whose status line shows the wrong
  account.** A window launched before the usage route pays through the proxy
  while its status line reads its own account, whose numbers do not move - so
  they sat still until the window was restarted and then dropped at once.
  `doctor` said only "windows started before it keep their own account",
  which named none of them. It now reports each one as a problem with its pid
  and start time ("restart them: pid 3325392 (started Sep 16 23:27)"). A
  window started without the proxy is not listed: it pays with its own
  account, so its own numbers are the right ones.

- **`usage` no longer lists an old account at "0 tok".** A long session's
  file is read when it changed this week, but its early lines can be months
  old, and crediting one created that line's payer's row before the 7-day
  window was checked. On the machine this was found, `usage` listed `@codex` -
  an account renamed away in July - at 0 tokens in both windows. Lines
  outside the window now credit no one.

## 0.167.5

- **The stale-copy note in `ls` gives a command that re-saves only that copy.**
  It said to run `add --update`. Without a name that fails outside a
  terminal, and without `--tool` it re-saves every tool from whatever is
  signed in - so following it to refresh one old codex copy could overwrite the
  same account's Claude copy with a different account's login. The note now
  names each stale copy's own command, such as
  `swapdex add work --tool codex --update`, with Claude as `--tool claude`.

- **`--tool all` is refused by commands that act on one tool, instead of
  quietly meaning Claude.** The help for `serve`, `run`, `adopt`, `proxy` and
  `service install`/`uninstall` lists `all` as "every tool", but these
  commands read it as Claude: `swapdex serve work --tool all` switched only
  Claude (or failed with "no accounts saved yet" for a codex-only account), and
  `service install --tool all` installed only the Claude service. They now
  stop and say to name `--tool claude` or `--tool codex`. `share-history`,
  which exists for Claude and codex only, likewise refuses `gemini`,
  `antigravity` and `all` instead of reading them as Claude. Leaving `--tool`
  out still means Claude everywhere it did.

- **`doctor` stops calling shared conversations unreachable.** It warned
  that `~/.claude` held conversations a plain `claude -r` could not reach
  while another account was active, and said to adopt `~/.claude` - also when
  the active account's `projects` links into `~/.claude/projects` (what
  `share-history` sets up), where `-r` lists exactly those conversations, and
  when no default is set at all, where a plain `claude` runs in `~/.claude`
  itself. The row now appears only when the default account really reads
  another store.

- **"Not saved" notes name the tool to save.** `status` and `doctor` put
  "not saved - run `swapdex add <name>`" on a single tool's row, but `add`
  with no `--tool` saves every tool's live login under that name - so saving
  an unsaved Gemini or Codex login this way also filed whatever Claude account
  was signed in. They now say `swapdex add <name> --tool gemini` and so on.
- **Switching away from an unsaved login says how to actually keep it.** The
  note said "`swapdex restore` undoes this switch; `swapdex add <name>` would
  keep it" - but after the switch `add` saves the login just switched to, and
  both commands act on every tool without `--tool`. It now gives the sequence
  that keeps the outgoing login, for that tool only:
  `swapdex restore --tool claude`, then `swapdex add <name> --tool claude`.

- **`ls` marks the paying account of every tool.** With a Claude payer and a
  Codex payer at once, only the Claude one was marked, so on machines that use
  both, `swapdex serve <name> --tool codex` moved the turns and the list named
  nobody as paying for them - the "the switch did not take" appearance that
  the mark exists to prevent. Each payer's row is now marked: `<- pays` for
  Claude as before, `<- pays (codex)` for Codex, with "no login" added when the
  paying account has none.

- **`service status` points a Linux machine at the journal for its logs.**
  It ended with "logs: ~/.local/share/swapdex/logs". A macOS launchd agent
  writes there, but the systemd unit names no output file, so on Linux a
  supervised proxy logs to the journal and that folder held only what
  launch-started proxies once wrote - days stale on a machine running the
  services. With a service installed on Linux it now says
  `journalctl --user -u 'swapdex-*'`, and still names the folder for
  launch-started proxies.
- Update the hyper-util dependency from 0.1.20 to 0.1.21 (#63).

## 0.167.4

- **Local-only Codex commands no longer wait on the proxy.** The Codex shim
  treated only a few commands (`login`, `mcp`, `apply` and the like) as
  needing no routing, so `codex queue` - which only writes a message into a
  local thread - first ran a session repair and a proxy check, and took 2.4 to
  7.1 seconds instead of 0.4, long enough to time out a caller that allowed
  ten. `queue`, `archive`, `unarchive`, `delete`, `migrate-rollouts`,
  `sandbox`, `plugin` and `update` now go straight to Codex. Commands that can
  reach a model, and `doctor`, are routed as before.

- **An account that cannot serve is reported at once, not after minutes of
  retries.** When the chosen account had no usable login - its renewal
  refused, its credential unreadable, or every account refused - the proxy
  answered 502. Both clients retry a 5xx before showing anything: measured,
  Codex kept retrying past 90 seconds and Claude Code sent ten attempts over
  more than two and a half minutes. These answers are now a 403 carrying the
  same message, which both show immediately. Failures a retry can fix, like
  a dropped connection, are still a 502.

- **`ls`, `status` and `doctor` stop saying a shimmed launch goes elsewhere.**
  They compared the login left in the tool's own directory (`~/.codex`,
  `~/.claude`) with the account swapdex points at, and when the two differed
  said a plain `codex` "would launch on" the leftover account - `ls` adding
  "run `swapdex shim`". With the shim first on PATH that was false twice: a
  plain launch follows the pointer, and the shim was already installed. The
  note now appears only when a launch really bypasses the shim.

- **`doctor` checks that the Codex shim is what PATH reaches.** Only the
  Claude shim was checked, so a `codex` earlier on PATH than the shim - an nvm
  bin directory, say - left every `swapdex use` unread with no row to say so.
  A `shim:codex` row now reports it the way the Claude row does.
- **A shim shadowed on PATH is reported as a problem, not "open a new
  terminal".** When the shim directory was already on PATH but another
  `claude` or `codex` came first, `doctor` read the shell profile, found the
  shim set up there, and said the shell simply had not picked it up yet. A new
  terminal repeats the same order - typically an nvm line after the shim's -
  so the row now names the binary that runs instead and says to put the shim
  first.

## 0.167.3

- **A refused paying account no longer spends the window's own login.** Both
  Codex and Claude Code answer a 401 by renewing their own login (Claude Code
  measured: only a 401, not a 400 or 403, sends it to the token endpoint).
  Behind the proxy that login usually never made the request - the paying
  account's did - but the proxy handed the payer's 401 back as is, so the
  window renewed its own login for nothing, and where that token had already
  rotated the client told the user to sign the window's account in again.
  Such a refusal now reaches the client as a 403 it shows as written: which
  account the provider refused, that the window's own login was not used, and
  to check `swapdex doctor`. A 403 rather than a 5xx, because the clients
  retry a 5xx for over a minute. When the request did go out with the
  window's own login, the 401 is still passed on, since renewing it is that
  window's job.

- **`swapdex refresh <name>` re-checks a Codex login marked refused.** An
  account whose renewal was refused keeps serving on its access token, so
  nothing tries it again before that lapses - and asking `refresh` by name
  answered "already current" while `ls` beside it said "re-login required".
  A recorded refusal can be wrong (one taken while the provider was down), so
  `refresh` now asks the login server again: a renewal clears the mark, and a
  second refusal confirms that a sign-in is needed. A login with no recorded
  refusal is still left alone while it is current.

## 0.167.2

- **A provider outage no longer burns refresh tokens.** When the upstream
  refused a turn, the proxy renewed that account's login and retried - and on
  the next refused turn it renewed again, because a turn served in between
  cleared the refusal. On 2026-09-26 a Codex outage refused every login alike,
  flapping between served and refused, and the paying account was renewed
  every few minutes for no gain until the login server refused one exchange
  and the account was reported as needing a new sign-in. A login renewed
  because of a refusal is now not renewed again for the same reason for ten
  minutes; the proxy says once that the provider, not the login, is refusing.
- **A blocked login server no longer marks a Codex account for re-login.**
  Any 400 or 403 from the Codex token endpoint was recorded as the server's
  verdict on the refresh token, so a CDN challenge page or an empty answer in
  front of it left the account reported as "re-login required" long after
  the block lifted. A 400 or 403 now counts only when its body states an OAuth
  error code, in any of the three shapes Codex itself reads; a 401 still
  counts whatever it says, as it does for Codex.
- **A refused Codex renewal is no longer blamed on idleness.** When the Codex
  login server refused a refresh token, swapdex said the account "has been
  idle too long to renew" - including for an account in use all day, whose
  token had been refused during an outage. Codex's credential records no
  expiry for its refresh token, so the message now says what is known: the
  login server refused to renew it. Claude, whose credential does state when
  its refresh token lapses, keeps the idle wording.
- **`doctor` names a login whose renewal was refused.** `ls` said "re-login
  required" for such an account while `doctor` passed it as ok, because the
  login keeps serving until its current token lapses. The slot row now says
  so, with the command that signs it in again, read from the same record `ls`
  reads.

## 0.167.1

- **Upgrading swapdex now updates the launcher too.** Only `swapdex shim` ever
  wrote a shim, and nothing ran it on upgrade, so a fix to the launcher reached
  nobody whose shim an earlier version had written. 0.166.1 was exactly that:
  it removed the flag that made every Codex launch exit, and a machine whose
  shim 0.166.0 had written kept the broken launcher on the fixed binary. Every
  shimmed launch already asks this binary for its proxy, so that is where a
  shim an older build wrote is now rewritten - keeping the native binary it
  wraps, touching only shims that call this swapdex (one that calls another
  install is left for `doctor` to name), and atomically, so a shell part-way
  through the old script keeps reading it. `doctor` gains a `shim content`
  row: it had said "the shims call this swapdex" about a shim whose contents
  were an older build's.
- **`doctor` says whether Codex's status line can show the paying account.**
  Every way the usage route can be off is silent - the status line just goes
  back to each window's own account. A new `usage:codex` row, shown while a
  Codex proxy runs, names the state: working (with the listener's port),
  left off because `CODEX_CA_CERTIFICATE` or `SSL_CERT_FILE` is set, or a
  problem when the proxy has no usage listener.

## 0.167.0

- **Codex's status line shows the account that is paying.** Codex repaints its
  weekly and 5-hour figures only from its own account-usage reads, which it
  sends to `chatgpt_base_url` with the window's own login - so behind the proxy
  a window started in one account kept showing that account's quota while
  another paid for its turns, and never moved. Codex accepts that URL only over
  HTTPS, which is why 0.166.0's plain-HTTP attempt stopped every fresh launch.
  The Codex proxy now also listens on TLS, and the shim points
  `chatgpt_base_url` there and hands Codex the CA through
  `CODEX_CA_CERTIFICATE`, which Codex adds to its system roots. Only the usage
  read is answered as the paying account; every other backend call - workspace
  discovery above all, which Codex refuses to start without when it lists
  another account's workspaces - keeps the window's own login. The CA is
  name-constrained to 127.0.0.1 and localhost and its signing key never touches
  disk, so trusting it vouches for nothing beyond this machine's loopback. If
  you already set `CODEX_CA_CERTIFICATE` or `SSL_CERT_FILE`, the route is left
  off rather than replace your CA.

  Checked with a real Codex on a window whose own account had 99% left while
  another paid: the status line read 84%, the paying account's figure, and
  read 99% with the route off. A real turn through `codex exec` still went to
  the proxy's HTTP origin and was paid by the paying account. None of eleven
  other Codex switchers surveyed does this; the ones that appear to swap the
  whole login and restart Codex.

## 0.166.1

- **Fresh Codex launches work again.** 0.166.0 pointed Codex's
  `chatgpt_base_url` at the local proxy so the status line would read usage
  from the paying account. Codex 0.156 refuses a workspace backend that is not
  HTTPS and exits at startup - "workspace backend must use an HTTPS origin
  without credentials" - so every Codex started through a regenerated shim
  failed immediately. The override is gone. It was also unnecessary: a fresh
  Codex window through the proxy already shows the paying account's weekly
  figure (checked: 90% left, matching the account serving it). The "weekly 0%
  left" seen before came from windows open for days, and the entry for it in
  0.166.0 below states a cause that was never measured.
- Note: upgrading does not regenerate the shims; `swapdex shim` does. A
  machine that upgraded to 0.166.0 without running it was never affected, and
  one that did should run `swapdex shim` again after installing this.

## 0.166.0

- **`doctor` reports a renewal that is standing down.** Renewing a login while
  a session holds it would retire the token that session is using, so swapdex
  defers - correctly. But only `ls` said so for Codex and only `quota` said so
  for Claude, and the screen whose whole job is to answer "is this setup sound"
  asked neither. Measured on a real machine: `ls` showed "codex renewal
  deferred - refresh unverified" while `doctor`, same binary and same moment,
  said "codex ok" about an account that had then gone nine days without a
  renewal because a long-lived session kept the guard engaged. It is reported
  as information rather than a fault, because the guard working is not a
  problem - being unable to see it was.
- **Codex logins are renewed before they can die.** Two Codex refresh tokens
  were already rejected the first time anything tried them, 8.4 and 11.9 days
  after they were issued, and every Codex window stopped. Two things let that
  happen. Keep-alive only began asking two days before the access token
  lapsed. And a Codex session running in the slot was trusted to renew the
  login itself, so swapdex stood down - but behind the proxy that session never
  sees a 401 and never renews; one slot went eleven days untouched while its
  sessions ran for hours. Keep-alive now renews a Codex login once it is five
  days old, and a Codex session in the slot no longer blocks it: Codex reloads
  auth.json before it refreshes, so the renewal swapdex writes is the one it
  picks up. A process holding the account from a different home still defers.
  Why the refresh tokens died unused is not established; renewing early keeps
  them off that edge and finds a dead one while days of access remain.

  Correction to the previous two commits in this batch: they described those
  sessions as idle, with zero CPU seconds. That measured their `node` launch
  wrappers. The Codex processes underneath had used hours of CPU.
- **The Codex status line shows the account that is paying.** Every Codex
  window read "weekly 0% left" while the proxy was serving them from an
  account with 98% left. Codex fetches usage from `chatgpt_base_url`, which the
  shim never pointed at the proxy, so the lookup went out with the session's
  own login - the account swapdex was not paying with. The shim now routes
  `chatgpt_base_url` through the proxy as well, which answers it with the
  paying account's credentials exactly as it does a turn. Checked against the
  live backend: a lookup sent with placeholder credentials came back 200,
  served by the paying account.
- **`doctor` explains a deferred Claude renewal the way Claude works.** The
  deferral row added in this batch used one sentence for both tools - "it
  renews once that session exits" - which is true of Codex and false of
  Claude. A native Claude session refreshes its own token about hourly, so the
  login stays fresh and nothing waits on exit; measured on a real machine the
  authority file had been refreshed within the hour while the "deferred" row
  sat beside it. Read literally, the Codex sentence sent a Claude user to kill
  a healthy session. Claude's row now says the session refreshes the login
  itself, the way `quota` already did.
- **`doctor` says what actually differs between two builds.** The stale-service
  check compares build ids and the sentence printed only the version, so one
  version installed twice rendered "running 0.165.9 while this swapdex is
  0.165.9" - a sentence that contrasts two values and prints them identically,
  leaving nothing to act on. It now names a different build of that version.
  Two installs of one version is the exact shape that has cost this project
  days before.

## 0.165.9

- **Stop repeated usage requests after a lookup is limited.** A Claude usage
  HTTP 429 now records a shared retry deadline after one request. The picker,
  quota commands and proxy measurements honor that deadline, including across
  concurrent calls and process restarts. Previously, each caller could send
  four requests within about three seconds and immediately repeat the burst.
- **Back off when the server supplies no useful wait.** Usage lookups retain
  `Retry-After` response metadata. Positive delays and HTTP dates can extend
  the wait up to 24 hours; zero, missing or invalid values use a one-minute
  fallback that increases to 15 minutes after repeated rejections. Reads
  during that wait do not extend it, and a non-429 response resets the history.
- **Keep lookup failures separate from authentication and usage.** Deferred
  reads retain the last successful figures and their original age. Local
  coordination failures report that the usage lookup is unavailable instead
  of claiming the network or login failed. These reads do not renew a login,
  select another account or send a model request. Provider restrictions can
  still reject a later lookup; restarting is not a remedy for HTTP 429.

## 0.165.8

- **Keep supported open Claude sessions renewed.** Background renewal now
  coordinates with Claude Code 2.1.271–2.1.274 using the native refresh locks
  and rereads authentication under those locks. A running, verified native
  holder no longer causes renewal to be deferred indefinitely. Unknown native
  versions and ambiguous holders retain the conservative guard.
- **Keep a copied slot tied to its current authentication source.** When one
  live native store and a slot prove the same account, organization and refresh
  generation, Swapdex records that store as their credential authority before
  proxy startup is announced, including while native refresh locks are held,
  and rechecks it on scheduled sweeps. Startup and managed launches stop if
  source association is still blocked. Aliases of managed directories receive
  instructions to use the registered account, preserving the native Keychain
  service selected by its path. The
  binding survives process exit; proxy requests, quota reads and new managed
  launches continue using it. Native launches keep their session configuration
  while sharing authentication. Changed identities and independent logins are
  never joined automatically, and an invalid authority cannot fall back to an
  obsolete slot copy.
- **Recover a rejected bearer from the linked Claude login.** A proxy request
  rejected with HTTP 401 can renew its proven credential generation and retry
  once, including while the native conversation remains open. Independent
  native credentials and changed identities keep their existing guards.
- **Name the usage lookup that was limited.** The dashboard now says
  `usage lookup limited - retrying` for HTTP 429 from the usage API, replacing
  the ambiguous `endpoint busy` note. It keeps the last reading and its age;
  this status does not classify the login or the account's remaining quota.

## 0.165.7

- **Explain stale usage instead of silently keeping old figures.** When a
  Claude quota read fails, the dashboard now keeps the failure reason beside
  the last successful figures and their age. An expired slot held by a native
  Claude session explains that renewal is deferred to its owner. Long notes
  wrap below the gauges so narrower windows keep the cause and age visible.
  Mouse selection follows the resulting row heights. Quota reads
  remain read-only; the open dashboard picks up a verified usable native login
  on its next background refresh.
- **Stop counting unavailable accounts as usable capacity.** Missing, expired,
  warned and paused accounts no longer inflate the ready count, available
  headroom or next-reset forecast with old quota figures. Otherwise usable
  accounts whose quota is spent still contribute zero remaining headroom;
  accounts serving through extra usage retain their ready state.

- **Update CI Python setup to actions/setup-python 7 (#26).** Both continuous
  integration and the dependency review workflow use the maintained action,
  including its manifest-fetch retries and corrected warning annotations.
  Python 3.12 remains pinned; the removed `pip-install` input is not used.
- **Update platform-directory lookup to dirs 7 (#25).** Builds use the current
  directory helper while preserving the existing account and session store
  locations on Linux, WSL and macOS. The upstream Windows preference-directory
  change does not affect Swapdex, which uses only home and data directories.

## 0.165.6

- **Preserve selected-account routing when Codex jobs add configuration.**
  Stock Codex could discard a proxy override placed before `exec` when a job
  added its own `-c` option after the subcommand, sending the job through the
  launch home's login. The launcher now places its managed address in the
  same argument scope as the last caller configuration option, preserving
  caller options and the selected account route. Explicit provider overrides
  keep their requested route. This applies when a new native job starts.
- **Refresh usage details without reopening the dashboard.** The Usage and
  Quota panels previously fetched once and kept showing that snapshot, with
  navigation blocked during the read. They now refresh in the background every
  45 seconds, accept `r` for an immediate refresh, preserve the last reading
  and scroll position, and show refresh status. A disconnected quota reader
  no longer prevents future dashboard reads until restart.

## 0.165.5

- **Apply the selected Codex account to profile-based jobs.** Launches such as
  `codex exec -p worker` previously bypassed the managed proxy solely because
  they selected a profile, silently charging the launch home's login. All
  `-p`/`--profile` forms now receive the same built-in OpenAI routing as ordinary
  sessions. The profile, original arguments, credentials, and session home are
  preserved. Named custom providers and explicit command-line provider
  overrides retain their own routes. The fix applies to new launches;
  already-running direct jobs keep their original connection until they end.

## 0.165.4

- **Keep a disconnected client from terminating every proxy session.** The
  command-line SIGPIPE policy also applied to proxy processes, so a broken
  connection could kill the shared Claude/Codex proxy and trigger repeated
  service restarts. Proxy startup now ignores SIGPIPE before starting its
  workers, allowing the failed write to follow normal connection error handling.
  Ordinary command output piped to a short reader still ends quietly.

## 0.165.3

- **Keep a started response streaming past five minutes.** The locked ureq
  client inherited the response-header timeout during body reads, interrupting
  active Claude/Codex streams with `timeout: receive response`. Require ureq
  3.4.2 and verify that a body continues beyond the header deadline. Connection
  and response-header waits stay bounded; streaming bodies have no total timer.
- **Deliver available streaming responses immediately.** Claude and Codex SSE
  headers, small heartbeats and completion events no longer wait for an 8 KiB
  response buffer or upstream EOF. The HTTP/1 listener flushes each available
  fragment, preserves healthy connection reuse and closes a failed stream
  without reporting a successful HTTP completion. Response headers used only
  by the upstream connection are removed, and HEAD/bodyless responses do not
  drain an upstream body. Accepted model requests are not replayed.
- **Keep quota inspection read-only for credentials (#22).** `quota` and
  `quota --json` no longer renew expired Claude slot tokens, including slots
  backed by same-name saved profiles. They report expiry without an OAuth
  exchange, a credential write or a usage request with the expired token.
  Valid credentials and a verified current native login for the same account
  still support usage reads; explicit refresh and proxy renewal remain separate.

## 0.165.2

- **Use only the selected account's authentication for managed requests.**
  Claude and Codex forwarding now remove client `x-api-key` headers before
  adding the managed OAuth credential, including duplicate and mixed-case
  headers. A stale client key can no longer override the selected bearer,
  produce a misleading login rejection or sideline a healthy managed account.
  Explicit passthrough and native authentication exchanges preserve the
  client's original authentication headers.

## 0.165.1

- **Honor fractional usage thresholds.** `threshold 0.5%` now stores half a
  percent instead of 50%, retains precise display, and rejects repeated `%`
  suffixes. Saved and explicit proxy thresholds below 5% are honored instead
  of silently raised; invalid explicit fractions fail before a listener starts.
  The Roomiest strategy retains its existing 10 percentage point movement margin.
- **Keep allowed Claude accounts available when extra usage is disabled.** A
  rejected overage window no longer marks an allowed plan as exhausted or
  appears among exhausted plan windows. Real plan rejection still triggers
  failover; a bare throttle retains its bounded retry behavior.
- **Use the renewed credential for the first quota read.** Expired Claude slots
  renew before the final credential read, including slots with a same-name saved
  profile. The old token no longer earns a spurious rejection immediately after
  successful renewal. Native ownership, renewal failures and account replacement
  during the exchange remain explicit without sending an unsafe credential.
- **Preserve concurrent usage observations.** Per-tool cache locks serialize
  read/modify/write operations so endpoint reads and served-response notes no
  longer erase another account or independent reset/rejection fields. A usage
  reading that omits a reset retains the still-future reset learned from traffic;
  reading ages and successful-token recovery keep their existing meanings.
- **Preserve settings when the store lock is unavailable.** Prolonged contention
  and lock I/O failures now return exit 4 without writing unlocked settings.
  Rename and removal warn if their completed registry operation could not update
  rotation preferences, instead of silently losing that follow-up.
- **Keep Homebrew services launchable after an upgrade.** Service installation
  uses the stable formula `opt` executable only when it resolves to the current
  binary. Removing the previous Cellar version then leaves the installed service
  launchable; unrelated PATH entries and opt links are ignored.
- **Explain why automatic rotation has no candidate.** A paused account, missing
  usage reading or insufficient headroom no longer becomes evidence that every
  account refused or passed its threshold. Actual all-account refusals retain
  their distinct explanation, including when a configured fallback model is used.

## 0.165.0

- **Set up the native client a new user actually has.** Codex-only machines
  can now install their shim and complete onboarding without Claude installed.
  Claude and Codex are detected independently, each gets its own PATH check,
  and missing optional clients are skipped. With neither client installed, the
  command fails with an installation remedy. Onboarding offers available
  missing shims and can add Codex later without rewriting an existing Claude
  shim; cancellation and non-interactive input remain non-mutating for shims.
- **Keep a working installation when an upgrade fails.** The shell installer
  now requires a valid SHA-256 response and a working checksum tool, verifies
  the candidate's executable version before atomic replacement, cleans staged
  files, and rejects directory targets. Empty checksums, failed downloads and
  unusable binaries no longer report a successful install. Custom-directory
  PATH hints preserve literal spaces, quotes and dollar signs, and the piped
  environment-variable example now configures the installer shell.
- **Guide first-time Claude and Codex users through a complete managed launch.**
  The quickstart now covers native sign-in per slot, shim activation, launch
  defaults and next-request serving selection. Existing-login preservation,
  direct-session resumption, saved snapshots and network activity are stated
  explicitly. Setup no longer promises immediate switching for a session that
  has never used the proxy, Codex serving hints retain their tool selector, and
  rejected quota credentials are no longer labeled as conclusively expired.
- **Verify the published first-use journey on Linux and macOS.** A new binary
  verifier exercises fresh and already signed-in homes with Claude only,
  Codex only and both clients, including proxy autostart, the first request,
  next-turn payer changes, cross-tool isolation and unchanged native logins.
  Home aliases such as macOS `/var` and `/private/var` are compared by their
  resolved location, and every platform exercises an aliased home.
  It uses fake native sign-ins and a loopback provider; real login UI and
  billing-ledger verification remain outside these fixtures.

## 0.164.1

- **Retry bodyless requests when macOS reports a peer disconnect.** The same
  closed upstream connection can surface as `io: Peer disconnected` instead
  of a connection reset. GET/HEAD and other bodyless retries now recognize it;
  accepted model POSTs still return the transport failure without replay.
  The installed-binary verifier checks both POST suppression and GET recovery.
  This completes the audit below and supersedes the 0.164.0 prerelease candidate.

- **Preserve the latest explicit account choice during automatic failover.**
  A late failure from an older in-flight request can no longer overwrite a
  newer serving choice. Automatic routing updates are tied to the request's
  original choice generation.
- **Keep configured Codex failover within Codex accounts.** The preemptive
  rejected/spent-account path now reads the Codex registry and Codex token
  expiry, instead of selecting a Claude slot and failing before forwarding.
  Copies of one Codex login no longer count as different fallback accounts;
  distinct workspace members with complete identities remain independent.
- **Avoid replaying model requests after an ambiguous transport failure.**
  A reset, broken pipe or lost response after an accepted POST now surfaces the
  failure instead of resubmitting the body. Both retry layers apply the same
  rule; safe connection-setup retries and explicit rejected-login recovery
  remain available. The installed-binary verifier checks accepted POST counts
  through a local provider that resets its connection before responding.
- **Keep distinct Codex workspace members separate during renewal.** Complete
  login identities now include both the JWT subject and workspace ID in
  coordinated and manual renewal. One member's successful refresh no longer
  suppresses another member's independent login. Older opaque identities retain
  their existing conservative grouping, and copies of the same rotating token
  share exclusion even when one copy lacks a readable JWT subject.
  A replacement credential cannot inherit a previous generation's renewal
  success; coordinator generations cover the complete credential blob.
- **Do not substitute an old profile's usage for an unreadable Claude slot.**
  A same-name slot now supplies its own identity and credential, including when
  it is the selected launch account. Missing slot credentials report their
  read error instead of using a saved or default-home login from another account.
  An unrelated native login remains visible in its own usage row.
- **Keep quota reset times even before a usage reading arrives.** Reset-only
  traffic entries now survive cache reads until their windows actually expire.
- **Launch native CLIs correctly from any project directory.** Generated shims
  anchor relative PATH entries at installation and skip non-executable files.
  Stable package-manager symlinks remain intact so native upgrades still apply.
- **Keep rooted launcher setup and diagnostics inside their supplied home.**
  Shell profile reads/writes and installed-service checks now use resolved
  `Paths`, including direct library callers without a root environment override.
- **Keep `/swap NAME` focused on the serving account.** Both generated Claude
  and Codex instructions now use `serve`, matching the interactive chooser and
  preserving the launch home of new sessions.
- **Encode service executable paths for each supervisor.** Linux units handle
  spaces and literal percent specifiers; macOS plists encode XML metacharacters
  in executable/log paths. Service diagnostics decode the stored executable
  before checking whether it still exists.
- **Find an account's older conversations before limiting the resume menu.**
  Native session lookup applies account attribution before its result limit,
  so another account's newer conversations cannot hide matching sessions.
  Directory symlink cycles and aliases are scanned once while shared session
  roots remain supported.
- **Stop timed-out session index commands.** A slow `sessionwiki` lookup now
  terminates its child process group and reaps the direct child instead of
  leaving a detached thread and command running after the five-second timeout.

## 0.164.0

- **Preserve the latest explicit account choice during automatic failover.**
  A late failure from an older in-flight request can no longer overwrite a
  newer serving choice. Automatic routing updates are tied to the request's
  original choice generation.
- **Keep configured Codex failover within Codex accounts.** The preemptive
  rejected/spent-account path now reads the Codex registry and Codex token
  expiry, instead of selecting a Claude slot and failing before forwarding.
  Copies of one Codex login no longer count as different fallback accounts;
  distinct workspace members with complete identities remain independent.
- **Avoid replaying model requests after an ambiguous transport failure.**
  A reset, broken pipe or lost response after an accepted POST now surfaces the
  failure instead of resubmitting the body. Both retry layers apply the same
  rule; safe connection-setup retries and explicit rejected-login recovery
  remain available. The installed-binary verifier checks accepted POST counts
  through a local provider that resets its connection before responding.
- **Keep distinct Codex workspace members separate during renewal.** Complete
  login identities now include both the JWT subject and workspace ID in
  coordinated and manual renewal. One member's successful refresh no longer
  suppresses another member's independent login. Older opaque identities retain
  their existing conservative grouping, and copies of the same rotating token
  share exclusion even when one copy lacks a readable JWT subject.
  A replacement credential cannot inherit a previous generation's renewal
  success; coordinator generations cover the complete credential blob.
- **Do not substitute an old profile's usage for an unreadable Claude slot.**
  A same-name slot now supplies its own identity and credential, including when
  it is the selected launch account. Missing slot credentials report their
  read error instead of using a saved or default-home login from another account.
  An unrelated native login remains visible in its own usage row.
- **Keep quota reset times even before a usage reading arrives.** Reset-only
  traffic entries now survive cache reads until their windows actually expire.
- **Launch native CLIs correctly from any project directory.** Generated shims
  anchor relative PATH entries at installation and skip non-executable files.
  Stable package-manager symlinks remain intact so native upgrades still apply.
- **Keep rooted launcher setup and diagnostics inside their supplied home.**
  Shell profile reads/writes and installed-service checks now use resolved
  `Paths`, including direct library callers without a root environment override.
- **Keep `/swap NAME` focused on the serving account.** Both generated Claude
  and Codex instructions now use `serve`, matching the interactive chooser and
  preserving the launch home of new sessions.
- **Encode service executable paths for each supervisor.** Linux units handle
  spaces and literal percent specifiers; macOS plists encode XML metacharacters
  in executable/log paths. Service diagnostics decode the stored executable
  before checking whether it still exists.
- **Find an account's older conversations before limiting the resume menu.**
  Native session lookup applies account attribution before its result limit,
  so another account's newer conversations cannot hide matching sessions.
  Directory symlink cycles and aliases are scanned once while shared session
  roots remain supported.
- **Stop timed-out session index commands.** A slow `sessionwiki` lookup now
  terminates its child process group and reaps the direct child instead of
  leaving a detached thread and command running after the five-second timeout.

## 0.163.0

- **Keep Claude re-login snapshots within the selected account.** Captures
  from a slot now read its own identity metadata together with its credential.
  Custom `CLAUDE_CONFIG_DIR` logins use that directory's identity file, including
  an explicitly selected default config directory. An unavailable slot Keychain
  item cannot substitute the default login or a stale credential file.
- **Keep managed Claude login and launch in their own secure-storage slot.**
  An inherited `CLAUDE_SECURESTORAGE_CONFIG_DIR` could redirect a slot's child
  process to another account's Keychain item. Managed children now clear that
  override while ordinary live callers retain their explicit configuration.
  Named-slot launches reach the native tool directly, so a new slot can sign
  in even when the managed proxy is unavailable. If only the wrapper remains
  installed, the launch reports the missing native tool instead of re-entering
  that wrapper; existing account selections stay unchanged.
- **Keep rooted Claude operations away from the machine Keychain.** Library
  callers using a sandbox root now keep capture, apply and interrupted-apply
  recovery file-only, even without a `SWAPDEX_ROOT` environment variable.
- **Stop managed Claude and Codex launches when the proxy cannot start.**
  A failed startup previously executed the native client with its own login,
  which could charge a different account from the selected payer. Launchers
  now require a successful startup and a valid local port. Known unmanaged
  and explicit passthrough states retain direct access; invalid or unreadable
  selection state cannot authorize that fallback.
- **Keep Claude prompt text on the selected account.** Words such as `login`
  in a print prompt or option value no longer disable proxy routing. The
  launcher recognizes actual `auth login`, `auth logout`, `auth status` and
  `setup-token` commands separately from conversation text. Optional debug
  filters and multiple MCP config values cannot authorize an auth bypass.
- **Release account-operation locks when the operation ends.** A child process
  could briefly retain an inherited lock descriptor after a completed switch,
  making the next selection fail as busy. Store, credential and registry guards
  now explicitly release their lock while still excluding concurrent writers.
- **Verify routing with the installed executable.** The optional
  `scripts/verify-installed-account-routing.py` check exercises generated
  launchers, direct named runs and Claude/Codex A-to-B-to-A payer changes over
  a persistent connection, using synthetic accounts and local servers. It
  resolves macOS temporary-directory aliases before checking account homes.

## 0.162.0

- **Restore Codex session search and resume after account switching.** The
  launcher now keeps Codex's built-in `openai` provider and routes it through
  `openai_base_url`. Account names no longer become persistent provider IDs
  that hide earlier conversations. `resume`, `fork` and new turns use the same
  route; login/logout and explicit provider/profile/remote choices retain their
  own configuration.
- **Repair legacy Swapdex session providers without replacing conversations.**
  `repair-codex-sessions` also runs automatically from the Codex shim. It keeps
  a private recovery journal, patches only the old provider metadata in place,
  and updates compatible existing search indexes across known Codex homes.
  Conversation bytes, IDs and paginated history remain intact. Busy sessions
  are deferred; unsupported compressed files and repair failures are reported.
  `--dry-run` previews the repair without writes.
- **Use Codex's HTTP fallback immediately.** The local proxy answers Responses
  WebSocket probes with HTTP 426 before selecting an account or contacting the
  upstream, allowing the built-in provider to use the existing HTTP transport.
- **Parse Codex commands separately from prompt text.** A prompt such as
  `codex exec login` no longer disables proxy routing. Option values, explicit
  backends and the `--` separator retain their intended meaning. The paying
  account remains available through `swapdex serve --tool codex --quiet`. If the
  proxy cannot start, the launcher now announces its existing direct-login
  fallback.

## 0.161.0

- **Use the selected account's current native login when its saved slot is
  stale.** Health, quota and proxy requests now resolve a usable access token
  from an actual running Claude or Codex process after verifying its stable
  account identity. A valid native login no longer appears expired merely
  because a saved copy is older. Native refresh tokens are never copied or
  exchanged by this resolver; ambiguous or mismatched sources remain excluded.
- **Distinguish native renewal ownership from a blocked renewal.** Verified
  usable native logins no longer display `renewal deferred`. JSON listings expose
  their renewal owner, and manual/background output does not claim an OAuth
  exchange when the native app manages renewal. Actual expiry and recorded
  rejection remain visible. An inaccessible Claude Keychain is reported as
  unavailable instead of being inferred to be an expired login.
- **Concurrent renewals share a result.** Participating Swapdex callers now
  serialize through an OS file lock held across credential reads, exchange and
  persistence. Followers wait for the result, and generation checks prevent a
  late success or rejection from overwriting a replacement login. Cached success
  is bound to the operation's input and persisted output generations.
  Cross-process freshness uses the coordinator's clock, so an older timestamp
  captured by a waiting request or scheduled sweep cannot hide a completed renewal.
- **An unavailable selected login does not silently use the client's other
  account.** Managed proxy requests now return an actionable error when no
  selected credential can serve them. Explicit passthrough and configured
  account failover retain their existing controls.
- **Recover the same selected account before failover on HTTP 401.** The proxy
  rereads a native-owned access snapshot or waits for coordinated managed renewal,
  and retries only with a changed usable bearer. Recovery is bounded per account
  and request, before any response body is streamed.
- **Manual renewal keeps provider identities separate.** A Claude account ID
  can no longer suppress a Codex renewal with the same text, and unrelated
  Claude metadata in a Codex directory does not determine its renewal identity.
- **Read macOS native login paths containing spaces correctly.** Native process
  discovery uses NUL-delimited kernel data and distinguishes Claude's default
  identity/Keychain locations from custom config directories.
- **Use one authoritative Claude credential source on macOS.** The slot's exact
  Keychain item now supplies its bearer, expiry, plan and renewal writeback.
  A leftover file cannot override it or substitute for a locked/missing item.
  Linux and isolated test roots retain file-backed credentials.
- **Account labels describe the slot whose health is displayed.** A same-name
  saved profile could supply another account's email while `ls` displayed the
  slot's health. Listings now prefer the slot identity and include conflicting
  profile/slot identities in JSON warnings, without changing account selection.
- Expand the [source comparison](docs/research/2026-09-15-codex-switcher-survey.md)
  with a reproducible index of 227 discovered Codex switching/proxy candidates,
  pinned implementation references, operational reports, and the limits of
  file-based switching for existing sessions.

## 0.160.0

- **An early curl failure cannot terminate the picker or renewal command.**
  Writing a request to curl after it had closed stdin could deliver SIGPIPE
  to swapdex, silently ending the process. Internal config writes now return
  a transport error and reap the child; normal stdout pipelines still end
  quietly when their reader closes. Credentials remain on stdin, off argv.
- Update the proxy's rustls dependency from 0.23.42 to 0.23.45 to address
  [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285), which
  allowed TLS 1.3 handshake messages across encryption-level boundaries.
- Update the terminal UI's lru dependency from 0.18.1 to 0.18.2 to address
  [RUSTSEC-2026-0253](https://rustsec.org/advisories/RUSTSEC-2026-0253), a
  potential use-after-free when a stored key's destructor panics during removal.

- **Failed manual renewals return a failing exit status.** `swapdex refresh
  [name]` previously printed an OAuth rejection, transport error or safety
  deferral but exited successfully, so scripts could treat an account that had
  not renewed as ready. It now returns exit code 4 when any requested renewal
  fails or is deferred, while still attempting the remaining Claude and Codex
  accounts. Successful renewals, already-current accounts and an empty sweep
  return 0; `--keep-alive` retains its separate scheduled-deferral behavior.
- **An empty or unreadable login is not already current.** Manual refresh now
  checks whether a slot holds a login before checking token expiry. Registered
  slots with missing or malformed credentials report the sign-in remedy and
  exit 4 without sending an OAuth request or rewriting credential files.
- Release guidance now includes publishing the Homebrew formula and checking
  its downloaded archives, so a successful GitHub/npm release does not leave
  Homebrew users on an older version.

## 0.159.0

- **Codex renewal deferrals stay visible before access expires.** When a local
  session holds an account within the keep-alive window, the list and picker
  report that renewal is deferred and refresh validity is unverified. The
  keep-alive command and proxy report deferred accounts separately from failures
  instead of claiming every account has time left. Multiple due slots holding
  the same live account are all deferred without consuming a refresh claim.
  The existing refresh guard and renewal schedule are unchanged.

## 0.158.0

- **The picker keeps each account's tool when acting on it.** Claude and Codex
  entries with the same name keep separate login state, account selection and
  usage readings. Selecting or signing into one no longer infers the other tool
  from a saved profile with that name. Recent conversations remain visible even
  when another tool has more recent activity, and stale snapshots no longer
  override a live slot's identity or health.
- **An open picker explains when an update requires reopening it.** If an
  installer removes its executable, account switches and diagnostic panels show
  a restart instruction instead of an unexplained OS error. The failed action
  leaves the selected account unchanged.

## 0.157.0

- **Refresh protects another running copy of the same account.** Claude and
  Codex refresh paths compare provider-qualified account identities across
  running config directories, including explicit refresh and keep-alive sweeps.
- **`serve --off` persists across proxy restarts.** Explicit passthrough takes
  precedence over account pins and preserves the client's authentication and
  account identity. A later `use`, `restore`, or named `serve` selects managed
  serving again. Usage follows the latest transition and leaves passthrough
  usage unattributed.
- **Codex login failures stay visible.** Human and JSON account listings check
  Codex access-token expiry and remember a definitive refresh rejection until
  the relevant credential changes. Re-login replaces stale rejection evidence
  without treating network errors as revoked credentials.
- **The open account picker follows external changes.** Pause/resume and
  account selection changes made by another command refresh on the main screen.
- **Dependency auto-merge validates the tested change.** The privileged gate
  verifies the current CI attempt, Dependabot author, exact PR head, complete
  file list, and immutable Cargo manifest/lockfile contents before a pinned merge.

- **`doctor` reports an account registry it cannot read.** Every slot check
  lived inside one `if let Ok(..)`, so a damaged `slots.json` skipped the
  `slots`, `default` and `slot:*` rows entirely and the report came out SHORTER
  and clean -- "everything looks healthy", exit 0 -- while `ls` printed a
  paragraph saying the registry was damaged and accounts were missing from its
  listing. An absent check is not a passed one.
- **`doctor` reports a default pointer that names no account.** `serving_dir()`
  refuses to answer with a directory the registry does not hold; `default_dir()`
  returns whatever the file says. Doctor failed to resolve the name, printed
  `(unknown)`, and still recorded the row as ok -- while the shim exports that
  directory to `CLAUDE_CONFIG_DIR` unchecked, so a plain `claude` starts where
  no account lives and asks to log in again.
- **Per-slot login health is checked for every tool.** That walk called Claude's
  reader, so a Codex slot that had never been signed in produced no row at all,
  and no row reads as a passing one. Slots are the shape `run` and `migrate`
  steer people into, so this was the common machine.
- **Seven surfaces read one of the two account registries.** An account can be
  a slot, a saved snapshot, or both. The post-switch menu lost a slot-only
  account's "new conversation" action; the full-screen picker omitted Gemini and
  Antigravity entirely; `import` built an empty slot over a local copy that
  should have won; `login` and `setup` let a fresh sign-in take a name another
  slot holds; `onboard` and `setup` called a machine with accounts empty.
- **`serve` refuses a tool the proxy cannot carry.** There is no Gemini or
  Antigravity relay -- `proxy` and `service install` both say so by name. `serve`
  did not ask: it wrote a serving pointer for a relay that does not exist, said
  "now <name>", and sent the reader to a `swapdex proxy` that then refuses to
  start. The line printed after a switch offered that same proxy, and without a
  `--tool` the command it named starts Claude's.
- **Advice that names `run` names the tool.** `run` defaults to Claude, so
  `swapdex run <name>` aimed at a Codex account launches Claude. The first-switch
  tip, both renewal-failure remedies, `pause`'s closing note and `import`'s
  sign-in line all said it bare. `RefreshError::remedy` and
  `TokenUnavailable::remedy` could not even express the tool -- it was not in
  their signatures -- and the path that reaches them is the one this project
  exists for: Codex answers a retired refresh token with 400/401/403, so
  somebody whose account was silently logged out was told to launch the wrong
  tool. `swapdex shim` installs the Claude and Codex shims only, so promising a
  Gemini one was a promise nothing keeps.
- **A pointer naming an account is not that account being signed in.** Three
  screens read "who does the pointer name" as "who is logged in" and none asked
  whether the slot holds a credential, so a registered Codex slot with an EMPTY
  directory was reported as signed in: `status` called its login unreadable,
  `status --json` said `logged_in: true`, and `doctor` said both that and "no
  login yet" two rows apart -- while `serve` refused the same account for having
  no login. The states are three, not two: signed in with a readable email,
  signed in but the email cannot be read, and not signed in at all.
- **`status --short` stops naming an account that has no login.** Its own
  contract says "None when nothing is logged in", and a prompt naming the
  account swapdex is not serving is worse than no line at all. On a machine
  where nothing was signed in anywhere it read `codex:cxwork`.
- **`ls` stops saying an account with no login pays.** `serve` refuses to put one
  in the payer's seat and says what follows: "it cannot pay for turns -- your own
  account would, while every screen named '<name>'". `ls` was one of those
  screens, marking the row from the pointer alone, so a glance and a script both
  read an account as footing the bill while the proxy forwarded the reader's own
  credential.
- **A Gemini slot's recorded email is read instead of called unreadable.**
  `google_accounts.json` in that directory records the current address; only its
  `active` field is used, because naming an address from its `old` list is a
  worse answer than none.
- **`doctor` reports a settings file that will not parse.** A damaged
  `settings.json` silently un-paused every paused account, and the proxy reads
  the same file -- so billing went back to an account the user had excluded,
  with nothing on screen about it.
- **Credential permissions are checked where the credentials live.** The walk
  looked at the bare paths only, so on a machine set up with `run` or `migrate`
  -- the shape this tool steers people into -- it checked nothing and reported a
  clean bill.
- **`restore` is guarded the way `use` is, for Claude as well as Codex.** A
  snapshot whose refresh token a live slot has already rotated away is a logout
  waiting to happen, and the check ran for one tool.
- **`export` writes the accounts the listing shows.** It read the slot registry
  alone, so a snapshot-only account was missing from its own backup.
- **Reference docs match the binary.** Fourteen commands, three environment
  variables and two picker keys were missing from `docs/COMMANDS.md`, which
  claims to list them all, and three stale claims were corrected.

- **`/status` names the account Codex is running as.** The shim put the payer
  in the provider's `name`, and Codex renders the provider's ID -- so
  `Model provider:` read `swapdex` and the account appeared nowhere Codex
  shows. Verified against v0.154.0 both ways: a run given the id
  `swapdex-youdie` and the name `ignored-name` printed
  `provider: swapdex-youdie`. The payer goes in the id now.

  The test that should have caught this asserted the `name=` argument swapdex
  WRITES rather than anything Codex SHOWS, so it passed for releases while the
  feature was dead. It reads the id now.
- **`swapdex slash --help` names the command it installs.** It said `/sx`; the
  installer writes `~/.claude/commands/swap.md`, which Claude Code exposes as
  `/swap`. The installer's own output, its closing hint, the Codex skill path
  and the tests all said `/swap` -- four places agreed and the one line telling
  somebody what to type did not. A test pins them together now, and the help
  also mentions Codex, which it never did although the installer has always
  written a skill there too.

## 0.156.0

Two accounts of what is active disagreed on a real machine for six days, and
the disagreement cost a scheduled job 42 hours before anything said a word.

- **`ls` marks the account swapdex is actually pointing the tool at.** The
  per-tool mark was read from the tool's own config dir, which the slot model
  deliberately never writes -- a switch repoints a pointer and leaves that dir
  alone. So on a machine whose dir was left behind by an earlier copy-model
  switch, `ls` marked the abandoned account active while `serve`, the proxy and
  the serving pointer all named a different one; the same listing printed
  `<- pays` next to one account and the active mark next to another. The mark
  now follows the pointer, and the login left behind gets a line of its own,
  because it is still the one a plain `claude` or `codex` launches on when the
  shim is not in the way. `ls --json` and the MCP account list read that same
  answer, so a machine whose accounts live only as slots stops reporting every
  row as active nowhere -- until now nothing reading the JSON could name the
  account that pays.
- **`status` answers the question it advertises.** It is documented as the
  active account per tool and read the tool's own config dir, so on a machine
  whose accounts live only as slots it printed `not logged in` for every tool
  while `ls` starred an account and `serve` was serving it, and on an older
  machine it named an account abandoned there weeks ago. Both `status --short`
  and `serve --quiet` ship as statusline commands and they disagreed, which put
  the contradiction in people's prompts. All three forms -- the screen, `--short`
  and `--json` -- now follow the pointer, and the screen names the login left in
  the tool's own dir when that is somebody else, since it is what an unshimmed
  launch still uses.
- **The MCP server stops contradicting itself.** `list_accounts` reported which
  tools an account was active for while `whoami`, one call away in the same
  process and the same store, answered `not logged in` for every tool on a
  slots-only machine. An agent that asked what accounts existed and then who
  was signed in got a list and a denial. `whoami` reads the pointer now, and
  still reports the live login where no pointer exists.
- **`doctor` stops contradicting itself four rows apart.** It reported
  `claude-code ok - not logged in` and then `default ok - plain claude ->
  'work'` in the same screen, whose entire job is to say whether a setup is
  sound. The per-tool row follows the pointer, and names a login abandoned in
  the tool's own dir when there is one.
- **Keeping an account out of the proxy's rotation no longer needs the
  picker.** The setting existed and the proxy has honoured it all along; the
  only way to SET it was a keystroke inside the full-screen screen. A headless
  box, a scripted setup, and anyone who does not open that screen could not say
  "never rotate into this one" -- and could not see that it had been said.
  `swapdex pause <name>` and `swapdex resume <name>` say it, `ls` marks the row
  `(rotation paused)`, and `ls --json` carries `"paused"` so the caller that can
  set it can also read it back. Pausing does not touch `use` or `serve`: it is
  about what the proxy reaches for on its own, not what a person can ask for by
  name -- which is why the row names what is paused, since it can also be the
  account currently paying.
- **A renewed login no longer inherits the retired token's deadline.** A
  rotation mints a new refresh token and retires the old one, and the recorded
  `refreshTokenExpiresAt` described the old one. It was never rewritten, so
  every renewal left the account one day nearer a sign-in swapdex would demand
  while it held a token the server had just issued -- and `refresh_slot` and
  the keep-alive sweep both read that moment to decide whether renewing was
  worth trying. The new lifetime is recorded when the server states it; when it
  does not, the stale one is dropped rather than applied to a different token,
  so the server is the party that says no.
- **The README says how the renewals get switched on.** Nothing anywhere did.
  The timer lives in the proxy, so an install without the service has no timer
  at all -- and the code comment assumed a cron nobody was asked to write. A
  section now names `swapdex service install --tool <tool>` as the thing that
  turns this on, with the manual sweep for people who would rather not run a
  service.
- **The automatic sweep covers Codex.** It returned early for Codex on the
  grounds that Codex "exposes no expiry swapdex can read". That stopped being
  true when `wants_keep_alive_codex` was written to read exactly that expiry
  out of the slot's own `auth.json`, and `refresh --keep-alive` has swept Codex
  by that route since. So the machinery was there, the manual command used it,
  and the timer went on skipping the one tool whose slots die on a schedule ten
  days after their last run.
- **`--json` is never silently answered in another format.** `ls --json
  --names` printed bare names and exited 0; `status --json --short` printed the
  compact line and exited 0. A script that asked for JSON and got a word per
  line had no way to tell it had been overruled. The flags conflict now.
- **A slot's account is identified with its provider.** A Claude `accountUuid`
  and a ChatGPT `account_id` come from different namespaces and one person's
  email can hold both, so the renewal claim keys on `claude:` / `codex:` rather
  than the bare id -- the correction KarpelesLab/teamclaude made in its own
  pool (#349).
- **The one-renewal-per-account rule lives where the token is spent.** It was
  added to the `refresh` command's own loop, and four other paths reach
  `refresh_slot` by another road -- the keep-alive sweep, two proxy sweeps and
  the row build in `quota`. The gate in refresh.rs already records why that
  fails: "a rule enforced at one caller is a rule the next caller does not know
  exists". The claim is keyed by the ACCOUNT now rather than the directory, so
  every path that spends the token is covered by the same line. A slot whose
  identity cannot be read falls back to its path: two unknowns are not one
  account.
- **`swapdex refresh` renews an account once, not once per directory.** This
  command's own remedy for a concurrent renewal says it: "spending its refresh
  token twice is what logs an account out". The guard was per DIRECTORY. Two
  slots holding one login are the same double-spend, so the loop renewed the
  first, the server retired the token both were carrying, and the second spent
  the retired one -- refused, and reported as an account idle too long, seconds
  after its own account had been renewed. `doctor` already reports slots that
  share a login, so this was reachable on a machine swapdex itself described.
- **`share-history` shares the store the Codex resume picker reads.** Codex
  keeps its conversation list in a paginated thread history beside the rollout
  files. Sharing `sessions/` shared the transcripts and not the list, so a
  switched account had every conversation on disk and an empty picker, and a
  slot that had never run Codex had no store at all -- while the command
  reported success. `thread_history_1.sqlite` and `session_index.jsonl` are
  shared now, and a slot holding its own store is reported and left alone
  rather than linked over: that store holds conversations the shared one may
  not, and replacing it is the harm this command exists to undo.
- **`doctor`'s default row says which tool it is about.** One `match`: the arm
  that finds a default says ``plain `claude` -> 'work'``, the arm that does not
  said "no default account set" with no tool in it. On a machine with a Codex
  default and no Claude one, `doctor` therefore denied having a default two
  rows below reporting one.
- **`quota` marks the account that is actually paying.** Whether a row was
  active came from comparing each slot against the login in the tool's own
  config dir, so on a slots-only machine every row was inactive -- including
  the one paying for every turn. Worse than the missing marker: a rejected
  token was then explained as a dead snapshot, curable with `swapdex use
  <name>`, which for a slot moves a pointer and refreshes nothing.
- **A saved login whose refresh token was retired elsewhere is refused, not
  restored.** These tokens are single-use: the server retires the outgoing one
  the moment a holder renews. Two holders of one account that differ in the
  refresh token are therefore not two copies of a login -- one is dead. The
  staleness check could not see this: it asks how long ago a snapshot was
  written and calls thirty days old, while a rotation can retire a token
  minutes after it is saved. `use` now compares the snapshot against the live
  slots for the same account and refuses when a rotation has passed it by,
  naming what happened rather than handing the tool credentials it cannot
  renew.
- **`serve --quiet` says what it prints.** The help promised just a name; it has
  emitted the login and the remaining windows since 0.84.0, which is what the
  shim labels its provider with.
- The README now says not to copy a credential out of the store for another
  program to use, and why the resulting failure arrives days later.

## 0.155.0

A machine that could not add a second Claude account, however many times it was
tried, and the four smaller things found while working out why.

- **The delete was narrow and the check was wide.** `keychain_delete` targets the
  ENV-DERIVED Keychain item only - "never a discovered one", because removing
  another `CLAUDE_CONFIG_DIR` profile's login while adding an account would be a
  disaster. But the check that the sign-out took called `present`, which reads
  through `pick_service`, and that falls back to a lone discovered item when the
  derived one is gone. Right after the delete the derived item IS gone, so the
  leftover answered instead and the sign-out reported failure. On a machine with
  exactly one other item - what `doctor` calls "1 other Claude item(s)" - adding
  a second account was impossible, and no amount of retrying could change it.
  The check now asks about the item the delete targeted.
- **A rollback could restore another account's token.** The same asymmetry sat in
  `apply`: the journal records `kc_service: effective_computed_service()` and the
  rollback calls `keychain_write`, which targets that item - while the PRIOR
  value was read through the fallback. So a failed apply could write ANOTHER
  ACCOUNT'S token into this environment's item. The `None` arm beside it already
  names the hazard: "a token/identity mismatch a later `use` would silently
  apply." Prior now reads the item it will be written back to.
- **The remedy blamed the browser for a problem the browser cannot fix.** That
  guard fails two independent ways - the account still resolving, or a credential
  still readable - and printed the same "sign out at claude.ai first" for both.
  For the second there is nothing signed in to sign out of. Each cause gets its
  own remedy now, and the dead end returns 8, the documented code for a login
  that did not complete, instead of 0.
- **Removing the last slot took every session with it, in silence.** The proxy
  refuses a turn it has no slot for, and sessions are pinned to its address, so
  the moment the last one goes they all fail with "no account slots yet". `rm`
  reported only that the login was untouched. Both facts were already at hand:
  the registry knows what remains, the marker knows the proxy is up.
- **It said a login had lapsed; it only knew the copy was old.** `stale_hint`
  asserted "a login that has already lapsed" beside a Codex login that was
  answering the server perfectly well. What swapdex knows is that the saved copy
  is older than STALE_DAYS - `status` hedges on the same account, and
  `profile_detail`'s own note says the refresh token "may have rotated".

Only macOS has a Keychain, so no runnable test reaches those paths on Linux CI:
the decisions are pinned where they are made, and the wiring in
`tests/agreement.rs`, which this repository already uses for exactly this.

## 0.154.0

Six defects, every one of them found by using the tool on a real machine
rather than by reading the code.

- **Told it was removed, then told it exists.** A name can be a registered
  slot AND a saved profile at once. `rm` unregisters the slot, deliberately
  leaves the profile - "a profile of the same name is a separate thing" - and
  prints a plain success. The name is still in `ls` afterwards, so the removal
  reads as failed, and the next `add` refuses with "already has a claude-code
  login". Two runs were always needed and nothing said so. It now names the
  half that is still there and the command that removes it. It still removes
  only what it removed before.
- **The dashboard's "add an account" offered the account you are leaving.**
  Pressing `a` leaves the dashboard and asks for a name, and the only identity
  to hand there is the CURRENT login - the one the new account is meant to sit
  beside. It suggested that name, which on a real machine was already saved,
  so pressing Enter answered "'bureau' already exists - replace it?" instead
  of adding anything, every time, because the suggestion never changed. It
  asks for a name with an example now, and says "nothing added" rather than
  returning in silence.
- **Saving the account you already have, under a second name, said nothing.**
  `add --update` refuses to REPOINT a name at a different account because
  "that changes what the name means", and `setup` already prints "already
  saved as '<name>'" - so the reverse, a second NAME on the same account, was
  one caller short of the rule. A machine ended up with two profiles whose
  credentials were byte-identical, listed as two accounts to switch between
  when there was one. Saving it twice is still allowed; it is no longer
  silent.
- **The dashboard's name box opened empty.** The CLI's equivalent prompt
  offers a name built from the live login and takes Enter as acceptance; the
  box offered nothing, and its own note already records what that does -
  "people pressed Enter to get out of it and reported that nothing happened".
  One function answers that question for both now.
- **The 5h reset was thrown away on arrival.**
  `anthropic-ratelimit-unified-<window>-reset` rides on every served response,
  and the reader folded every one of them into a single minimum - the soonest
  - keeping no record of WHICH window each described. Codex's reader has kept
  a reset per window all along and its bar shows them. So on an account whose
  usage endpoint reports no window of its own, the 5h gauge had no reset time
  on it while the response that had just come back carried one. Each window
  keeps its own reset now, and the serving path merges it onto what is
  remembered - never replacing a reading, and not rewriting the file to store
  what it already says.
- **`doctor` called a five-day-old proxy healthy.** An upgrade replaces the
  binary and leaves the running proxy alone; `install_verdict` says as much
  about a hand-started one - "which is also why it never picked up an upgrade"
  - and nothing checked. On a real machine the Codex proxy ran five days on
  the build from before the fix for the symptom being reported, while `doctor`
  printed "installed and running". The build id is written beside the pid and
  read back on every check, so only the comparison was missing.

## 0.153.0

- **The Codex status bar keeps its number.** The proxy runs a timer so a quiet
  stretch does not freeze what is on screen - its own note says measurement used
  to ride along with traffic and "the status bar showed a reading fifteen minutes
  old and looked broken". That timer started only when `should_measure` said yes,
  which is false for Codex, so on Codex nothing refreshed the bar at all and the
  number moved only when a served response happened to carry the rate-limit
  headers. `should_measure` answers a different question - whether a REQUEST
  should stop to measure - and Codex answers no there for a good reason; that no
  was doing double duty. Codex is now read every five minutes: `bar_age` calls a
  reading old after twice its interval with a ten-minute floor, so five minutes
  never trips it, and it is the interval `measure_after` already uses for an
  account with half its quota left. `swapdex quota` also writes down what it
  read - it had been recording refusals and discarding successful readings, so a
  machine with no Codex proxy never got a number into the cache at all.
- **`migrate` decides by account, and covers Codex.** It counted only Claude
  profiles, though this repository states the same rotation-logout hazard for
  Codex; and it asked whether a slot shared the profile's NAME, which is the
  wrong question even for Claude. A profile whose ACCOUNT already lives in a slot
  under another name is already safe. On a real machine, profile `codex` holds
  the account in slot `codex-main`: name-based logic called that unmigrated and
  told the user to create a slot named `codex`, which is unnecessary and also
  impossible, since that name reads as a tool's own home and is refused.
  Profiles are classified by account now - already slotted, a saved copy of a
  slot under another name, needs a slot, or unreadable - and `migrate --tool`
  scopes it. Onboarding reads the same classifier instead of its own copy. A
  migrated slot still gets no credential; it gets the account id it was made
  for, so a second run does not offer to create it again, and a real login always
  outranks that marker.
- **The README leads with the promise, the demo and the install.** Installing was
  three sections down, behind the argument for the tool. The recordings are vhs
  tapes now (`docs/tapes/`), regenerable and recorded against a throwaway store
  whose every account and address is invented, and the dashboard - which the page
  mentioned three times without ever showing - has a section and the recording
  that had been sitting unreferenced in the repository.

## 0.152.0

Seven defects of one shape: a rule wired at some of its call sites. Every one of
them left Codex holding the half that was never wired, and in five cases this
repository had already written the lesson down in a comment beside the path that
did get it.

- **The release page says what changed.** Every version carried the same fixed
  install blurb while CHANGELOG.md held the actual notes, so a reader on GitHub
  could not tell one release from the next. The workflow now publishes the
  version's CHANGELOG section, and refuses to create a release when that section
  is missing rather than publishing a blank page. A test asserts the section
  exists for the version Cargo declares, so a tag cannot ship without it.
- **A saved copy is no longer reported as the account it is a copy of.** On a
  real machine `quota` printed `codex-main ... 7d 100% left` and, directly under
  it, `codex   token rejected` - the same login, one live and one a 42-day-old
  copy in the store. The deadline was read from the slot DIRECTORY, and a
  snapshot has none, so the one source that goes stale by design was the one
  source that could not be seen to have expired. It now reads the deadline from
  the credential, which both sources hand over, and a copy whose account is
  signed in here under another name says so instead of condemning it. The remedy
  changed too: a copy is not renewed by `swapdex run`, which would build an empty
  slot and ask for a fresh sign-in.
- **`quota --json` carries the Codex accounts its own advice points at.** A Codex
  row with no windows says "`swapdex quota --json` to inspect" and
  `Fetch::Unexpected` is documented "kept whole so `--json` can show what came
  back" - but the JSON branch returned before Codex was read at all, so a
  Codex-only machine reported `"accounts": []` and nothing else.
- **Switching into an ancient login says so, for every tool.** `ls` marks a
  snapshot older than 30 days "stale" for all four tools; the switch itself
  warned about Claude alone, so `use` installed a Codex login whose refresh token
  may be long revoked and printed only "switched". One reader now answers "when
  was this snapshot last refreshed" for all four, so the marker and the note
  cannot drift apart again.
- **The unattended sweep keeps Codex accounts alive too.** `swapdex refresh
  <name>` learned to renew Codex in 0.151.0; `refresh --keep-alive`, the half
  meant to run unattended, did not - and reported "no Claude accounts to keep
  alive" on a machine whose Codex account was days dead. A Codex token lives ten
  days and only a Codex RUN renews it, which makes an idle Codex account the case
  the sweep exists for. It renews inside two days of the deadline rather than on
  every pass: each renewal rotates the refresh token, and rotating one more often
  than needed is the risk this project exists to avoid.
- **The proxy renews a lapsed Codex login before serving a turn, and steps aside
  when it cannot.** `has_usable_login` states the consequence of getting this
  wrong - "asking only 'is a login there' sent turns to a slot whose token had
  expired days earlier and reported the 401 that came back as a rejected account"
  - and that lesson had reached the rotation candidates but not the account
  actually serving. The two blocks above it that renew and step aside read
  Claude's credential, so on a Codex slot both were inert. Measured through the
  proxy: a token that expired in 2001 went upstream on every turn and that
  account was recorded as having paid for it.
- **A Codex proxy with nothing readable refuses to start.** The refusal exists
  because "a proxy that can read nothing still binds the port, still answers, and
  forwards the CLIENT's own login on every turn - so it looks like it is working
  while doing nothing it exists to do", a state that once cost a full day. It
  read Claude's credential, so it was skipped for Codex entirely.
- **Onboarding counts the accounts this machine actually has.** `Slots::open` is
  an alias for Claude's registry, so a Codex-only machine finished the guided
  setup with "No accounts yet. Log into Claude" while its Codex account was
  registered and working. An empty machine is now told about both tools, since
  either can be the only one someone uses.

## 0.151.0

- **An upstream that never answers no longer hangs the client.** The relay
  client was built with no timeouts at all, and every retry in that path fires
  on an ERROR - which a server that accepts the connection and then says nothing
  never produces. Measured against a listener that does exactly that: 120
  seconds, zero bytes to the client, and not one line in the proxy's log,
  because the request never reached the point where it would be logged. That is
  the ordinary shape of a black-holing network - a captive portal, a firewall
  that DROPs instead of REJECTs, a half-open VPN. Resolving, connecting and
  waiting for the response HEADERS are bounded now; the body deliberately is
  not, because responses stream and cutting one in half is the failure this
  proxy exists to avoid. The same case now answers 502 in twelve seconds and
  says why. A response timeout is also terminal rather than retried: retrying
  one multiplied it sixteen times over.
- **The proxy refuses a tool it has no relay for.** `--tool gemini` was accepted
  and fell through to the Anthropic branch, so `swapdex proxy --tool gemini`
  announced itself as "swapdex claude proxy" and told you to point CLAUDE at it -
  and `service install --tool gemini` put that under the supervisor on Gemini's
  port, restarted forever by KeepAlive.
- **A Codex login can be renewed.** Renewal has existed since July and every
  line of it was Anthropic's, so on a Codex slot it found no credential and did
  nothing, silently. A Codex access token expires exactly ten days after its
  last renewal and Codex renews only when Codex RUNS: four of eight slots across
  two machines were already dead, including the one paying for Codex on one of
  them. `swapdex refresh` covers Codex now, and the proxy renews a lapsed slot
  before writing it off.
- **A lapsed Codex login is reported as lapsed.** The proxy asked only whether a
  login was PRESENT, which an expired one is, so it kept routing turns to a dead
  slot and reported the 401 that came back as a rejected account. `quota` says
  "login expired" and names the fix; `status`, which had been silent beside a
  login three days dead, says it too.
- **Codex token counts are comparable to Claude's again.** The Claude side counts
  input, output and cache WRITES, and leaves cache reads out. Codex's
  `total_tokens` counts the whole re-read context on every turn, so one long
  session reported 1.7 BILLION tokens. Measured across seven days on one
  machine: 42.0B as written, 2.0B net of cache reads.
- **A rejected token is no longer displayed as an unused account**, and a
  reading that has stopped arriving no longer reads as one that is merely late.
- **Names that no command would accept can no longer be registered by another.**
  `run` and `adopt` - the two that create a slot - skipped the check the other
  five run, so `adopt '../evil'` registered that name and a name carrying a
  carriage return listed as something other than itself.
- **The root refusal covers the two paths its own comment named.** It lives in
  `write_secret`, and `slash` and `onboard` write no secret, so neither was
  covered. `slash` also asked the ambient home rather than the one `paths`
  names, so a run under `SWAPDEX_ROOT` wrote into the real `~/.claude`.
- **`doctor` checks the proxy service for every tool it can be installed for**,
  and three printed messages no longer carry source indentation in the middle of
  the sentence - two of them on the proxy's request path.

## 0.150.0

- **A reading that has stopped arriving no longer reads as one that is late.**
  When the usage endpoint rejects an account's own token, every refresh fails
  and the last good number sits there aging. `quota` said "token rejected"; the
  status line, which reads only the cache, said "7d 95% - 1h old" and would
  have gone on to "2h old", "3h old", forever. Found on a machine where the
  account PAYING for Codex was the rejected one, so the number people watch was
  both frozen and reassuring. The refusal is now written down where a display
  that never touches the network can see it, and every live read records it -
  `quota`, the dashboard, and the dashboard's first pass - so the two surfaces
  cannot say different things about the same account. A reading clears it,
  because a reading is proof the token works.

## 0.149.0

- **Sessions are attributed to the account that actually served them.** The
  reader answering "which account was this session under" only counted `use` and
  `restore`, which was true while every switch went through them. Switching now
  goes through the proxy, which writes `serve`. On this machine that left 4457
  of 5193 sessions credited to nobody - claude-code has never been `use`d, so
  190 serves naming three accounts read as no information - while codex sessions
  carried a name from six weeks before the account last changed. The newest
  event now wins, whatever kind it is; a session that predates every event is
  still unattributed rather than guessed at.
- **`doctor` checks the proxy service for every tool, not two of four.** The
  unit can be installed for claude, codex, gemini and antigravity, and
  `service status` reports on all four. The health check looked at two, so a
  gemini or antigravity proxy could be down with doctor saying nothing.
- **Three commands swapdex told you to run did not exist.** `doctor`'s answer to
  "the proxy service is installed but not running" - the exact shape of an
  outage - was `swapdex service restart`, which has never been a subcommand, and
  a credential warning pointed at `swapdex whoami`. They now name commands that
  work. A test reads the source for every backtick-quoted command and asks the
  binary about each one, so the remedy text and the CLI cannot drift apart
  again.
- **A rejected token is no longer displayed as an unused account.** A refused
  read fell through to the last remembered one, which showed a dead account as
  0% used with everything left. A throttled or unreadable reply still keeps the
  remembered reading - it says nothing about the account - but a rejection is a
  fact about the account and now blanks the row instead of reassuring about it.
- **A shared transcript is no longer read as one account's usage.** Codex slots
  share `sessions/` on purpose, so every slot read the same file and each
  account's row showed the same numbers. The per-account reading is now taken
  only where those transcripts belong to that account alone.
- **Token usage is attributed to who paid.** The breakdown asked which account
  HOLDS the conversation, which deliberately ignores `serve` - so on a machine
  where the proxy hands out the turns it attributed nothing at all: seven days
  and 77.6M tokens under no account.
- **The publish checks run in CI.** They were added after a release went out
  half-landed, and the workflow's glob covered `npm/bin/` only - so three of the
  seven node tests ran and that guard was never exercised.
- Removed `commands::resume`: written in July, never wired to a command, and
  superseded by the `ui` hand-off to `sessionwiki resume`. Its premise - that a
  conversation is only visible from the account that started it - stopped being
  true when transcripts became shared across slots.

## 0.148.0

- A publish run that leaves a package unresolvable now says which one and exits
  non-zero, instead of printing a warning and then claiming "(resolvable)"
  anyway. 0.147.0 went out with one platform package still propagating, and the
  install that followed removed the working one and installed nothing.
- The wait for the registry is budgeted per package. It was one budget shared by
  all five, so the last one could be given no time at all.

## 0.147.0

- A sign-in that worked is no longer reported as failed. The check after a
  sign-in kept its own copy of "is this account signed in", which gave gemini
  and antigravity Claude's answer and threw away the reason a Claude read
  failed - so a locked Keychain also read as never signed in. It asks
  `has_login` now, the one place that knows the question per tool.

## 0.146.0

- Creating a gemini or antigravity slot no longer symlinks Claude's
  settings.json, CLAUDE.md and whole `projects` conversation store into it. Both
  the shared-file list and the directory it borrowed from fell through to
  Claude's. Nothing is known to be shared for those two, and an empty list says
  that rather than asserting something false.

## 0.145.0

- Each tool is asked its own login question. Gemini and antigravity were asked
  Claude's - is there a `.credentials.json` or a Keychain item - which a slot of
  theirs never has, so a signed-in account of either read as signed-out
  everywhere: the picker skipped it, `serve` refused it, and its row said it
  needed a sign-in. The adapters already knew the answer; these now ask them.

## 0.144.0

- Antigravity is actually pointed at its slot. `with_tool_dir` had no arm for
  it, so it returned the paths unchanged and the capture after a sign-in read
  the live default dir instead - filing whoever was signed in there under the
  slot account's name. Its token lives under the gemini dir, so that is what
  moves. A redirect that cannot be made is now refused rather than ignored.
- The proxy says so when it stops serving. Its loop has no exit of its own, and
  the path that returns exited 0 - which systemd restarts without logging
  anything at all.

## 0.143.0

- The proxy marker, the shim binary and the serving file are named per tool.
  gemini and antigravity fell through to Claude's names, so `service status`
  reported a Gemini proxy running when the file it read was Claude's, and a
  Gemini proxy or shim would have overwritten Claude's own.
- Replacing a supervised proxy by signal, when the supervisor will not do it,
  now says why. That fallback costs a five second gap and a counted crash, and
  it was taken in silence.

## 0.142.0

- gemini and antigravity get their own service unit, port and binary name.
  Everything that was not codex fell through to claude, so
  `service install --tool gemini` overwrote the Claude service with one running
  the Gemini proxy on Claude's own port 8787, and the shim looked for the
  `claude` executable when asked for gemini. claude and codex keep the unit
  names and ports already installed on real machines.
- `service status` lists all four tools; two of them were simply not checked.
- A service install stays inside `SWAPDEX_ROOT`. It located the unit with
  `dirs::home_dir()`, which a sandbox cannot redirect, so a sandboxed run wrote
  a real unit into the user's home and asked the supervisor to load it.

## 0.141.0

- The supervisor's history is dated rather than reported as the present. A
  proxy up for twenty-five hours was being labelled "last exit 9" from a run
  that had ended a day earlier. Under an hour of uptime a restart count still
  reads as "it is not staying up"; past that it reads as "restarted 5 times,
  but up 3h 20m since".
- The uptime is read with `ps -o etime=`, not `etimes=`: the seconds form is a
  Linux extension macOS does not have, and macOS is the only platform that
  reaches the launchd path.

## 0.140.0

- A proxy the supervisor owns is now replaced through the supervisor, not by
  signal. Upgrading swapdex does not upgrade the proxy already running, so the
  next shim call replaces it; doing that with SIGTERM made the supervisor wait
  out its restart delay - five seconds on systemd - and count a crash. Every
  routine upgrade therefore dropped the request in flight and added one to the
  restart count `service status` reports. The signal remains the fallback.
- `Paths::home()`, because the first version of the above read
  `dirs::home_dir()`, which a `SWAPDEX_ROOT` sandbox cannot redirect - the test
  suite restarted the developer's own proxy twice before that was caught.

## 0.139.0

- `service status` reports a proxy that keeps dying. It used to answer only
  whether something was listening at that instant, so a proxy restarted five
  times that day looked identical to one up for a week - which is how an hourly
  crash stayed invisible. systemd's restart count and launchd's last exit
  status are now read and shown; a supervisor that cannot be reached stays
  silent rather than reading as healthy.
- A closed pipe ends the process quietly. Rust ignores SIGPIPE before main, so
  `swapdex ls | head -1` panicked with "failed printing to stdout: Broken pipe"
  where every other Unix tool simply stops.

## 0.138.0

- The npm launcher reports the signal that killed the binary instead of exit 1.
  `spawnSync` reports a signal death as a null status plus a signal name, and
  the launcher discarded the name - so a killed proxy and a failed proxy were
  the same observation, with no output either way. It now exits 128 + signal
  (a SIGKILL reads as 137) and names the signal on stderr. Found while a WSL
  proxy was exiting silently at the top of every hour.

## 0.137.0

- Never rewrite a shell profile that could not be read. Putting the shim on PATH
  reads `~/.zshrc`, appends two lines and writes it back; the read used
  `unwrap_or_default()`, so a profile that failed to read for any reason other
  than being absent became an empty string - and the write then replaced the
  user's PATH, aliases and version managers with the swapdex stanza. Absence
  still means an empty profile; anything else now refuses.

## 0.136.0

- The refusal to run as root now sits where credentials are written, instead of
  at six entry points. Thirty writes go through that one function, so signing in,
  onboarding, installing the slash command and syncing MCP all wrote unguarded. A
  write made as root leaves root-owned files inside the user's own store, and
  every later write by the user then fails - quietly, and long after the command
  that caused it.

## 0.135.0

- A dropped connection or a failed DNS lookup is retried wherever it happens.
  That retry existed and was wired into ONE of seven upstream call sites, so
  every other path - including the one that serves ordinary turns - returned the
  blip straight up and it reached the user as a 502. One Mac's proxy log held 102
  of them: 72 DNS lookups that did not resolve, 24 broken pipes, plus timeouts
  and a vanished route. The retry now lives inside the forwarding call itself, so
  no caller can miss it. A refusal from the server is still passed through
  untouched - that is an answer, not a blip - and so is a certificate failure,
  which asking again will not fix.

## 0.134.0

- A proxy withdraws its pinned address when it stops. Left behind, that address
  names a loopback port nobody answers, and a session STARTED in that window is
  bricked for its whole life - Claude Code reads the address once, at startup, so
  no later recovery reaches it. Going direct is the login the user already has,
  and it works. Only a pin naming this proxy's own port is touched: another port
  belongs to a second proxy or to a choice made by hand, and taking that away
  would be its own outage. Every other setting in the file is preserved and the
  write is atomic, so a stop cannot leave a half-written settings file.
- Known limit: a session already running keeps the address it started with, so
  this helps the next session, not the current one. And a hard kill (SIGKILL)
  runs no handler at all.

## 0.133.0

- Proxy log lines carry the time, and a 429 says which kind it is. Thirty-one
  429s sat in a log with no timestamps: whether that was one burst inside a
  second or a steady refusal across an hour decides the diagnosis entirely, and
  the log could answer neither. A manual probe then returned 200 on that same
  account with every window `allowed`, so the account had been fine all along and
  the timing was the whole question - thrown away by the one file kept to answer
  it. A 429 carrying no unified rate-limit headers is now named as a burst limit
  rather than reported as a bare "throttled", because it says nothing about the
  account it landed on.

## 0.132.0

- An empty credential is no longer reported as a corrupt snapshot. `token_usable`
  rejects an empty token and a malformed one alike, so a credential that simply
  could not be READ here - on macOS, a Keychain that will not open for this shell
  - was announced as corrupt with `add --update` offered as the fix. That would
  overwrite a perfectly good saved copy with what this shell can see, which is
  nothing. Other accounts in the same listing already said plainly that the
  keychain could not be read; only this branch guessed, and guessed destructively.

## 0.131.0

- A capture reads the Keychain item belonging to the directory it was handed. On
  macOS the Keychain is authoritative and its service name was computed from the
  ENVIRONMENT, so 0.130.0's capture-from-a-slot redirected only the file lookup
  and went on reading the default item. The result was a refresh that stored the
  account's OLD token - right account, wrong vintage - so a fresh sign-in wrote a
  new snapshot and the stale marker survived the one action meant to clear it.

## 0.130.0

- Signing in refreshes the saved copy, reading the slot it just signed into. The
  "stale" marker is about the SNAPSHOT, whose token lapsed and cannot be renewed
  because refresh tokens rotate - so pressing the sign-in key never cleared it
  and nothing else could either. Two earlier attempts at this were reverted: both
  would have captured whatever config dir was resolved at startup, filing whoever
  happened to be live under this account's name, and a SWAPDEX_ROOT fixture
  ignores the environment variables that would have redirected it - so neither
  could be verified. `Paths::with_tool_dir` points a capture at one slot
  directly, which a test can check: it reads the slot's token and not the default
  home's.

## 0.129.0

- A Codex transcript is scanned line by line instead of being read whole. The
  dashboard refreshes every 45 seconds, and each refresh loaded entire transcript
  files into memory to find the handful of lines carrying rate limits. On a Mac
  with 82 GB of Codex sessions - the largest file 1.1 GB - it went from 8 MB to
  2.1 GB on every refresh, on a machine already 5 GB into swap, while the same
  build on a machine with small transcripts sat at 44 MB. Same code, different
  data. Measured on a 0.94 GB fixture: peak RSS 4.4 MB.

## 0.128.0

- Signing in refreshes the saved copy, so the "stale" marker can actually be
  cleared. The sign-in key put a login into the SLOT and stopped there, while
  that marker is about the SNAPSHOT - the saved copy, whose token lapsed and
  cannot be renewed because refresh tokens rotate. No command re-captured from a
  freshly signed-in slot either, so pressing sign-in as many times as you liked
  never changed anything, and there was nothing a user could do about a marker
  their own action should have fixed. A sign-in that actually lands now
  re-captures; one that does not is left alone, since re-capturing an empty slot
  would replace a good snapshot with nothing.

## 0.127.0

- An account with plenty of quota is re-read every 5 minutes instead of every 15.
  The long interval rested on "an idle account's number cannot change", which
  holds only when this machine is the only thing spending it - the same account
  signed in on a second machine, or used in a browser, moves while it sits idle
  here, and the row showed a quarter-hour-old number as if it were current. The
  pacing was a defence against throttling, and the throttling came from a BURST
  (every thread measuring at once on a cold start, fixed in 0.118.0) rather than
  from the steady rate, which is a handful of reads per five minutes.

## 0.126.0

- Enter runs the command that works for the row it is on. Serving reads a slot's
  own credential directory, so an account saved only as a snapshot cannot pay for
  turns - and Enter called `serve` for every row, including the snapshot rows
  added in 0.120.0 so their usage could be seen. Pressing it there always failed
  with a message about the account never having been signed in on this machine.
  A snapshot is switchable, just not servable: `use` copies its credentials into
  place, which is what switching a snapshot has always meant.

## 0.125.0

- The dashboard confirms a switch before announcing one. It printed "<name> now
  serves the running session" on the strength of a proxy being alive, and never
  checked that the payer had actually changed - so a switch that quietly did not
  take produced the sentence saying it had, and every later symptom then looked
  like a different bug. It now reads back who is paying and says plainly when
  that is somebody else, or nobody.

## 0.124.0

- Codex accounts are read concurrently instead of one after another, so the very
  first open no longer waits for the sum of every account's round trip. Starting
  them together would be a burst - the thing the pacing exists to prevent, and
  the cause of the throttled blank gauges fixed earlier in this series - so they
  are staggered by that same gap and run concurrently from there. Wall clock
  becomes the slowest single read plus the stagger rather than the total.

## 0.123.0

- The dashboard's first frame reads every tool's remembered readings, not just
  Claude's. 0.122.0 started writing them down for the other tools, and this is
  the half that reads them back: the first frame called a loader hardcoded to
  Claude, so those rows stayed empty until a live network read returned. Dropping
  the "checking" note in 0.122.0 made that wait quieter without making it
  shorter, which is exactly how it was reported.

## 0.122.0

- A Codex row no longer borrows Claude's wording for a window Codex does not
  publish. "not started" claims the window exists and is untouched, which reads
  as "you have room" beside an account just reported as out. The check compared
  the row's tools string to "codex" exactly - and that string carries the active
  marker, so the ACTIVE Codex account read "codex*", failed the comparison, and
  got Claude's phrase while the idle one beside it got the right one. A display
  string is not a key.
- Codex readings are remembered, so the dashboard stops opening on "checking…".
  Claude's numbers come from the quota cache and fill the row the instant it
  draws; Codex's were read live on every open and never written down - and only
  the proxy ever wrote that cache, which most machines do not run for Codex. A
  remembered reading fills the row immediately and the live one replaces it when
  it lands.

## 0.121.0

- Fixes a regression from 0.120.0: an account holding logins for two tools showed
  the wrong tool's windows. A name is unique only WITHIN a tool, and 0.120.0
  pushed a second row under the same name for Codex accounts with no slot - so
  `kilo`, which holds both a Claude and a Codex login, lost its Claude 5h reading
  and showed the Codex account's 7d in its place. Caught on the dashboard minutes
  after shipping.

## 0.120.0

- The dashboard asks about Codex accounts that have no slot. It built its Codex
  rows by walking the slot registry, so an account living only as a saved
  snapshot was never asked about and its windows stayed empty - while
  `swapdex quota`, which reads exactly that case, printed real numbers for the
  same account. Two commands, one account, two answers, and the silent one was
  the dashboard.

## 0.119.0

- The dashboard keeps its numbers when a usage round comes back empty. It
  replaced the whole quota map with whatever a fetch returned and stamped it as
  freshly read, so one empty round - the usage endpoint throttles for minutes at
  a time - blanked every gauge and stopped it retrying soon. Left open, the
  account list, statuses and active markers all stayed correct while the 5h and
  7d columns showed nothing, with good numbers sitting in the cache on disk the
  whole time. This is the "usage disappears after a while" report.
- `doctor` says what a switch can actually reach, per tool. It reported the Codex
  login and listed Codex accounts while nothing was carrying Codex traffic, so a
  session opened believing swapdex was on for it went straight to the vendor and
  a switch changed nothing it could see. Running without a proxy is a legitimate
  way to use swapdex, so this is a fact rather than a fault - but it was a fact
  only swapdex knew.

## 0.118.0

- Many open sessions no longer starve the usage readings. The cold-start branch
  of the measurement claim returned "go ahead" without recording the claim, so
  every thread that arrived before the first read finished ran a full measurement
  of its own. With eighteen sessions open that is eighteen bursts at the usage
  endpoint at once - it throttles all of them, nothing lands, the cache is never
  written, and the numbers age out of every screen. Watched live: ten measurement
  rounds in twelve minutes with nothing landing, then recovery. This is the
  "usage dies after a while" report, and it got worse the more sessions were open.
- The threshold corner lifts once quota comes back. Its only clear-to-None sat
  inside the same `if full` block that set it, so after the windows reset that
  block was skipped and the latch stayed on: with `fallback_model` configured,
  every turn was silently rewritten to the cheaper model for the life of the
  process, announced once, hours earlier. An account with no reading at all does
  NOT lift it - no reading is not the same as having room.

## 0.117.0

- A transient overload no longer benches every account at once. The retry count
  lived outside the account loop and survived rotation, while `proven_spent`
  treats three attempts as proof a window is spent - true of the account those
  attempts were made against, and of no other. A 529 spell (eighteen inside one
  minute, in this proxy's own log) drove the count to three on the first account;
  rotating then handed the next one a counter already reading "spent", so its
  first bare throttle - carrying no rate-limit headers at all - benched it on no
  evidence of its own, for fifteen minutes, and the same for the account after
  that. The count now resets when the turn moves to a different account.

## 0.116.0

- `service install` waits to see the proxy come up before calling it installed.
  It used to write the unit and announce "it starts at login, comes back if it
  stops" without ever looking. On a Mac whose launchd context cannot open the
  Keychain the proxy refuses to run - deliberately, since it would forward the
  user's own login and never say so - so the unit failed every start while
  swapdex reported success. A machine in that state has no working proxy unless
  somebody starts one by hand, which is also why such a proxy never picks up an
  upgrade. It now says the unit is written, that the proxy did not start, the
  usual reason, and the way that does work - and exits 2.

## 0.115.0

- Every refresh now passes the burst gate, because the gate moved to where the
  token is actually spent. `RefreshGate` was written for exactly this hazard -
  its own doc says N concurrent renewals of one slot spend the same refresh
  token N times, every result but one is dead on arrival, and the account logs
  itself out - but it was claimed at a single call site. Five paths reach
  `refresh_slot`, and four of them, including the keep-alive sweep, went straight
  through unguarded. The claim now lives inside `refresh_slot`; the caller-side
  gate is gone rather than left sitting there looking like protection.
- Standing down has its own answer (`AlreadyRefreshing`) instead of borrowing
  `Busy`, which means the login server is rate-limiting. Those are different
  facts and only one of them is about the account.
- Known limit: the gate is process-wide. A CLI `swapdex refresh` running at the
  same moment as the proxy is still two processes spending one token.

## 0.114.0

- `doctor` checks that the pinned proxy address still answers. `swapdex shim`
  refuses to write the address unless a proxy is alive, so pinning is safe - and
  then nothing watched it. When the proxy later went away, settings.json still
  sent Claude Code to a loopback port nobody was listening on, so every session
  got "Connection refused" while this same health check reported the service as
  fine: it looked at the unit file and the process, never at the address. A pin
  nothing answers is a brick, and it now says so, with both ways out.

## 0.113.0

- A reading that failed to refresh now says so, even when an older number
  survives it. The reason was dropped whenever the same account still had a
  carried-over value, so a run of failing reads showed the previous numbers with
  a growing age and nothing else. Caught live: ten measurement rounds in twelve
  minutes, each printing "(read 20m ago)", "(read 22m ago)", "(read 23m ago)"
  while every read was being turned away - and no line anywhere said that. This
  is what "the usage died" looked like from the outside.
- `quota` no longer vouches for an account it could not read. A 429 is the usage
  endpoint declining to answer, which `quota.rs` classifies correctly and has a
  test named for - but the line printed said "the account is fine", the same
  mistake mirrored. A real account that was spent and refusing every turn showed
  exactly that.

## 0.112.0

- `doctor` checks the proxy service. Its failure takes every session down at
  once - that is what "API error everywhere" looks like - and the health check
  did not mention it at all. It now reports whether the unit is installed,
  whether the binary it names still exists, and whether the proxy is actually
  running. The unit records an absolute path resolved at install time, and for an
  npm install that path carries the Node version, so upgrading Node deletes it
  while the service still reads as installed.

## 0.111.0

- `import` no longer invents a Claude account for a tool it does not know. The
  tool name went straight to the slot store, which does not validate it, and the
  display falls back to Claude for an unrecognised name - so an account for any
  tool this build has not heard of became a Claude slot that can never serve.
  Exporting a Gemini account and importing it on a build that predates Gemini did
  exactly this, and `FORMAT_VERSION` cannot catch it because adding an adapter is
  not a format change. Such accounts are now named and skipped, the rest of the
  file still imports, and the exit code is 2 so a script cannot read a partial
  import as a clean one.

## 0.110.0

- The status bar's staleness marker no longer fires while everything is working.
  0.109.0 used a flat ten minutes, but an account with plenty of quota left is
  re-read every fifteen BY DESIGN - so a healthy account carried "14m old" for a
  third of every cycle, and a warning that shows when nothing is wrong is one the
  reader learns to skip. Late now means late for that account's own schedule:
  twice its refresh interval, never sooner than ten minutes.

## 0.109.0

- The status bar marks a number that stopped being refreshed. It reads the cache,
  which records when each reading was taken, and threw that away - so a reading
  taken before an account's window filled sat in the bar saying "5h 100%" while
  the account refused every turn. Anything past ten minutes now carries its age
  (`5h 96% | 7d 79% · 2h old`); below that the bar is unchanged.

## 0.108.0

- A usage reading says how old it is once it stops being current. An account
  showed "5h 100% left" while it was in fact spent: the number had been read
  before the window filled, and nothing on the line distinguished it from one
  measured a second ago. The rate-limit headers refusing the turn were right the
  whole time, and the percentage beside them was what looked wrong. Readings
  under five minutes old are unchanged - a note on every line is noise.

## 0.107.0

- Usage numbers come back as soon as a window turns over, instead of after the
  next scheduled read. A reading only describes the window it was taken in, and
  the cache drops it once that window's reset passes - but an account with plenty
  of headroom was not due for another read for fifteen minutes, so the status bar
  showed nothing in between. Restarting the proxy appeared to cure it only because
  a restart has no previous reading to skip. A reading past its reset is now due
  immediately.
- A round that read nothing no longer restamps the previous number as current.
  The account was marked as read BEFORE the fetch, so a refused or offline round
  wrote the old value back looking brand new - the one thing the write-back's own
  comment says must not happen.

## 0.106.0

- A damaged account registry is no longer reported as an empty one. `slots.json`
  holds every account on the machine, and until 0.103.0 it was written with a
  plain truncate-then-write, so an interrupted write could leave it unparseable.
  `Slots::open_for` said "slots.json is corrupt" but eight callers discarded it,
  and `ls` printed "No accounts saved yet" with setup advice - telling someone
  whose credentials are all still on disk that they never had an account, and
  inviting them to start over on top of it. `export` skipped it silently too and
  handed back a manifest that looked complete.

## 0.105.0

- The platform packages a tag pins are checked too. `optionalDependencies`
  decides which binary `npm i` actually fetches, and it sat TWO releases behind
  in the committed tree while the version field beside it was one behind - so a
  tag could name the right version and still install an old swapdex. Both are now
  asserted against Cargo.toml.

## 0.104.0

- A release tag now reproduces the release it names. `npm/publish.mjs` rewrites
  `npm/package.json` from Cargo.toml at publish time, which happens after the
  commit and tag, so every tag carried the PREVIOUS release's npm metadata -
  checking out v0.103.0 gave a tree that would publish 0.102.0. Five tags in a
  row were off by one. A test now asserts the two versions agree, and it runs in
  CI on the tag.

## 0.103.0

- The account registry and the serving/active pointers are replaced by rename
  instead of being overwritten in place. One file holds every account on the
  machine and was written with a plain truncate-then-write, so a crash, a full
  disk, or a kill in that window left an empty registry. The serving pointer has
  the same hole and is rewritten from the request path while `ls`, the status bar
  and the shim read it, so a reader could see half a name and report the wrong
  payer.

## 0.102.0

- The proxy's usage block says "nothing read yet" instead of printing a bare
  "usage:" header with no rows. A header with nothing under it looks the same
  whether no reading has landed or the whole thing has broken, and that log is
  what made a real outage take an hour to name.
- `status --short` names which kind of nothing it found. It printed a blank line
  both when no tool was signed in and when the logins could not be read from
  this shell - a locked macOS Keychain over SSH produces the second, and reading
  it as the first is how a working account gets reported as signed out.

## 0.101.0

- The status bar no longer goes blank about usage without saying so. With no
  reading in the cache it printed the account and stopped, so the two ordinary
  causes - nothing measured yet, and a window that passed its reset before a
  fresh read landed - were indistinguishable from a broken bar. It now says
  "usage unread".
- Commands walk every adapter instead of a hardcoded Claude/Codex pair. Four
  adapters exist, so an account living only as a Gemini or Antigravity slot had
  no row in `ls`, could not be found by `rm`, and was left out of `export`. The
  list now lives in one place.

## 0.100.0

- One panicking background thread no longer disables the proxy for every request
  after it. A thread that dies while holding a Mutex poisons it, and every later
  `.lock().unwrap()` panicked too - so the proxy went on listening, systemctl went
  on reporting active, and every request failed. The locks here guard caches,
  counters and notes, never an invariant a half-finished update could corrupt, so
  the value is now recovered instead. Stale numbers are the better failure.

## 0.99.0

- The account picker refuses a delete confirmation that arrives too fast to have
  been typed. `d` opens the prompt and `y` completes it, so any text delivered as
  keystrokes containing `d` followed by `y` used to delete an account. A stale
  terminal pane can receive injected text - a paste, or a tool driving the window
  because it still looks like an agent session - and two ordinary letters are not
  a decision. A `y` landing within 250ms of the prompt opening is refused and the
  account is left alone.

## [0.98.0] - 2026-08-25

### Fixed
- **A client connection that dies before the proxy can read it is now reported.** `server.recv()` errors were swallowed with `continue`, so those failures left no trace anywhere - the log showed an unbroken run of 200s while the user watched "API error" repeatedly, and nothing could tell the two apart. Rate-limited to once per 30s with a count of what it swallowed, because a broken client can fail hundreds of times a second and a log that floods is as unreadable as one that says nothing.

## [0.97.0] - 2026-08-25

### Fixed
- **A dropped connection is retried instead of surfacing as "API error".** A 529 was retried politely while an ECONNRESET mid-flight went straight up to the user - the same event, the server shedding load, seen one layer down. Four quick attempts backing off from 250ms; a network that stays down still surfaces.
- **The 529 budget now outlasts a real overload.** 1s+2s+4s gave up seven seconds in, but this machine's logs show a 529 spell running about a MINUTE - eighteen inside one minute - so the error reached the user while the wave was still passing. Eight tries backing off to a 15s ceiling covers roughly that minute.
- **Homebrew installs have been failing since 0.75.0.** The release script rewrote the formula's `sha256` lines and its bare `version` string, but never the `v0.75.0` inside each download URL - the leading `v` fell outside the pattern. Every install downloaded 0.75.0 and checked it against the current release's checksum, so brew refused all of them for 21 releases: `Error: Formula reports different checksum`. Repaired, and verified with `brew fetch` on a real machine.

## [0.96.0] - 2026-08-25

### Fixed
- **A burst of 401s no longer renews the same slot once per request.** Refresh tokens rotate: each use mints a new one and retires the old, so N concurrent turns each renewing the same account spend the same token N times and every result but one is already invalid when it lands - the account logs itself out by its own renewal. One refresh per slot per 30s burst now; a caller that stands down simply uses the credential the winner is about to write. Per-slot, so one account's burst never blocks another's genuine refresh. From teamclaude's "don't rotate the token family once per 401 in a burst".

### Notes
- Read 600 commits and 117 issues across teamclaude, cc-switch, claude-code-router, codex-pooler and clauth. Three of their fixes do not apply here: cc-switch's SSE multi-byte corruption cannot arise because conversation bodies are streamed through as bytes and never transformed (that one would have mangled Korean); its "settings merge restores a cleared value" cannot arise because settings are written whole rather than merged; and handing the client a 403 meant for the proxy's own account is already avoided - every account failing auth returns an explanation of what to do, not the upstream's refusal. On-demand quota refresh was already `swapdex quota`.

## [0.95.0] - 2026-08-25

### Fixed
- **Usage stopped going stale during a quiet stretch.** Measurement rode along with request traffic, so a pause froze every number on screen at whatever it was when the last turn ran - readings fifteen minutes old, and a status bar that looked broken. A timer now refreshes them whether or not anything is being asked.
- **Two settings changes at once no longer lose one of them.** Every caller did load -> modify -> save on its own, so two overlapping changes each read the same file and the second write erased the first. teamclaude hit this as "concurrent token-refresh loss". Settings edits go through one locked read-modify-write, and the lock is WAITED for rather than skipped on the first `Busy`.
- **Two atomic writes to the same file could destroy each other.** The temp path came from the destination alone, so two writers picked the same one - and each began by removing it. One deleted the other's half-written file and the rename failed with ENOENT. Credentials go through this writer too, so the loser did not merely lose a preference. Each writer now gets its own temp path.
- `swapdex threshold <n>` printed the OLD threshold back after storing the new one, reading a snapshot taken before the write.

## [0.94.0] - 2026-08-25

### Fixed
- **`hold_seconds` did nothing, because the data it needed was being thrown away.** The setting parsed and the branch was reached, but the reset times came from `quota_cache::load`, which drops any account pinned at 100% - a reading stuck at the ceiling is not a measurement. That is exactly the account a hold is about, so the wall's length vanished at the moment it was needed and every turn returned at once. Reset times are now read on their own, keeping clamped entries; a window whose reset has already passed is still dropped, since that one says nothing about the future.
- Proven by driving a proxy against an upstream that answers 429 forever: the turn came back in 472ms before, and waits for the reset now.

## [0.93.0] - 2026-08-25

### Added
- **`hold_seconds`: when every account is spent, wait for the earliest window instead of failing.** The turn died with a 429 and an unattended run ended there - even though the windows state their own reset times, so the wall's length was known and simply not used. Setting `hold_seconds` in the store's `settings.json` holds the turn until the soonest reset, so an overnight run finishes on its own. Off unless set: a caller that would rather see the error than wait must be able to. A wait longer than the ceiling is refused rather than shortened, because waking early would only meet the same wall. Taken from teamclaude, which has had this for a while.

### Notes
- Surveyed every feature in teamclaude, cc-switch, claude-code-router and codex-pooler against this codebase. Most do not apply: cc-switch is a desktop GUI managing eight tools, codex-pooler is a multi-tenant self-hosted server with pools and invites. Prompt-cache affinity was considered and NOT built - it exists to keep a pooled server from scattering one conversation across accounts, and this proxy never rotates off an account that still has quota, so the code would do nothing. Third-party API fallback (DeepSeek/GLM) and per-pool request compression are out of scope for a personal switcher.

## [0.92.0] - 2026-08-24

### Fixed
- **A Keychain that cannot be read is no longer reported as an expired account.** After 0.91.0 asked both credential stores, a LOCKED Keychain - a non-interactive shell, an ssh session - still left the leftover file as the only voice, so a slot signed in minutes earlier kept its `(expired)` marker no matter what its owner did. "Cannot read it here" is a fact about the shell, not about the account. `Locked` is now distinguished from `Missing`: a genuinely absent entry lets the file decide, an unreadable one means nothing is claimed.

## [0.91.0] - 2026-08-24

### Fixed
- **A leftover credential file no longer outvotes the one actually in use.** `slot_token_expired` read `.credentials.json` first and consulted the macOS Keychain only when that file was ABSENT - but on macOS the file is a leftover, since Claude Code keeps the real credential in the Keychain. So a slot signed in minutes earlier was reported `(expired)` on the strength of a file three days old: the owner logged in, the marker stayed, and nothing they could do would clear it. Both stores are asked now, and whichever expires LATER decides - that is the credential that would actually authenticate. Neither store speaking still means nothing is claimed.

## [0.90.0] - 2026-08-24

### Fixed
- **`ls` marks a slot whose login has expired.** The TUI called it `expired` and the proxy said so at the time - "its login has expired - passing your own login through" - while `ls` showed the row with no note at all, presenting an unusable account as fine. `ls` is what a script and a glance both read, so it was the worse of the two screens to be silent.
- **A rename moved only one tool's slot.** `find_any_tool` returns a single tool and rename renamed that registry alone, so an account holding both a Claude and a Codex slot came out split in two - `cxtest [codex*, claude-code]` beside `codex-test [codex]`, one login under two names. 0.88.0 fixed the slot-vs-snapshot half of this; this is the slot-vs-slot half.
- **`rm --tool` could not drop a slot.** It looked in the snapshot store only, so a tool that existed as a slot answered "profile 'X' has no codex login" about a slot the listing was showing - and removing it meant editing `slots.json` by hand.

## [0.89.0] - 2026-08-24

### Fixed
- **Serving a Codex account showed up nowhere.** `ls` asked Claude's registry alone who pays, so a Codex switch moved the turns correctly and the listing marked nobody - the same "the switch did nothing" appearance that was fixed for Claude in 0.80.0, still live on the other side. Every tool is asked now.
- **A Codex account listed with an empty name column.** Identity came from `.claude.json` only, and Codex keeps its own inside an id_token in `auth.json` - so the row was there, switching worked, and nothing said whose login it was. Same defect as 0.82.0, same other side.
- **A sign-in remedy named the wrong tool.** A Codex account that could not serve was told to run `swapdex run <name>`, and `run` defaults to Claude - so following the instruction launched Claude for a Codex profile. It carries `--tool codex` now.

### Added
- Agreement tests extended to Codex. Every screen and command was built and fixed against Claude first, and Codex takes its own branch in the proxy with its own registry entries, so a defect fixed on one side could sit live on the other - which is exactly what all three of the above were. Four more scenario tests walk the Codex sequence; they found all three on their first run.

## [0.88.0] - 2026-08-21

### Added
- **Agreement tests: run one command, then ask a different command whether it agrees.** Fifteen defects shipped past 599 unit tests in a day, and not one was a function computing the wrong answer - they were the joins between functions: a helper built and never wired to the screen that needed it, a refresh trapped inside an `if`, a record written inside the retry loop it was meant to summarise, a listing that read snapshots and not slots. Unit tests cannot see those, because each unit passes. Eight scenario tests now walk real command sequences and check every screen against the state underneath it. They found three live defects on their first run.

### Fixed
- **`rename` moved half an account.** An account can be both a slot and a snapshot; renaming the slot returned early, leaving the snapshot under the old name - so `ls` showed `after` and `before` side by side, each half of one login. Both are renamed now.
- **`serve` said "no account named X - you have: X".** It accepts slots only, but the name list it printed included snapshots, so the error contradicted itself. A saved-but-never-signed-in account is now told what it actually needs: `'alpha' is saved but has never been signed in on this machine ... `swapdex run alpha` signs it in once`.
- **"no accounts saved yet" was said with accounts saved.** When nothing was servable but snapshots existed, the message denied the existence of accounts `ls` was displaying. It names them and says what they still need.

## [0.87.0] - 2026-08-21

### Fixed
- **The quota is re-read even with rotation off, so the usage stops vanishing.** The refresh sat inside the `auto` branch, so with rotation off nothing ever re-read the windows: the cache aged, each reading expired at its own reset time, and the usage disappeared from the status bar and every other screen - correctly, since by then nothing was known, but for no good reason. Turning rotation off should cost the rotation, not the numbers. Codex stays excluded whatever the setting says: it has no zero-spend usage endpoint of this kind.

## [0.86.0] - 2026-08-21

### Fixed
- **An overloaded server is retried instead of killing the turn.** A 529 means Anthropic is overloaded, not that the account is spent, but it was passed straight through - so the turn died and the user saw a connection drop. One day's proxy log held 54 of them. It now waits 1s, 2s, 4s on the SAME account and gives up after three tries: rotating cannot help, because every account talks to the same server, and switching would drop the prompt cache for nothing. A 529 also never marks the account as refusing, which would have taken a healthy login out of rotation over the server's own load.

## [0.85.0] - 2026-08-21

### Added
- **A switch records who asked for it.** The timeline held `serve kilo` and nothing about the caller, so when the paying account changed without anyone meaning to there was no way to tell which of twenty live sessions had done it - only a process hunt that had to catch it in the act. Entries now carry `"by"`: the calling command's own name (`claude`, `codex`, `bash`), with interpreter wrappers skipped so `node .../bin/codex` reads as `codex`. An unreadable parent records `unknown` rather than failing the switch over bookkeeping.

## [0.84.0] - 2026-08-21

### Added
- **`serve --quiet` reports what the paying account has left, from cache.** Going through the proxy costs the tool its own `rate_limits` block, so a status line reading those prints `weekly N/A | 5h N/A` while swapdex holds a reading from a minute ago - the usage disappears exactly when the proxy starts carrying the turns. It now emits `kilo (you@example.com) - 5h 83% | 7d 2%`. No request is made; a status bar redraws constantly and cannot wait on one. A window nobody has measured is omitted rather than shown as a placeholder.

## [0.83.0] - 2026-08-21

### Changed
- **A switch confirms itself.** `serve rnd` printed the destination and two lines of explanation and said nothing about the account, so every switch was followed by `ls` to see whether it took and `usage` to see whether that account had room. It now answers both at once: `now rnd (rnd@example.com) - 68% of the week left`. A window nobody has read stays unmentioned rather than being reported as a number, and a spent account reads `no week left` instead of `0% left`.
- **A name that matches nothing shows the names that do.** A typo answered "no account named 'alicee' - `swapdex ui` lists them", sending the reader to open another screen to read four words. It now says `did you mean 'alice'? (also: bob)` for a near-miss, `you have: alice, bob` otherwise, and points at `swapdex add` when nothing is saved at all.

## [0.82.0] - 2026-08-21

### Fixed
- **A slot-only account shows whose login it is.** Identity was read from the saved snapshot only, so an account that exists as a slot and was never snapshotted listed with an empty name column - the row was there and switching worked, but nothing said which login it was, leaving a switch to it impossible to verify. Its own `.claude.json` answers when no snapshot does; the snapshot still wins when both speak, since that is what the profile was saved as. A slot holding no config at all still shows blank rather than a guess. Verified against a real machine's store: `personal` was blank on 0.81.0 and names its own login now.

## [0.81.0] - 2026-08-21

### Fixed
- **`ls` lists slot accounts too, so every switchable account has a row.** It listed saved snapshots only. On a machine whose accounts live as slots, `serve personal` moved the turns correctly and there was no row for `personal` at all - so the mark naming the payer had nowhere to appear, and two of three switches looked like they did nothing. Verified against that machine's real store layout: `bureau`, `personal` and `codex-main` were missing from the listing and are there now.

## [0.80.0] - 2026-08-21

### Changed
- **`ls` names the account that PAYS, so a switch is visible where it is checked.** `serve rnd` said "turns -> rnd" and then `ls` starred a different account - the one holding the login on disk - with the paying account named nowhere. Both facts were true and only one was shown, so switching read as not having taken, which is what its owner concluded repeatedly over a day. The paying row now ends in `<- pays`, and the star keeps meaning what it always did: which account the tool is signed in as.
- The mark appears even when the payer is also the signed-in account. Suppressing it there meant that of three accounts, switching to one of them produced no visible change at all - which reads as that one switch failing.

## [0.79.0] - 2026-08-21

### Fixed
- **A refusal is retired when the credential that earned it is replaced.** A recorded 401/403/429 was cleared two ways - enough time passing, or a later success - and neither covers the thing that actually resolves an auth refusal: the token being refreshed. The old refusal outlived the credential it was about, so an account that had just been re-authorized went on being skipped for a reason that no longer existed, until the lapse timer happened to run out.
- **A 429 that is about to be retried on the same account no longer marks that account as refusing** (Codex path). `note_outcome` ran inside the retry loop, so a momentary throttle stamped the account before the retry had even happened. A successful retry overwrote the stamp, but a round ending any other way left an account sidelined for having been briefly slow. Only the verdict that ends the round is about the account. The Claude path already recorded after the loop and was correct.

Both were found by taking the fixes another multi-account proxy had been making (jung-wan-kim/teamclaude, 134 commits of nothing but `fix` over its upstream) and checking each one against this code. Eight of its ten lessons did not apply or were already handled here - notably its `_403Strikes` counter class of bug, where concurrent requests count one blip N times into a permanent park, cannot arise from a single timestamp.

## [0.78.0] - 2026-08-21

### Changed
- **`swapdex shim` pins the proxy address in `~/.claude/settings.json`, so reaching it no longer depends on winning the PATH.** The shim only fires when its directory comes first, and on a real machine another `claude` sat ahead of it - so the proxy went unused and `serve` silently changed nothing, on two machines, for a day. Every competing proxy-based switcher (cc-switch, claude-code-router, codex-pooler) writes the base URL into the tool's own config instead, which no PATH ordering can undo; swapdex was the outlier in trusting the PATH. Verified end to end by switching three accounts through the real `claude` binary with the shim deliberately bypassed.
- It refuses to pin when no service keeps the proxy alive, and says so: a pinned address with nothing behind it stops `claude` from starting, which is worse than switching being a no-op. Existing settings are copied to `settings.json.swapdex-bak` and rewritten atomically - that file holds the user's model, hooks and permissions.

## [0.77.0] - 2026-08-20

### Fixed
- **`rm --tool` no longer unregisters the whole account.** The slot branch ran before the flag was read, so on a name that is BOTH a slot and a profile - the normal case - `rm kilo --tool gemini --yes` stopped managing `kilo` entirely instead of dropping one login. The opposite of what was asked, and destructive. Naming a tool now means "drop that tool", whatever else the name refers to. Caught on the first real use of the feature, one command after shipping it.

## [0.76.0] - 2026-08-20

### Added
- **`swapdex rm <name> --tool <tool>` drops one login from a profile, keeping the rest.** `add` defaults to every tool, so signing into Codex sweeps in whatever else happens to be logged in - and there was no way to take one back out short of deleting the whole profile. A profile ended up carrying Gemini and Antigravity logins its owner never asked swapdex to manage, which then went stale and nagged about tools he does not use. Dropping a tool that is not there is reported plainly rather than treated as an error.

### Fixed
- `ls` can now say who PAYS when that is not who the tool is signed in as. The mark showed the account whose login sits on disk, so after switching the payer the list went on starring the old one - true and misleading at once, and it read as the switch having failed.

## [0.75.0] - 2026-08-20

### Fixed
- **A proxy started in the background keeps a log.** It sent stdout and stderr to `/dev/null`, so on a machine where the shim starts it - the normal case - nothing recorded which account served which turn, or why the proxy failed to start at all. That silence is what made a real switching bug undiagnosable: three wrong conclusions before a log was added by hand. Each tool writes to `logs/proxy-<tool>.log` under the store now; a log that cannot be opened still lets the proxy start, because being unable to record is bad and being unable to serve is worse.

## [0.74.0] - 2026-08-20

### Fixed
- **The stale hint says what to do, and that the account still works.** It used to read "re-run `swapdex add --update <name>` while logged in to refresh" - which re-saves a profile FROM a live login, and is no help when the login itself is what lapsed. The tool has to be signed into, and which tool depends on which one is stale. It now names them and says so: `(antigravity, gemini: run that tool once and sign in ...)`. And it adds the part that was missing entirely - `(the account still serves claude-code, codex - a stale tool does not hold the others back)` - because a lone marker beside an account reads as "this account is broken" when its other tools are working perfectly well, which is exactly the confusion it caused.

## [0.73.0] - 2026-08-20

### Fixed
- **A restart no longer freezes the proxy on whatever it last rotated to.** The choice to prefer an explicit `serve` over a leftover rotation only applied once the proxy had ALREADY seen that pointer, so the first request after a restart handed the turn to the stale rotation - and every request after it, because the pointer never "changed" again. On a real machine `serving` named one account for half an hour while every single turn went to another, which reads exactly like switching accounts being broken. A pointer this proxy has never seen now counts as new.
- **`swapdex shim` says when it is being shadowed.** It checked only whether its directory was ON the PATH and reported "a plain `claude` goes through it" - while an earlier entry held the name, so the shim never ran, the proxy was never used, and `swapdex serve` silently changed nothing. The install claiming success is why nobody suspected the PATH. It now names the directory that wins and prints the export that fixes it.
- A test pinned a reset time as a fixed future stamp; that time arrived, the cache correctly dropped the expired window, and the test failed on no defect at all. It is relative to now.

## [0.72.0] - 2026-08-20

### Fixed
- **A stale login names the tool it belongs to, instead of condemning the account.** A profile holding four logins was marked `(stale)` whole because its Gemini token had not been refreshed in 37 days - while the Codex login added minutes earlier answered the server perfectly well at 92% used. The row said "unusable" about an account that worked, and its owner reasonably read it as the add having failed. It now says which: `(gemini stale)`, or `(gemini stale, codex expired)` when there is more than one. One tool going stale is not the account going stale.

## [0.71.0] - 2026-08-19

### Fixed
- **Renaming a Codex account actually renames it.** `rename` looked the account up in Claude'"'"'s registry only, so a Codex slot was never found: the saved snapshot took the new name and the slot kept the old one. The machine then had one account answering to two - `swapdex ls` saying `codex` while the registry still said `A` - and anything reading the registry went on using a name the user had already changed. It searches every tool now. `rm` had been fixed for the same reason and `rename` had not.

## [0.70.0] - 2026-08-19

### Fixed
- **A window the server never reports is no longer called unused.** Codex publishes only a weekly window - `secondary_window` comes back null every time - and the empty session column said `not started`, which is a CLAIM: the window exists and you have not touched it. True for Claude, whose 5h window begins on first use; false for Codex, where it read as room beside an account the owner had just watched run out in Codex itself. It says `not reported` there now. swapdex still cannot see that limit; it no longer pretends the silence means anything good.
- **Codex accounts kept as snapshots are read too.** `swapdex quota` walked slots only, so a machine whose accounts are saved snapshots got no Codex section at all - not a number, not a heading, no reason. Found on one where `swapdex ls` listed three Codex accounts and `quota` said nothing about any of them. Each account is now read from wherever it lives, and one that cannot be read says why.

## [0.69.0] - 2026-08-19

### Fixed
- **The dashboard marks the account that is actually paying, not the one you asked for.** Pressing Enter records a choice; whether it takes is a separate question, and with auto on the proxy sends each turn to whichever account can serve. On a real machine `rnd` was chosen at 13:45 and every turn afterwards went to `bureau` - because rnd refuses on overage despite 95% of its windows being free - while the row said `rnd active 95% left` for half an hour. The ask still wins at first, so the key feels immediate instead of lagging a turn; but once the proxy has served someone ELSE since the ask, the ask demonstrably did not take and the mark follows what is happening. Decided from the two records timestamps: the ask is written when you pick, the proxy writes when it forwards.
- **And it says why.** The chosen account row now carries `asked for rnd - it cannot serve, so turns are going to bureau`. Resolving the disagreement silently would leave you looking at an account you did not pick with no idea how it got there.

## [0.68.0] - 2026-08-19

### Removed
- **`swapdex continue`**, added earlier the same day and made pointless hours later by sharing the history. It carried one conversation at a time into another account'"'"'s store; with every account reading one store there is nothing to carry, and it fails outright on the setup swapdex now creates - `already migrated: ... already exists`. It was the symptom being treated one conversation at a time. Switching accounts is `swapdex use`, and every conversation is already visible from wherever you land.

### Fixed
- **A switch no longer warns that conversations will go out of view.** That warning was true and useful when each account kept its own history; it is false now, and a warning that has stopped being true is worse than none, because it teaches a rule the tool no longer follows. An account that has NOT been repaired yet still says so, and names `share-history` as the fix - silence there would be the same failure in reverse.

## [0.67.1] - 2026-08-19

### Fixed
- **`share-history --dry-run` no longer does the thing it is previewing.** The count of conversations to carry was taken by actually copying them, so the preview said "4 conversations" and the real run that followed said "0" - the first had already done the work. A preview that changes what it previews is worse than none: its answer is only true the first time it is asked. It counts and writes nothing now, and gives the same answer however often it runs. Nothing was lost when this fired on a real machine - the files were ones the merge would have copied anyway, and it never overwrites or deletes - but the command did not do what it said.

## [0.67.0] - 2026-08-19

### Fixed
- **Every conversation is reachable from every account.** A transcript carries no account or organisation identifier anywhere in it - so it belongs to the person, not to whichever account happened to pay for those turns. Slots kept their own `projects/` (Codex: `sessions/`), so `swapdex use B` made every conversation started on A vanish from `claude --resume`: not lost, but invisible, which for a resume list is the same thing. That defeats the point of the tool, where switching accounts is meant to change who PAYS and nothing else. Transcripts are shared across slots now, alongside settings. The credential and the file naming the account stay per-slot, as they must.
- **`swapdex share-history`** repairs accounts made before this. It carries over the conversations a slot held alone, then points it at the shared store. Nothing is deleted: an entry already shared is never overwritten, the copies are copies rather than moves so a half-finished merge leaves every original readable, and the slot own directory is renamed aside rather than removed. `--dry-run` says what it would touch.

## [0.66.0] - 2026-08-19

### Added
- **`swapdex continue` - hand the conversation you were in to an account that still has room.** The proxy already moves a RUNNING session between accounts; this is the other case, where the turn is over and you are out. It picks the account with the most left (never the one you are on - a handoff to yourself changes nothing), carries the conversation into that account's own store, switches to it, and prints the resume command. Under the slot model each account has its own `CLAUDE_CONFIG_DIR` with its own `projects/`, so continuing elsewhere means crossing that boundary; sessionwiki does the carrying, which is why this orchestrates rather than implements. `--account` picks the target by hand, `--dry-run` says what would happen and changes nothing. Nothing is silent: a step that cannot run says so and leaves the account as it was, rather than letting the next step look like it worked. Needs sessionwiki 0.23+ (`migrate --config-dir`), and says so if it is missing. Accounts with no usage reading are not offered - absence is not an offer.

## [0.65.5] - 2026-08-18

### Fixed
- **A 429 now counts as a refusal.** The refusing list was assembled from two witnesses that both miss it: the `anthropic-ratelimit-unified-*-status: rejected` header, which a 429 from this API does not carry, and the sideline set, which holds only 401 and 403. So the commonest refusal there is went unrecorded and its account kept reading as fine. A third witness reads the stamps - when this account last refused, and whether anything has gone through since. It lapses like the window it came from, so one 429 cannot mark an account for the life of the proxy, and a turn that succeeds clears it at once.
- **A rewritten request that the server calls malformed is retried as the client wrote it.** swapdex changes a request body in two places - it aligns the account identity, and past the wall it may ask for a fallback model instead of the one requested. Both are guesses about what the server will accept, and when the answer is 400 or 422 the rewrite is the first suspect. The client's own body is known-good by construction, being what would have been sent with no proxy at all, so one try is spent on it before handing back a failure. Once only, and only for a refusal about the REQUEST: a 429 is about quota and a 5xx is the server's own trouble, and re-sending either would change nothing while hiding what happened.

### Added
- **A remembered Codex reading carries why the account is refusing.** Codex states `rate_limit_reached_type` on the same response as its windows and it was being parsed and dropped, leaving a row able to report a refusal but not what would clear it - the whole value of the field. It is stored with the numbers now, in the account's own words including who can act on it, and survives a restart along with them.

## [0.65.4] - 2026-08-18

### Fixed
- **"(on credits)" is only said when credits are actually carrying the account.** The usage endpoint reports that extra usage is ENABLED - a setting - and that was being printed as though it described what the account was doing. So an account serving normally with 88% of both windows left read `5h 88% left · 7d 86% left (on credits)`, which suggests either an account in trouble or a bill being run up, when neither was happening. Credits become load-bearing only once a window is spent; until then the account is on its plan and they have not been touched. The dashboard already worked this way - this brings the proxy's usage line in line with it.

## [0.65.3] - 2026-08-18

### Fixed
- **"(on credits)" stops flickering back onto an account that is refusing.** A refusal record lapses on purpose - a rate limit is a window, not a verdict - but the label was coming back with it. On a real machine one account read `refusing turns`, then `(on credits)`, then `refusing turns` again within a few minutes, and in the middle of that it offered a way through that had already been tried and refused. The label now waits for a turn that actually goes through: the proxy remembers when each account last refused and when one last succeeded, and only a success since the last refusal restores the promise. The credits reading comes from the usage endpoint, which describes a setting; the refusals come from turns that were really attempted. When they disagree the turns win.
- **A refusal counts even when it names no window.** The refusing list was built only from `anthropic-ratelimit-unified-*-status: rejected`, and a 429 from this API carries none of those headers at all - so most refusals were never recorded as such. Accounts held out of rotation after a refusal are counted too now. Where both sources know, the one that names the window wins, since "refusing turns (overage)" and a bare "refusing turns" send the reader to different places.

## [0.65.2] - 2026-08-18

### Fixed
- **"Every account is past the threshold" is no longer said about accounts that have plenty left.** When nothing else can take a turn, the rotation filter has rejected each candidate for one of six reasons - disabled, sidelined by a refusal, out of quota, past the threshold, no readable token, or too close to be worth the move - and all six were reported as the threshold. On a real machine that printed `every account is past the threshold` while one account sat at **97% left**, refusing because its organisation's usage credits were at zero. That sends you to a quota page where nothing is wrong. The reason is now taken from the measurements: only when every other measured account really is above the line does it say so; otherwise it says they are refusing. Accounts that could not be measured are left out of the judgement rather than counted as spent - not knowing is not evidence.

## [0.65.1] - 2026-08-18

### Fixed
- **Streaming answers no longer break partway with "Connection lost mid-response".** The HTTP client this proxy uses negotiates gzip and DECODES the body on the way in, so what reaches the client is plain bytes - but the upstream's `content-encoding: gzip` was being echoed along with them. The client then tried to gunzip text that was already text, and the stream died mid-answer. Claude Code reported it as `API Error: Connection lost mid-response. The response above may be incomplete.`; the proxy log recorded the same event as `gzip decompression failed`. It struck only when upstream chose to compress a response, which is why it came and went. The label is dropped now, along with `content-length`, since both describe bytes that no longer exist by the time the client sees them. Filtered separately from the upward direction, where a client may legitimately send an encoded request body that this proxy passes through untouched.

## [0.65.0] - 2026-08-18

Codex does send its quota on the response headers. Measured through the proxy
on a real account, and the verbatim headers are now the fixtures these tests
run against.

### Fixed
- **A window of zero minutes is not a window.** Codex sends the whole `secondary` set zeroed on an account that has no session window - `x-codex-secondary-window-minutes: 0`, `-reset-after-seconds: 0`, `-reset-at:` empty - and 0.64.0 read that as a real window at 0% used. It went to disk as `five_h: 0.0` and would have drawn a 5h gauge reading `100% left` for something that does not exist, the moment the endpoint was throttled or the machine offline. Guarded on both paths, header and endpoint, so the phantom cannot return through the other one.
- **A spent Codex account is still remembered.** The cache discards readings pinned at the ceiling, a rule that exists for one Claude-era bug where `utilization` was misread as a fraction and every account above 1% clamped to exactly 100. Codex never had that bug, and the rule was throwing away the reading you most need - a spent account's - leaving its row blank rather than saying it is out. Scoped to Claude, where the misread happened.
- **Credits seen on a response are remembered with the numbers.** Without it a full window flipped the row back to "spent" between live reads, on an account that was still answering turns because its credits carried it.

- **A refusal says why.** A non-2xx reached the log as three digits and nothing else, so a 400 the user saw as "API error" had no explanation anywhere on the machine - and 25 of them were sitting in a real proxy log with no way to tell what the API had objected to. The API always sends a reason; it was simply never read. Only ERROR bodies are read, and they are handed to the client untouched: the body is buffered and the reader replaced with one over the same bytes, so nothing is taken away from the client to gain the log line. A success is never buffered, since that would hold a whole streamed conversation in memory to report nothing.

### Added
- **The response carries more than its windows, and all of it is read now.** `x-codex-plan-type`, the credit flags and balance (`x-codex-credits-has-credits` / `-balance` / `-unlimited`, written capitalised the way Python prints a bool), and **the per-model limits** under their own ids - `x-codex-bengalfox-primary-used-percent` beside the plan's `x-codex-primary-used-percent`. That last shape was documented in 0.64.0 as one this code had never seen and would not guess at; it has now been seen, so it is parsed. Ids are discovered rather than listed, matched on the `-used-percent` suffix so `x-codex-primary-over-secondary-limit-percent` - which also ends in `percent` and shares the prefix - cannot invent a limit on every response.

## [0.64.0] - 2026-08-18

### Added
- **A Codex account is asked for its own usage instead of being inferred from.** Until now a Codex account's numbers came only from the `rate_limits` blocks Codex happens to write into its transcripts, which meant a home with no transcripts had no row at all - a saved account that has not been driven through this machine was a permanent blank, and one on this machine sat at 16% remaining without ever saying so. `chatgpt.com/backend-api/wham/usage`, asked with the account's own token, answers per CREDENTIAL and names itself: `email`, `plan_type`, the windows, the per-model limits, the credit balance, and `rate_limit_reached_type` when it is refusing. So attribution stops being an inference. The live answer wins where there is one; the transcript still answers when the endpoint is throttled or the machine is offline, and a throttled endpoint falls back rather than blanking the row - it says nothing about the account behind it. Same discipline as `swapdex quota`: read-only, curl with its config on stdin so the token never reaches `ps`, an honest User-Agent, and no HTTP client added to the dependency graph. The `chatgpt-account-id` header is omitted when the saved id is one of Codex's `email_`/`local_` placeholders, which the endpoint rejects outright. Found by reading icoretech/codex-pooler, which uses the same endpoint. Two sibling paths, `/backend-api/codex/usage` and `/api/codex/usage`, answer 403 and are not used.
- The response also settles a question that was open: it reports `secondary_window` as null, so Codex genuinely publishes only a weekly window today. The 5h gauge is empty because there is nothing to put in it, not because swapdex fails to look.
- **The proxy reads a Codex response's own quota headers.** `x-codex-primary-used-percent` / `-window-minutes` / `-reset-at`, the `secondary` set, and `x-codex-rate-limit-reached-type`, taken off responses the proxy is already carrying. This costs nothing - no extra request - and the reading belongs to the account that SERVED the turn, so unlike a transcript there is nothing to attribute. It exists because the other two sources fail in different places: the endpoint needs the network and can be throttled, and a transcript is bound to a home rather than a credential. Whether Codex actually sends these headers is undocumented and had never been checked here - swapdex only ever looked for `anthropic-ratelimit-unified-*` - so the first one to arrive says so in the proxy log, once, and their absence stays visible as that line never appearing. A response carrying none of them leaves the remembered reading alone rather than overwriting it with a blank, and a percentage arriving without its window length is discarded rather than guessed into a column. Only the plan windows are read; per-model limits are documented as arriving under their own `x-<limit-id>-*` names, but none has been seen here and a parser for an unobserved shape is a guess.
- Between the two local sources - what the proxy saw and what a transcript says - the NEWER one answers, rather than a fixed rank. Both are honest; the stale one is simply older. A live endpoint answer still outranks both, being taken just now.

- **Everything the endpoint says is now shown, not just the windows.** The identity, plan, credit balance, per-model limits and refusal reason were parsed and tested while nothing displayed them. A Codex row now carries the plan it never had (`work@example.com [pro]`), and when the account keeps serving on credits its full window stops reading as the end of it. A refusal is named in the account's own terms, including who can clear it - `workspace credits spent - its owner has to top them up` sends you somewhere different from `out of quota`, and a reason nobody has words for is shown verbatim rather than swallowed. `swapdex quota` grows a Codex section for what a one-line row cannot hold: a bar per window, the per-model limits under the names the endpoint gives them, the credit balance, and the refusal. Labels there are padded to the widest of the account's own, since a per-model name runs far past the width `7d` needs and unpadded bars step sideways down the block.
- **A row says so when the server disagrees with it about whose account it is.** A Codex row is labelled from the home's saved `id_token`, which cannot know the server thinks otherwise - and that gap is the shape of the mix-up where signing in as one account leaves another connected. The live answer wins and the disagreement is stated beside it: `actually-c@example.com [business] (saved as saved-b@example.com)`. It goes in the identity column rather than the status word, because a home that disagrees still serves turns perfectly well - the doubt is about the name, not the account.

### Fixed
- `swapdex quota` on a machine with no Claude accounts printed a note about Claude and stopped, showing nothing about the Codex accounts it did have.

### Changed
- Remembered readings are kept per tool (`codex-quota-cache.json` beside the existing `quota-cache.json`). Slot names are unique only within a tool, so one flat cache would let a Codex `work` overwrite a Claude `work` and show one account's windows under the other's name. Claude's file keeps its name, so an upgrading install loses no history.

### Fixed
- **A Codex usage reading is credited to the account it was read from.** Codex writes its rate limits into the transcripts under a home directory, and swapdex was captioning each reading with whoever the switch timeline said was PAYING at the moment it was written. Those are different questions, and on a machine where one account serves while another's home holds the sessions they gave different answers: an account whose home holds no transcripts at all was shown carrying real numbers, while the home holding every one of them showed none. A reading found in a home belongs to that home. It stays the fallback source now that the account can be asked directly, and the rule still holds for it. What upstream will not do is name the account in the transcript; openai/codex#16323 asked for that and was declined.

## [0.63.0] - 2026-08-14

### Fixed
- **An account that is refusing is not labelled as running on credits.** The usage endpoint answers that question from `extra_usage.is_enabled` and `spend_limit_reached` and carries no BALANCE, so an organisation whose pre-purchased credits have run to zero still reports extra usage enabled and under its cap. A real account printed `(on credits)` on the same line as `refusing turns (overage)` - one half promising a way through, the other reporting that there is none. An observed refusal wins: the endpoint describes a setting, the refusal is what happened to a request.

## [0.62.0] - 2026-08-14

### Fixed
- **A refusing account says which window closed.** The response names it, and the request log printed it, but the account report - the place you look to understand your accounts - said only "refusing turns". Beside "96% left" that reads as a contradiction, and it sends you to the quota page when the block is not about quota: `rnd 5h 96% left, 7d 90% left - refusing turns (overage)`. One word separates "you are out of quota" from "something else is stopping this account", and they are fixed in different places.

## [0.61.0] - 2026-08-14

### Fixed
- **A dead end says which kind it is.** Two situations reach it and they are not the same news: every account past its threshold, or every account refusing this turn whatever their windows say. Only the first had words, so three accounts sitting at 98-100% left - all refusing because an organisation's overage budget was spent - were reported as "past the threshold", with the three lines contradicting it printed directly above. It is also said once per episode now rather than on every turn.

### Changed
- **Four helpers that nothing called were removed.** Each had been superseded by something that answers the same question better, and each still carried passing tests - `codex_limits::latest` (a fixed `~/.codex` where `for_slot` takes the slot), `refresh::needs_refresh` (five minutes of slack where the serving path already asks through `slot_token_expired` and `has_usable_login`), `pick::rotate_target` (rejection only, where `next_usable` also weighs identity, login and disabled), and `quota_cache::age_secs`. Ten green tests between them, none exercising anything the product does; the contracts worth keeping were re-pointed at the live functions rather than deleted with the dead ones.

## [0.60.0] - 2026-08-13

### Fixed
- **Codex's `/status` says which account is paying.** With a custom `model_provider` configured Codex drops its account section entirely, so running through the proxy costs you the only place that answered "which account am I on". The shim already put the payer in the provider name - the one field Codex still prints - but it put the SLOT NAME: `swapdex: work`. A slot name is a label its owner chose. It carries the account now: `swapdex: work (work@example.com)`.
- **And where the session actually lives, when that is somewhere else.** swapdex keeps two pointers on purpose - `serve` decides who pays, `use` decides where new sessions live - and with one field to show, a session billed to `work` while its history piled up in `codex-main` read as though it were running as `work`. The home is named only when the two differ: `swapdex: work (work@example.com) - home: codex-main`.
- **Reset times always show minutes.** Dropping them on the hour reads the way a person speaks - `3pm` - but these sit in a column, and a three-character time beside a six-character one leaves a hole that reads as a broken layout.

## [0.59.0] - 2026-08-13

### Fixed
- **A window with no reset yet keeps its column.** The five-hour window starts on first use, so an account that has not touched it has no reset time to show - and rendering that as nothing pulled everything after it left on that row alone, putting its 7d block several columns ahead of the rows around it. The slot now holds its width across the whole frame and says `not started`, so the reason for the blank is on screen instead of being left to the reader.
- **A benched account is announced once, not every turn.** A `serve` pointer naming an account that has been benched redirects every turn to the same place, and the line saying so printed on every one of them until nobody read any of them. It is said once per episode now - again when the destination changes, or after a turn goes through without redirection, because a bench that came and went is news the second time too. The opposite mistake was the previous one: that path used to say nothing at all.
- **The reset time no longer reads as part of the gauge.** It sits outside the bar, but only one space away, and the gauge ends in a dark track cell - so the time butted against it and read as though it were inside, which is the confusion moving it out was meant to end. Two spaces now separate them.

## [0.58.0] - 2026-08-12

### Fixed
- **A row no longer says "no login" beside its own live usage figures.** The dashboard asked the question two different ways: slot rows through the reader that knows a Keychain which will not open is not an account nobody signed into, profile rows through the wrapper that throws that distinction away. An account with both a profile and a slot of the same name keeps only the profile row, so the lossy answer was the only one shown - `rnd` read as signed out while reporting 100% and 94% left. Both now ask through one helper, and the distinction itself is pinned by a test that can run off a Mac.

## [0.57.0] - 2026-08-12

### Fixed
- **The proxy's usage line says what is LEFT, like everything else.** It printed the percentage USED, with no word - so `5h 0%` meant a full window and read as an empty one, while the dashboard gauge beside it said `62% left` and `swapdex quota` said `39% left`. One tool cannot hold two conventions and expect either to be trusted. Every window now reads `5h 100% left, resets 1:47pm`. The conversion happens at the edge, so every decision inside still reasons about usage.

## [0.56.0] - 2026-08-12

### Fixed
- **A restart no longer asks about every account at once.** The proxy started with nothing remembered, so every account was due immediately however recently it had been read - and several arriving together is exactly the burst the usage endpoint throttles. Three service restarts in an afternoon put every account on a real machine into "usage endpoint throttled" simultaneously, which also means the threshold cannot apply and preemptive rotation stops. It now starts from the readings on disk, whose recorded age survives the restart: an account read moments ago is not asked again, one read an hour ago is. Windows that have since turned over were already dropped on load, so nothing stale is carried forward as current. Each round writes back what it actually read, leaving carried-over values with their original age rather than restamping them as fresh.

## [0.55.0] - 2026-08-12

### Changed
- **The dashboard gauge holds one reading; the reset time sits beside it.** Crammed inside, `62% left 6d` read as two quantities of quota, and it forced the bar wide enough to hold a sentence. Outside, there is room: `5h [ 62% left ] resets 1:47pm   7d [ 27% left ] resets Tue 9am`. The bar is back to its natural width, the two numbers can no longer be mistaken for each other, and a narrow terminal drops the word, then the time, while the readings always survive.

## [0.54.0] - 2026-08-12

### Changed
- **The proxy reports each window separately, with its own reset time.** It used to print one number per account - the larger of the 5h and the 7d - and one reset, the sooner of the two. Those answer different questions: the 5h says when this afternoon frees up, the 7d says which day the account is out until, and a single number answered neither. Both now appear, each with the time it returns.
- **That report is one account per line.** Two windows and two reset times ran a joined line past 150 characters, which defeats the point of printing it; names are padded so the readings form a column, the way `swapdex quota` already lays them out.

## [0.53.0] - 2026-08-12

### Changed
- **Reset times are clock times everywhere, not countdowns.** `62% left 6d` on the dashboard read as more quota - a second bare number beside a percentage does. A time cannot: `5pm` is unmistakably a time, needs no word to be understood, and is shorter than the countdown it replaces, which is what lets it fit at all. `swapdex quota` moved the same way: it prints once and may be read, scrolled back to, or piped long afterwards, and a countdown is true for one second while the time it names stays true. Both first-party CLIs (Claude Code, Codex) show resets this way and neither ships a countdown anywhere.
- **The dashboard's gauge widens when the terminal allows**, so the reset can appear at all. It was capped at 12 columns - too narrow for anything but the percentage - which is why 0.52.0's attempt to name the countdown never reached the screen. Where there is no room the reset is dropped rather than shown bare; the reading always survives.

## [0.52.0] - 2026-08-12

### Changed
- **A reset countdown says that it is one.** The dashboard drew `62% left 6d`, and a second number beside a percentage with no word attached reads as more quota - it is the time until that window comes back. The word goes in whenever the bar can carry it, and the bare countdown only stands in on a bar too narrow for it. Every tool surveyed writes the word: Claude Code `Resets 5am`, Codex `(resets 09:25)`, teamclaude `reset 30m`.
- **The proxy's usage line names when a spent window returns.** It carries a clock time rather than a countdown, because that line is written once and read later - a countdown printed into a log is right for a second and then overstates the wait by however long ago it was written. Same-day stays bare (`resets 3pm`); anything further carries its day. It rides along only for a window actually at its limit: until then it is a number nobody acts on, and a line nobody reads is worse than a line missing a detail.

## [0.51.0] - 2026-08-11

### Fixed
- **doctor stops concluding that an account name and its login are different accounts.** It read an organisation in `.claude.json` beside a `max` or `pro` credential and declared the two belonged to different people, then told you to sign in again. The data cannot support that: someone in an organisation may hold a personal plan, which is an ordinary setup, and the credential carries no account identifier at all - only a plan name and scopes - so nothing local can tell one account from two. It now states what it sees, says plainly when that is normal, names the check that settles it, and is not counted among the problems. A problem list that includes maybes is one people stop reading.

## [0.50.0] - 2026-08-11

### Fixed
- **A supervised proxy takes the port back instead of restarting forever.** A proxy the shim started outlives its shell, is reparented to launchd, and keeps the port. The service agent then cannot bind, exits 1, and `KeepAlive` restarts it into that same failure for as long as the machine is on - 166 times on a real Mac before anyone looked. When the port is held by another swapdex proxy for the SAME tool, the new one now displaces it and binds. Anything else on that port belongs to someone else and is left alone, so a genuine conflict still surfaces as an error rather than a silent takeover.

## [0.49.0] - 2026-08-11

### Fixed
- **The dashboard names the account that actually serves.** A saved snapshot is a copy nothing refreshes - the slot answers for the account - but it carries credentials, so it read as "signed in" and took the row from a live slot that needed one. On a real machine that showed `claude`, a snapshot from weeks earlier, while the slot `personal` sat unnamed and unsigned-in: the one account needing attention was the one hidden. A slot now outranks a snapshot outright rather than as a tiebreak, and the row still borrows the label from whichever half knows the email, so a never-signed-in slot is not shown nameless.
- **The proxy says when a benched account sends the turn back.** After the threshold moved the session and the new account reported a spent window, every following turn fell back to the original account through the quietest path in the proxy - no line, turn after turn, directly under one saying that account was near its limit.

## [0.48.0] - 2026-08-11

### Fixed
- **An account that is refusing turns no longer reads as a reserve.** A percentage is what an account's windows say; whether it will actually take a turn is what its last answer said, and those can disagree. On a real machine the usage line read `rnd 0% (on credits)` two lines below rnd's own replies saying its overage was spent - so the threshold handed rnd the session, rnd refused twice, and the session came straight back to an account at 98%. The rotation was right; only the line describing it was wrong, and it promised a fresh account that did not exist. The measurement is still shown, with what the account is actually doing next to it.

## [0.47.2] - 2026-08-11

### Fixed
- **An account is named once on the usage line.** A number carried over from an earlier round and a failed re-read this round were both printed, so one account appeared twice and the line contradicted itself - `bureau 89% (on credits), bureau (usage endpoint throttled)`. An account that has a number keeps it: a failed re-read does not erase what was already known, which is also what lets the threshold keep working across a throttled round.

## [0.47.1] - 2026-08-11

### Fixed
- **"login not readable" now says which of the two it is.** The measurement path was still asking through the lossy reader, so a keychain that will not release a secret to this process and a slot with nothing signed into it printed the same words - and their remedies are opposites (fix the environment, versus sign in). It asks for the reason now, the same way `swapdex quota` already did.

## [0.47.0] - 2026-08-11

### Fixed
- **The proxy says which account it could not measure, and why.** Every failed usage read was dropped by one `if let Fetch::Ok`, and two checks before it skipped without a word, so a throttled endpoint, a token that had lapsed, and a login that could not be read all produced the same thing: the account vanished from the `usage:` line, and a partial round read exactly like a complete one. That silence is not cosmetic - an account with no measurement cannot be held to the threshold, so the one that quietly disappears is the one that stops stepping off before it hits a wall. On one real machine that was the account actually serving. The lapsed-token case is worth naming on its own: serving renews a token on the way past and measuring does not, so an account answering 200s all day can still be unmeasurable.

## [0.46.0] - 2026-08-11

### Added
- **`swapdex doctor` says when two slots hold the same login.** Two directories can carry one account, and nothing on screen said so - the fleet reads as more accounts than exist, and a rate limit hit on one applies to its twin. It is stated rather than counted as a problem, because keeping two directories for one account is a fair thing to do as long as you know that is what you have. A slot whose identity cannot be read is never grouped: two unknowns are not evidence of one account.

## [0.45.0] - 2026-08-11

### Fixed
- **A spent account no longer hands the turn to its own twin.** One account can sit in two slots - two directories, one login - and everything about rotation was keyed on the slot NAME while a rate limit belongs to the ACCOUNT. So when one hit the wall, the next turn went to the other, which is behind that same wall: a rotation that looked like one and bought nothing but a second refusal and a round trip. Slots that share an account uuid are now ruled out together. An identity that cannot be read rules nothing out, because unknown is not the same as spent - otherwise the first refusal would bench every remaining account at once.

## [0.44.0] - 2026-08-09

### Fixed
- **`swapdex quota` no longer reports a locked keychain as a missing login.** Reading a Keychain secret needs an unlocked login keychain, which a remote or non-interactive shell does not have. That refusal was collapsed into the same "no saved token" line printed for an account nobody has signed into, so over ssh every macOS account read as having no login - and what that implies is to go sign in again, to accounts that were signed in the whole time. The distinction already existed one layer down; quota was discarding it.

## [0.43.0] - 2026-08-09

### Fixed
- **doctor no longer calls a correct shim setup broken.** A shell that never reads your shell profile - a script, a cron job, `ssh host cmd` - has no shim directory on its PATH, and doctor reported that as the shim not taking effect, printing as the fix the very line already sitting in the profile. The same wrong message appeared in a terminal that started before `swapdex shim` edited that profile. doctor now separates three states - active here, set up but not on this shell's PATH, and nothing configuring it anywhere - and only the last is counted a problem. The check is scoped to the shim directory in question, so a profile that set up a different store cannot excuse a real finding.

### Changed
- **The release script takes the version from `Cargo.toml`.** It used to default to its own `package.json` version - a field the script rewrites on every publish - so a bare re-run after a release tried to publish that same version again and npm refused. One source of truth is what keeps the four channels from drifting apart.

## [0.42.0] - 2026-08-09

### Added
- **`swapdex export` / `swapdex import` set up a second machine without redoing it by hand.** Export writes the shape of your setup - account names, which tool each belongs to, and your rotation settings - and import re-creates it somewhere else. What it deliberately does NOT carry is a login, or even a path: a file that can hold a token is a file that eventually gets pasted into a chat window, and swapdex exists to keep credentials where they already are. Each account still signs in on its own machine. An account already present is left alone rather than overwritten, because the local one is the one with a login in it and the incoming file has none; `--dry-run` shows what would be created first.

## [0.41.0] - 2026-08-09

### Added
- **The dashboard adds the accounts up for you.** Each tool's heading now carries what the whole group comes to - `2/3 ready · 47% left` - so the question a dashboard exists to answer is answered before the per-account detail. It sits on the heading line that was already there rather than costing a row per tool, and it says nothing at all when a group has one account, because restating the line below it is noise. An account past its window but carrying credits still counts as ready, and one nobody has measured is not reported as empty - an unread gauge and a spent account must not read the same.

## [0.40.1] - 2026-08-09

### Fixed
- **A bare refusal no longer benches an account for a quarter of an hour.** Two different verdicts were sharing one signal. A 429 is reason enough to serve the turn somewhere else - the account said no, and arguing costs a turn. But writing "spent" against it holds it out of the rotation for fifteen minutes, and a 429 carrying no rate-limit headers is a throttle as often as a wall; benching on that is how an account with quota left sits idle. Marking an account spent now needs the response's own `*-status: rejected`, or refusals that keep coming past the retries - saying no over and over being its own explanation. Moving the turn along is unchanged.

## [0.40.0] - 2026-08-09

### Added
- **`swapdex fallback-model` asks for a cheaper model rather than let a turn hit the wall.** A new axis: until now swapdex could only change WHICH ACCOUNT pays, so once every account was out there was nothing left to do. It can now ask for a smaller model instead - but only then. Changing the model gives you something other than what you asked for, so rotating to an account with room always comes first, the setting is off unless you turn it on, and the proxy says on the turn it happens. The corner is recognised two ways: every account measured past the threshold, or every account having refused this very turn - the second needs no usage reading, so it works where that endpoint cannot be reached.

## [0.39.1] - 2026-08-07

### Fixed
- **Usage reads are paced per account instead of all on one clock.** Every account was read on the same fixed interval, which is wrong at both ends: the one near its limit - whose number a rotation actually turns on - went stale between reads, while one sitting at 3% was asked over and over for an answer that could not change. Reading them all together is also what got the usage endpoint to rate-limit swapdex during a survey of its own rivals. An account now waits in proportion to how close it is to mattering: a minute when it is nearly out or has never been measured, fifteen when it has most of its window left. More room can never mean a shorter wait, so the pacing cannot invert at a boundary and hammer exactly the account that needs it least.

## [0.39.0] - 2026-08-07

### Added
- **`swapdex strategy consume-first` spends the quota that is about to reset.** Auto-continue reached for the account with the most left, which is the largest buffer for a burst but lets a nearly-reset window lapse unused. `consume-first` takes the soonest-resetting one instead: quota minutes from turning over costs nothing to spend, and spending it leaves the long windows intact. `roomiest` stays the default and the old behaviour. An account with nothing left is skipped under either, because "soonest" means nothing when there is nothing to spend, and an explicit priority still outranks both.

### Fixed
- **The session stops trading places over a marginal difference.** Only a time cooldown stood between two accounts either side of the threshold, so they handed the session back and forth every time it lapsed - and every hop throws away a warm prompt cache, which is organisation-scoped and expensive to rebuild. A move now has to buy at least ten points of headroom. (Not under `consume-first`, where moving to a smaller window is the whole point.)

## [0.38.1] - 2026-08-07

### Fixed
- **Each service agent binds its own port.** The unit named no port, so it took the command line's default - which is Claude's. The Codex agent therefore tried to bind a port the Claude agent already held, exited, and was restarted into that same failure by the supervisor. `proxy --ensure` had always known to give Codex the next port; the unit does not go through `--ensure`, so the rule now lives in one place both use.
- **A first install no longer looks like it failed.** Installing boots the agent out before loading it, because "already loaded" is the normal case on a re-install - but on a FIRST install there is nothing to boot out, and launchctl's complaint about it was printed as though something had gone wrong.

## [0.38.0] - 2026-08-07

### Added
- **`swapdex service install` hands the proxy to launchd or systemd.** Two things this fixes, both learned the hard way. A proxy the shim starts dies with the shell that started it, so closing a terminal quietly removes it. And one started over ssh on macOS cannot open the Keychain, so it answers every turn by forwarding the client's own login - which is how a broken proxy served for a full day unnoticed. An agent runs in the user's own login session, has that access, restarts if it stops, and keeps its output in a file rather than sending it nowhere. `service status` says what is installed and whether it is up; `service uninstall` takes it away. The unit is a USER agent, never a system one: this process holds one person's credentials. Installing stops whatever the shim already started first, because with restart-on-failure set, a supervised proxy that cannot bind the port would be restarted into that same failure forever.

## [0.37.0] - 2026-08-07

### Added
- **Accounts stop dying of neglect.** An OAuth refresh token rotates when it is used and goes stale when it is not, so an account nobody touches eventually needs a browser sign-in to come back - three accounts on the machine this was built for died that way and stayed dead a week. `swapdex refresh` only ever renewed a token that had already lapsed (or was five minutes from it), which answers "can this serve a turn right now", not "will this account still work tomorrow". A keep-alive sweep now renews any idle account within six hours of expiry: the running proxy does it every 30 minutes, and `swapdex refresh --keep-alive` runs the same sweep by hand or from cron, for a machine where the proxy is not always up. The guard is unchanged and is the whole reason this is safe - a slot the tool is running in is never renewed, because rotating its token is what logs a live session out.

## [0.36.1] - 2026-08-07

### Fixed
- **A proxy that can serve nothing refuses to start.** It used to bind the port anyway, answer every turn by forwarding the CLIENT's own login, and say nothing about it - so it looked like it was working while doing none of what it exists for. Started from an ssh session with a locked Keychain, that state served for a full day before anyone noticed. It now checks before binding and fails with the reason, distinguishing "the Keychain will not open here" (the accounts ARE signed in; the fix is to start it from a terminal on the Mac) from "nothing is signed in" (the fix is `swapdex run <name>`). Failing is the better outcome: the shim gets no port and the tool runs with no proxy, which is the login the user already had. A single unreadable account among several still falls back per request, as before.

## [0.36.0] - 2026-08-07

Both of these come from reading what the other tools in this space already do -
see the survey in the project notes.

### Fixed
- **A refusal no longer sidelines you for half an hour.** Claude Code reads a `Retry-After` over 20 seconds as "cool down for thirty minutes"; under that, it just sleeps. So relaying a spent window's hour-long wait cost the user thirty minutes over something they could step around by pressing Enter. When another account could have taken the turn, the wait handed back is capped at 20s. When there is nowhere to go the real wait stands, because a capped value would only walk the client into the same wall every twenty seconds.
- **A lapsed subscription no longer answers for the whole fleet.** `403` appeared nowhere in the proxy: only `401` and `429` moved a turn along, so an unentitled account took every request, refused it, and stopped, while accounts with quota sat unused. 403 says "this ACCOUNT cannot serve" - the same shape as the other two - and the account is held out rather than asked again. `400` and `404` are deliberately not in that set: a bad request is bad on every account, and retrying it elsewhere spends a second account's quota to be told the same thing.

## [0.35.7] - 2026-08-07

### Fixed
- **A setting reaches the proxy that is already running.** `swapdex auto on` and `swapdex threshold 0.8` were read once, at startup, so changing one did nothing until somebody restarted the proxy - and nothing tells a user to, or does it for them. The pointers deciding who serves have always been read per request; the settings are now too. An explicit `--auto` / `--no-auto` still wins, because that is a decision about one run rather than a default. (Updating swapdex itself already needed no such step: the shim asks for a proxy on every launch, and one from an older build is replaced on the same port.)
- **Credits no longer keep a capped account in front.** Stepping off at the threshold exists to reach an account with free room, and treating extra usage as a reason to stay meant swapdex spent money while another account sat idle with quota to spare. Where credits actually matter is the fallback, and that needed no flag: when nothing else is below the threshold the proxy stays put anyway, and the credits carry that turn.

## [0.35.6] - 2026-08-06

### Fixed
- **The mark follows the key press, not the last turn.** The order of authority behind it had the past outranking the instruction: `proxy-serving` records what the proxy LAST did, which until the next turn goes out is still the previous account, and it was consulted first. So pressing Enter handed the turns over and the row went on naming the old account, with nothing on screen to say the key had worked. What was asked for now wins; a rotation still shows, because it happens when nobody asked for anything, which is exactly when the proxy's own record is the only answer there is.

## [0.35.5] - 2026-08-06

### Fixed
- **Pressing Enter moves the mark, whatever kind of row it is.** The active mark was given one resolver - a running proxy's own record, else the account handed the turns, else the default - but only the SLOT rows were wired to it. Profile rows went on asking their own question, "is this the default account?", and so never saw the serving pointer at all. An account that is both a saved profile and a slot draws as one row, and when the profile half won that merge, Enter moved who pays and left the row reading "ready". The switch had worked the whole time; only the screen disagreed.

## [0.35.4] - 2026-08-05

### Fixed
- **A full window is not the end of an account that can bill credits.** Anthropic keeps serving past the session cap when extra usage is enabled, which is why an account reading "0% left" was answering turns all afternoon. swapdex never read that part of the response, so it called the account spent - on screen, and, worse, in the proxy, which rotated the conversation onto an account nobody had chosen to avoid a wall that was not there. It now reads `extra_usage`, keeps such an account in the rotation, and says `credits` rather than `spent`. Only what the response actually states counts: enabled, and the spend cap not reached. Silence is not permission.
- **One account, one row.** A saved snapshot and a slot can carry the same name - that name IS the account, since every command resolves by it - but rows merged on the email alone, which the not-yet-signed-in half does not have. So `work` appeared twice: once with its ChatGPT address, once as "no login", with nothing to say they were the same thing. The same name on different tools is still two accounts and still two rows.

## [0.35.3] - 2026-08-05

### Fixed
- **A usage gauge no longer contradicts its own caption.** The number counted what was LEFT and the bar filled with what had been SPENT, so an account nobody had touched read "100% left" across an empty bar, and a spent one read "0% left" across a full one. The fill now measures the same thing the number says: full when the window is fresh, empty when it is gone. The warning tone needed no change and reads better for it - a nearly-spent account is now a small red remainder rather than a wall of red. A test had pinned the old behaviour deliberately, on the reasoning that a bar filling as an account is used is the picture people expect; seeing it on a real screen settled that it is not.

## [0.35.2] - 2026-08-05

Both of these were found by using the thing: a sign-in that opened an account
already signed in, and a gauge reading empty on an account that was not.

### Fixed
- **The dashboard's sign-in key signs in.** It ran a BARE `codex` off PATH - which is swapdex's own shim, and the shim puts the proxy in front of any Codex run it does not recognise as plain. A bare launch is not recognised, so the sign-in talked to the proxy, which answered with the account it was already serving: an account with no login of its own came up looking signed in, and anything done in it was billed elsewhere. The command line had this right all along (`codex login --device-auth`, with the signal handling that keeps a Ctrl+C from taking swapdex down with it) - two ways to build one invocation is how they drifted apart, so now there is one, taking the account's home as a parameter. It also resolves the REAL binary rather than whatever PATH answers, so nothing swapdex installs can sit in front of a sign-in.
- **A usage reading is dropped when the window it describes ends.** Readings are remembered so a rate-limited endpoint cannot blank the display, but the remembered number is about a WINDOW, and a window ends. Past its reset it is not stale, it is wrong: the account has a fresh allowance while the gauge goes on drawing the spent one. Found on a machine reading "0% left" ten minutes after the 5-hour window had turned over. The two windows lapse separately, so each is judged on its own - the weekly reading beside it was still good and stays.

## [0.35.1] - 2026-08-05

An update that silently does nothing looks exactly like one that worked. Both
things here come from that: a scope typo made every `npm i -g` a 404 nobody
read, and before it, two installs left the shims calling the copy that had not
been updated. In each case the tool went on running an old binary while every
update reported success.

### Added
- **`swapdex doctor` says which swapdex is actually in use.** Three answers it could not give before: whether the `claude` and `codex` shims call THIS binary (they embed an absolute path to whichever one wrote them, so replacing the other changes nothing they do), how many copies are reachable on PATH (two means one is shadowed, and updating the shadowed one is invisible), and whether the running version is behind what is published. The version check is the only thing in swapdex that reaches the network, it runs in `doctor` and nowhere else, and it is skipped entirely under a sandboxed root.
- **`man swapdex` works when installed from npm.** The page was only ever installed by the Homebrew formula. It is now generated by the binary itself at publish time - so it cannot drift from the command set - and shipped in the npm package, which declares it for npm to link.

## [0.35.0] - 2026-08-04

The account a screen names is now the account that is charged. Every fix below
came out of one question asked repeatedly against the real machine and a second
independent audit: where can what swapdex SAYS and what it DOES come apart?

### Fixed
- **A screen no longer names an account that paid nothing.** The proxy wrote down who was serving the moment it CHOSE a slot - before finding out whether that slot could pay. When it cannot, the proxy steps aside and forwards the client's own credential, so the mark sat on an account that was charged nothing, and stayed there for as long as that account kept being chosen. It goes down where a credential is actually committed to now, inside the retry loop so a same-turn rotation carries it with the token, and the fallback erases it: nobody is the true answer, and every screen already renders that.
- **Handing turns to an account with no login is refused.** That state failed quietly rather than loudly - the turn worked, the dashboard and the status line both named the account, and the user's own account paid. Where it is still reachable, a default pointer naming a slot that was created and never signed into, the label says `work (no login)` instead of claiming it pays.
- **A locked Keychain is not a missing login.** On macOS the Claude credential lives in the Keychain, and a shell that cannot open it - remote, non-interactive - fails to read a token that is perfectly well there. Read as "never signed in", it refused a working account and marked every Claude row "needs login", sending the user to fix something that is not broken.
- **A removed account can no longer be the one paying.** The serving pointer holds a path, and a path outlives the account that owned it: one machine had turns nominally directed at a home with no login in it at all, months after that account was deleted, while `serve` reported the payer as "(unknown)". The pointer now answers only for a directory some registered account still holds, removal takes it along, and adopting that directory back does not silently resume paying.
- **A 401 no longer sidelines an account for the life of the proxy.** It was recorded in two places and cleared in none. The remedy the proxy itself prints is "sign it in again" - and after doing exactly that, the account was still skipped, silently, until the user found and killed a background process nobody had told them about. The exclusion expires.
- **A rate limit is a window, not a verdict.** "Spent" was written and never unset, so a single 429 benched an account for as long as the proxy ran. The response says when the window resets; past that the account is usable and holding it out only strands it. A refusal that names no reset lapses on a fixed window instead.
- **Codex reads a 429 the way Claude does.** It knew only one meaning: every 429 marked the account spent and moved the turn elsewhere, so "slow down for a second" - which the response says explicitly, and which Claude's path has read correctly since 2026-07-27 - cost the user an account. Both share the classifier and one retry counter now.
- **`--account` is honoured on a Codex retry.** It pins a run to one account: every turn is that account's and a refusal is its own answer to give. Claude's path checked the pin before rotating and Codex's did not, so a pinned run quietly billed a different account the moment the pinned one was refused.
- **The dashboard's active mark follows who pays, on Codex too.** Claude's rows asked the running proxy who was serving and fell back to the pointers; Codex's rows asked only the pointer. So pressing Enter, which hands turns to that account, moved who pays and left the mark where it was - the change read as nothing having happened. One resolver answers for both tools.
- **Codex usage belongs to whoever paid for it.** The numbers come back on the token that SERVED the turns and are written into the transcript of the home Codex RAN in, and under `serve` those are different accounts - so one account's usage appeared under another's name, the same mistake this project had already fixed once on the Claude side. Each home is read separately now and captioned with whoever was paying when the record was written. An account that is only a slot - which is what `run`, `adopt` and `onboard` create - also got no usage bar at all, because only the bare `~/.codex` was ever looked at.
- **A Codex reading is as old as the record, not the file.** The observation time came from the transcript's mtime, which moves every time Codex writes anything at all, so a conversation that kept running without the API restating its windows made an hours-old snapshot look freshly taken. With no endpoint to ask, that age is the entire caveat.
- **The sign-in key opens the login for the account's own tool.** Which tool an account belonged to was worked out separately in five places and the versions disagreed; one fell back to Claude whenever the slot registry did not know the name, so pressing it on a Codex account opened Claude's login.
- **A bare `swapdex` opens the dashboard for a slot-only install.** It counted saved profiles and live logins and never slots - which is what `run`, `adopt` and `onboard` create - so the model swapdex steers people into did not count as having accounts.
- **`serve` starts no detached daemon under a sandboxed root**, and `SWAPDEX_TIMING` marks no longer print onto the dashboard they are measuring.

### Added
- **Codex `/status` names the account paying for the turn.** It prints the provider name and nothing else about identity, and with the proxy rewriting the bearer, the login inside `CODEX_HOME` is not who is charged - so the one identity on that screen was the wrong one. It now reads `swapdex: work`. The label is read once at launch, and `serve` says so rather than let a window already open argue with the truth.
- **`swapdex serve --quiet`** prints just the name of the account that pays the next turn, for a shell prompt or a status line.
- **Who paid is recorded.** `serve` wrote nothing to the timeline, so the action that changes the payer left no history at all. It does now, and the two questions stay apart: where a conversation lives is still answered by `use`, never by `serve`.

## [0.34.1] - 2026-08-04

### Fixed
- **Removing an account works on the accounts the dashboard lists.** The delete key only touched the store, and every account the dashboard lists is a slot - so it answered "no profile named X" for exactly what it was showing. `rm` itself searched only Claude's registry, so a Codex account could not be removed at all, from the dashboard or the command line. The confirmation also says what happens now: an account's folder and login both survive, so calling it "delete" invited declining a harmless action, or expecting a folder gone that is still there.

### Changed
- clap moves to 4.6.5, and the token renewal added in 0.34.0 now has the test it was missing. Its success path had never been executed - verifying it needs an account that is idle AND holds a refresh token the server still honours, and there was not one to spare - so it runs against a token endpoint of our own: the request built, the answer merged, the credential written back, and the account reading as current afterwards.

## [0.34.0] - 2026-08-03

### Changed
- **Changing accounts keeps the conversation, by default.** The point of the tool is one place where every conversation lives with accounts swapped underneath, but the most natural action - Enter in the dashboard - ran `use`, which moves the store those conversations live in. So the ordinary way to change accounts was also the way to split a history in two: one machine ended up with 256 Codex conversations under one account and 2 under the other. Enter and the `/swap` command now **serve**: the account pays for the turns and the conversation stays put. `swapdex use` remains for actually changing where new sessions start. `swapdex serve` also starts the proxy it needs - directing turns with nothing to carry them was a setting that quietly did nothing.

### Added
- **`swapdex refresh`: renew a lapsed access token without signing in again.** An access token lives about an hour and only the account's own refresh token can renew it, which swapdex would not do - so any account idle for an hour looked expired, the proxy stepped over it, and `quota` reported it dead. Those are exactly the accounts with quota left. A slot is never renewed while its tool is running there: a refresh token rotates, the running process holds the old one, and renewing it out from under that process is how an account gets logged out. The proxy and `quota` renew before writing an account off.
- **`swapdex whereis` finds Codex conversations too.** Codex has the same property Claude does - a conversation lives inside the home the tool was launched with - and it files transcripts by date with the working directory inside each, so they are found by reading rather than by listing. The line printed reopens one with `CODEX_HOME` named in full.
- **`SWAPDEX_TIMING=1` reports where startup time went**, for a delay that only happens on one machine.

### Fixed
- **The codex shim no longer empties the session picker.** Codex lists the sessions matching its configured provider, and the shim set a swapdex provider on every run including `resume` - so a directory holding 158 conversations showed "No sessions yet". The provider overrides now go only on runs that talk to the model.
- **The dashboard counts down, like everything else that reports quota.** The gauges printed how much had been SPENT with no word to say so, while Claude's own status and `swapdex quota` both count what is LEFT - so a window that had just reset showed "2%" and read as almost nothing left when it meant almost nothing used.
- **Opening the dashboard no longer freezes it.** Reading every account's usage ran on the event loop, so with several accounts it took the keyboard and the cursor away for seconds on every launch. It runs on a thread, the last reading is drawn immediately (marked "checking..." while a live one is in flight), and the accounts are read at once rather than one after another: six seconds became one.
- **Signing in works from the dashboard.** Three separate faults: the shim set a proxy address on `/login`, the proxy rewrote the OAuth exchange for a `/login` typed inside a running session, and the sign-in key tore the dashboard down instead of returning to it. Mouse capture is also released while the sign-in runs - with it on, a mouse paste never arrives as text, which is what a code prompt asks for.
- **Each tool's proxy records its own serving account.** Both wrote one file, so whichever answered last decided what BOTH dashboards read, and stopping one erased the other's.
- **An account that cannot serve is not called "ready"**, renaming from the dashboard works on the accounts it lists, the dashboard opens for a slot-only install, the rename prompt looks like something you type into, and the word "slot" no longer appears in anything a person reads.
- **A test that failed for the calendar rather than for the code**: fixtures carried literal timestamps from the week they were written and started failing when those moments went by.

## [0.33.0] - 2026-07-31

### Fixed
- **Every Claude account displayed as spent no matter how little had been used.** The usage endpoint reports `utilization` as a PERCENTAGE, and it was read as a 0..1 fraction and multiplied by 100 - so anything above 1% clamped to "100% used". A session 4% in showed as exhausted, and the proxy's threshold stepped off accounts that had almost everything left. A week of recorded readings held only 0.0 and 100.0 and nothing in between, which is what the clamp looks like from outside; the endpoint itself answers `"utilization": 4.0` beside `"limits":[{"kind":"session","percent":4}]`. Two tests asserted the fraction, so the bug was pinned rather than caught - they were assumptions about the endpoint written as if they were observations. Readings already recorded under the misread are dropped when the cache is read, since they are all exactly 100 and would otherwise keep showing accounts as spent after the fix.
- **Signing in works from the dashboard, and no longer goes through the proxy.** Three separate faults, each fixed where it lived. The shim set `ANTHROPIC_BASE_URL` unconditionally, so `claude /login` did its OAuth exchange against swapdex; it now recognises login, logout, and setup-token and asks for no proxy on those runs, and `swapdex run` clears an inherited address. That guard can only see a launch's arguments, so the proxy itself now passes oauth, login, logout, authorize, and auth paths straight through with the credential the client sent - which is what `/login` typed inside a running session needs. And the sign-in key tore the dashboard down: it is a child process now, with the terminal handed back for its duration and taken again after, so several accounts can be added in one sitting. Mouse capture is released for that duration too - it is not part of ratatui's restore, and while it is on a mouse paste never arrives as text, which is what a code prompt asks for.
- **The dashboard opens for a slot-only install.** The check counted store profiles and live logins and not slots, so with nothing signed in yet it reported no accounts - and signing in is what the dashboard is for.
- **Renaming from the dashboard works on the accounts it lists.** It only ever touched the store, and every account it lists is a slot.

## [0.32.0] - 2026-07-29

### Added
- **`swapdex serve <name>`: hand turns to an account without moving where your conversations live.** One pointer was answering two different questions - where a new session starts, which decides the conversations `claude -r` can offer, and who pays for a turn - so a user who only meant to change the payer also moved the store, and their work appeared to have vanished. `serve` answers only the second: turns go to that account, the launch store is untouched, and with proxy mode running the conversation already open changes account from its next turn. `swapdex serve --off` returns to each session paying for itself, and `swapdex use` still settles both so the two cannot drift into a combination nobody asked for. This is the arrangement the tool was built for - one place where every conversation lives, accounts swapped underneath as they run out. A switcher that copies credentials gets it by only ever having one store, and pays for it with tokens that go stale and revoke each other; isolating accounts is what stopped that, and it is also what split the conversations, so the split had to be undone deliberately rather than by giving the isolation back.
- **`swapdex whereis [project]`: find which account holds a conversation.** Claude keeps conversations inside the config dir it was launched with, so switching accounts also switches which ones `-c` and `-r` can see. Nothing is lost, but "no conversation found" reads exactly like the work is gone. This searches every account's store directly - newest first, with the one line that reopens each, config dir spelled out in full - and reads the filesystem rather than inferring from the switch timeline, so it answers for conversations that predate any switch swapdex recorded and needs no sessionwiki.

### Fixed
- **A switch is never reported as live when nothing running moved.** `use` on a slot printed only that the default had changed, so an assistant driving `/swap` reported "this account serves you from the next turn" while the conversation carried on with the account it began with - the work continuing on the account the user believed they had left. The line now says which of the two happened, names the open session as unaffected when there is no proxy, and spells out the command that would move it.
- **The bare `~/.claude` is an account.** It was excluded from discovery, so the account everyone starts from was the one account swapdex could not switch back to - and every conversation begun before the first switch lived in it. doctor also reports it directly when the default store holds conversations and is not registered.
- **An account name that reads as the tool's own home is refused.** A slot called `claude` looks like it points at `~/.claude` and does not; a user went looking for their conversations in it and the ones they wanted were in a different account entirely. Refused at create, adopt, and rename, with a usable alternative named; `migrate` (where the collision was minted) names such a slot around the clash and says so; doctor names any that already exist.
- **The same PATH line is no longer appended on every install.** "Already there" compared the exact text this version emits, but the same directory can be written as `$HOME/...`, `~/...`, or in full - a real profile ended up with three copies. It is compared by meaning now.
- **The `swapdex ui` cursor is visible.** Moving up and down changed only the weight of the letters. The selected row carries a band behind its text columns and a solid mark at its left edge; the band stops where the quota bars begin, because a bar's fill colour is its reading.
- **Starting a new conversation is reachable again.** The entries were built by filtering an account's saved tool list, and a slot account has none - so every slot offered no way to start anything, on the screen whose purpose is starting things. They also sat below the fold after the recent sessions. They lead now, and `o` opens the screen even with a proxy running.

## [0.31.0] - 2026-07-28

### Added
- **Codex accounts now get the same permanent slots Claude has, and the same mid-session switching.** Codex reads `CODEX_HOME` the way Claude reads `CLAUDE_CONFIG_DIR`, so everything that stopped Claude accounts rotting applies unchanged: the account lives in its own home, Codex refreshes that credential in place, and switching moves a pointer instead of copying `auth.json`. Copying is what made saved Codex logins go stale and what let a running session revoke the account being switched away from. `swapdex run <name> --tool codex` creates and launches one, `--no-launch` just creates it, `swapdex adopt <name> <dir> --tool codex` registers a `CODEX_HOME` you already run by hand (in place - never moved, copied, or written to), `swapdex use <name> --tool codex` repoints, and `swapdex slots` lists both tools with the account each plain launch would use. Each tool keeps its own default pointer, so switching Codex never moves where Claude launches; slots recorded before tools were distinguished are Claude's, the only kind that existed.
- **`swapdex proxy --tool codex`: change accounts inside a Codex conversation that is already running.** Swapping `auth.json` only ever affects the NEXT session - the token a running Codex holds is in its memory, which is why every other Codex account switcher tells you to quit and relaunch. Codex leaves a way past that: a model provider declaring no `env_key` makes it attach its own ChatGPT OAuth bearer and `ChatGPT-Account-ID` to each turn, so the request arrives already shaped and changing accounts is a rewrite of that pair with the one held by the slot serving the turn. The pair moves together or not at all - a token from one account with another's account-id is a request the backend refuses - and both headers are dropped before the new ones are added, so a client that sent them in different casing cannot leave a stale copy behind. With `--auto`, a refused turn is handed to another account and re-served rather than returned as a failure. The `codex` shim asks for a live proxy and prepends the provider overrides when there is one: nothing is written to `config.toml`, and a proxy that cannot start leaves Codex running exactly as it would have. Each tool's proxy has its own marker and default port, so both can be up at once. Stepping off BEFORE the wall stays Claude-only - it needs a zero-spend usage reading, which Codex has no endpoint for, so Codex accounts move when one actually refuses. Verified on real accounts: one `codex` process made four turns, and the account changed between the first and the second while it ran.
- **`swapdex proxy`: change accounts in a conversation that is already running, and optionally continue on another account when one runs out.** Switching credentials on disk can never affect a live `claude` - it holds its auth in memory, so a switch only lands in the next session. Proxy mode intercepts the API traffic instead (a loopback HTTP server; Claude reaches it via `ANTHROPIC_BASE_URL`), which makes every turn its own decision: `swapdex use <name>` - or Enter in the TUI - moves the conversation you are in the middle of, and with `--auto` an account that reports itself spent hands the session to another one by itself. Rotation happens at the turn boundary, so a completed answer is never severed. If the `claude` shim is installed, a plain `claude` picks up a running proxy on its own (the proxy publishes its pid and port; a stale marker from a hard kill is ignored rather than sending Claude at a dead port), so there is no env var to remember. Tokens are read straight from each account's slot and never copied anywhere - unlike a switcher that keeps its own copy of your tokens, there is no second store to go stale. Quota state comes free from the rate-limit headers on responses you were already making, so nothing probes the API and no keep-warm traffic exists. The request body's `metadata.user_id` is realigned to the account actually serving the turn, since otherwise a rotated request would contradict itself; nothing else in the body, and never the prompt, is touched. Loopback-only bind, and the log records the account, path and status - never a body, never a token. Linux, WSL and macOS.
- **`swapdex doctor` now reports each account slot's login health.** A slot that was never signed into is named with the one step that fixes it (`swapdex run <name>` once signs it in), and a slot whose login sat unrefreshed past the 30-day stale window is flagged with `login idle ~Nd`. Routine access-token expiry (hours) is deliberately NOT flagged - Claude refreshes that silently on the next run, so flagging it would mean a daily false "expired". The freshness signal is read-only: the `expiresAt` in the slot's own `.credentials.json`, or on macOS the slot's Keychain item modification date via an attribute-only lookup (no secret read, no ACL prompt), taking whichever is newest so a leftover pre-Keychain file cannot make a healthy slot look idle. A login artifact that exists but cannot be parsed stays quiet rather than being misreported as "no login yet" - doctor flags only what it can determine.
- **`swapdex doctor` now checks whether the `claude` shim actually takes effect, not just whether it exists.** An installed shim that PATH never reaches is a trap: the setup looks complete while a plain `claude` still runs the real binary, so `swapdex use` flips the default pointer and nothing ever reads it - a switch that silently does nothing. doctor now resolves what a plain `claude` really runs and reports `shim active` only when that is the shim; otherwise it says the shim is NOT taking effect, names the binary winning on PATH, and prints the one `export PATH=...` line that fixes it.

### Fixed
- **`swapdex doctor` no longer starts a proxy as a side effect of running.** Checking whether a tool was on PATH ran `<tool> --version`; with the shim installed that executes the shim, and the shim starts a proxy - so a command whose whole job is to observe launched a daemon every time it ran. It now looks for an executable on PATH instead of running one.
- **The dashboard no longer shows a healthy account as an empty pair of bars.** Four separate things could blank a Claude row, and all four looked identical to an account with nothing left. (1) Asking for several accounts in a row rate-limits the usage endpoint; the accounts at the back of the queue lost every time, so reads are now spaced apart and backed off up to three times. (2) The list shows one row per account, and the row that survives a merge often carries the other name - a reading taken for `rnd-slot` never reached the row named `rnd`. A merged row now keeps the names it absorbed, and its usage is looked up under any of them, preferring whichever name actually carries numbers. (3) The last successful reading per account is remembered and fills the gaps, shown with its age so a remembered number is never mistaken for a live one. It is written where the reading is taken (`swapdex quota`), not where it is displayed - the dashboard cannot record a reading it never received, which is exactly the case that needed it. (4) A row that still has no numbers now says why - `saved token expired`, `endpoint busy - retrying` - in the column that otherwise carries a figure's age.
- **A saved account whose token had expired reported the endpoint as busy.** The usage endpoint refuses a lapsed token the same way it refuses a burst of requests, so every inactive snapshot said "endpoint busy just now - the account is fine, try again in a moment". It was not busy, and the advice could never come true: the token was dead. The expiry recorded in the credential is now read before asking, so an expired account says so and names the fix, and the three retries it used to spend are no longer taken from the accounts that can answer. A live login and a slot are exempt - both are refreshed in place by the tool that owns them, and only a snapshot can rot.
- **`swapdex proxy` no longer stalls a turn to refresh its usage readings.** Refreshing means waiting out the endpoint's throttling, which is seconds, with the user sitting in front of a prompt. Only the first reading is waited for - with nothing measured there is nothing to steer by, and the turn would start on the very account the threshold exists to step off; every later refresh runs off the request path against the previous reading.

### Changed
- **`swapdex ui`: the `r` key now switches to the account you used before (`use -`), not `restore`.** `restore` puts back the login that was live before the *last switch*, which in hub-and-spoke use (always switching away from one base account) is always that same base - so `r` appeared to return to one fixed account rather than the account you actually used before. `r` is now the previous-account toggle and the key hint reads `previous`. `swapdex restore` remains available as an explicit command and safety net for undoing a switch.

## [0.30.0] - 2026-07-22

Never published: the version was bumped but no tag, crate, package, or formula ever carried it. Everything below ships in 0.31.0.

### Added
- **The `swapdex ui` main screen shows each account's 5h utilization as a right-aligned bar + percent.** Every Claude account row carries its own filled/empty bar and `NN%` of the 5h limit used (calm green -> amber -> red as it fills) at the right edge - the way a team dashboard shows per-member usage - so you can see who's near their limit at a glance. It's the real quota utilization (from the live usage endpoint), fetched once lazily after the first frame (the UI still opens instantly; the bars fill in) and per account, so it does one network read per account when you open the UI. `u` still opens the local token breakdown; `%` opens the full quota view.
- **Saving a profile now shows which account was captured.** The message went from `saved profile <name> (<tools>)` to `saved profile <name> (claude-code = <email>)`, so saving a profile while a stale Claude `oauthAccount` is the live identity (which would silently attach the wrong account, only surfacing later on `use`) is caught at save time. Claude has no token-side account id to cross-check, so the human seeing the email is the guard.

### Changed
- **npm distribution no longer runs an install script.** `@youdie006/swapdex` used a `postinstall` (`node install.js`) that downloaded the platform binary, which trips npm's allow-scripts prompt (`npm install -g --allow-scripts=@youdie006/swapdex` friction). It now ships the prebuilt binary as per-platform packages (`@youdie006/swapdex-{darwin,linux}-{arm64,x64}`) listed in `optionalDependencies`, `os`/`cpu`-gated so npm installs only the one matching the machine (the esbuild / @biomejs pattern). A tiny `bin/swapdex.js` launcher `require.resolve`s that binary and execs it - no install script, no prompt. cargo/homebrew unchanged.

### Fixed
- **`gemini` apply is now crash-atomic via a roll-back journal.** Applying a Gemini login swaps two files together (`oauth_creds.json` + `google_accounts.json`); a SIGKILL/power loss between the two writes left one account's token with another's identity, which a later `use` would silently apply. apply now writes+fsyncs a WAL of both files' prior bytes BEFORE the first write and removes it once the state is consistent; a surviving WAL means the run was interrupted and is rolled back to the pre-switch state on the next apply/capture (`recover_interrupted_gemini_apply`). This brings the gemini adapter to parity with the claude adapter's crash-atomicity WAL (#1) - both are credential-file paths with no Keychain, fully covered by tests.
- **`swapdex use` now guards the non-slotted tools (codex, gemini, antigravity) against switching while the tool is running.** These tools all rotate their OAuth token on refresh, and swapdex swaps their shared credential files - so switching a codex/gemini/antigravity account while that tool runs (a terminal session, or a `codex` MCP server used from Claude) lets the session's next refresh revoke the account being switched, logging it out (the "use a codex MCP from Claude, get logged out" report). `use` now refuses the switch while a matching process is running (the running-session analog of Claude's 0.25.0 guard - Claude itself is slot-isolated and already guarded); `--force` overrides. Detection is by process name (these tools are not slot-isolated). Note: this protects the SWITCH; two sessions run concurrently on the SAME account can still rotate each other out, which is the tool's own OAuth behaviour.

## [0.29.0] - 2026-07-20

The last three findings from the 0.24.3 adversarial review - crash-atomicity and
concurrency hardening for the classic snapshot path. Completes issue #4 (all five
findings #1-#5 now fixed). Narrow by nature (each needs a crash / I/O failure /
concurrency-timing window), and on the classic path the slot model does not use.

### Fixed
- **`apply` is now crash-atomic via a roll-back journal (#1, the last of the 0.24.3 review).** Applying a Claude login mutates three resources in order (the credential file, the macOS Keychain, `.claude.json`'s oauthAccount); a SIGKILL/power loss BETWEEN them left A's token with B's identity, which a later `use` would silently apply. `apply` now writes+fsyncs a WAL of each resource's prior state BEFORE the first mutation and removes it once the state is consistent again; a surviving WAL means the run was interrupted and is rolled back to the pre-switch state on the next apply/capture (`recover_interrupted_apply`). The credential-file + config path is covered by tests (it is the path that protects Linux/WSL, where there is no Keychain); the macOS Keychain slice is journaled and recovered the same way.
- **Interactive `login` no longer races a concurrent switch (#5).** A per-tool credential lock is held across the whole `login` flow - including the interactive sign-in, during which the store lock is deliberately released so unrelated ops proceed - and `use`/`restore` take it for the tools they switch. So a `swapdex use`/`restore` can no longer interleave with a sign-in on the SAME tool (pairing the wrong token with the new account). The final store writes re-acquire the store lock with a bounded retry, replacing the old best-effort that could write the timeline unlocked.
- **Profile save is now crash-transactional (#2, from the 0.24.3 review).** Overwriting a profile (a token refresh on `use`/`login`/`restore`) wrote its blobs one at a time, so a crash between the credential and identity writes could leave A's token paired with B's identity - a mismatch a later `use` would silently apply. `save` now builds the full generation in a `.<tool>.staging` dir, fsyncs, and swaps it in atomically; a crash in the swap window is healed on the next read/write (`reconcile_tool`) to a complete generation, never a mixed one.

## [0.28.0] - 2026-07-20

### Added
- **`swapdex login --tool codex` uses codex's device-code flow (`--device-auth`) by default**, so sign-in works over SSH / on a headless box - codex's default login is a localhost-redirect browser flow that needs a browser reaching localhost on the same machine, which fails remotely. Opt back into the browser flow with `SWAPDEX_CODEX_LOGIN=browser`. (Claude Code already falls back to its device-code URL+paste-code flow in headless/SSH environments, so `--tool claude` needs no change.)

### Fixed
- **Classic-path hardening from the 0.24.3 adversarial review (#4), the two findings reachable on a plain I/O failure (not only a crash):**
  - `claude` apply rollback no longer strands a freshly-created Keychain item. When a `.claude.json` write fails after the Keychain token was written AND no prior item existed, the rollback now deletes exactly the item it created instead of leaving A's token in the Keychain against B's file/config (a mismatch a later `use` would silently apply). The prior-token read is now tri-state: a read it cannot perform aborts before any mutation, so a rollback is always possible.
  - A `restore` whose apply fails no longer strands the requested backup. The outgoing login is backed up only AFTER apply succeeds; previously it was backed up first, becoming the newest backup, so a retry saw it as "already active" and never restored the target.

## [0.27.0] - 2026-07-15

### Added
- **`swapdex sync-mcp`** shares your MCP servers across slots. `settings.json`
  and global `CLAUDE.md` are symlinked into each new slot automatically, but MCP
  config lives in the per-account `.claude.json` (mixed with the account
  identity), so it is shared with an explicit merge: the `mcpServers` block from
  `~/.claude.json` is copied into every slot's own `.claude.json`, preserving
  each slot's `oauthAccount`. Run it after logging into your slots.

### Fixed
- **The `claude` shim never bakes a self-reference.** Re-running `swapdex shim`
  with the shim dir already on `PATH` could pick the shim itself as the "real"
  claude and create an exec loop. It now skips any `claude` that carries the
  shim marker, robust against `~`/symlink/relative `PATH` spellings.

### Docs
- README and `docs/COMMANDS.md` now document the permanent-slot model end to end
  (`run`, `use` repoint + the `claude` shim, `onboard`, `adopt`, `migrate`,
  `sync-mcp`), with the classic snapshot commands kept as the coexisting path.

## [0.26.1] - 2026-07-14

### Fixed
- **Guided onboarding now runs automatically on first launch.** A bare `swapdex`
  on an interactive terminal offers the guided setup when there is something to
  set up (existing `~/.claude-*` dirs to register, or legacy profiles to
  migrate), instead of requiring you to already know the `swapdex onboard`
  command. It is shown once (a marker prevents re-nagging), then a bare `swapdex`
  drops into the normal picker. Non-interactive shells (pipes, scripts) are never
  hijacked - they still print the banner.

## [0.26.0] - 2026-07-14

The **permanent-slot account model**: each account lives in its own
`CLAUDE_CONFIG_DIR`, so switching never copies a token - and therefore can never
log an account out when a running session refreshes it. This is the complete fix
for the rotation-logout class that the 0.25.0 guard only *prevented*. swapdex
never writes a credential in this model; each account's own login creates and
refreshes its token in place.

### Added
- **`swapdex run <name>`** - launch Claude in an account's own permanent slot.
  Concurrent-safe: each terminal picks its own account, and they never collide.
- **`swapdex use <name>`** now repoints a lightweight default-account pointer for
  slot accounts (no credential copy). **`swapdex shim`** installs a `claude`
  shortcut that follows it, so a plain `claude` uses your default account.
- **`swapdex onboard`** - guided setup that registers existing `~/.claude-*`
  config dirs, migrates legacy profiles, and offers the shim, one prompt at a
  time. It never mentions "slots" - just gets you to a safe state.
- **`swapdex adopt <name> <dir>`** - register an existing `CLAUDE_CONFIG_DIR`
  directory as an account, in place (not moved).
- **`swapdex migrate`** - give each legacy copy-model Claude profile its own slot.
- **`swapdex slots`** lists the account slots; `doctor` now reports the slots, the
  default account, and whether the shim is installed.
- New slots inherit shared config (`settings.json`, global `CLAUDE.md`) from
  `~/.claude` via symlink, so switching accounts keeps your tooling. Tokens and
  history stay per-slot.

### Notes
- The legacy copy-switch (`use` on a profile that is not a slot) still works,
  guarded by the 0.25.0 running-session check, until you migrate.
- MCP server config lives in the per-account `.claude.json` and is not yet shared
  across slots.

## [0.25.0] - 2026-07-14

Prevents a real logout: switching a Claude account while a `claude` session is
still running on that same login slot. Confirmed on a multi-`CLAUDE_CONFIG_DIR`
macOS setup, cross-checked by a two-model design review.

### Fixed
- **`swapdex use` now refuses to switch Claude while a session is running on
  that login slot.** Claude's OAuth refresh tokens rotate (each refresh revokes
  the previous one). If a `claude` session keeps running after a switch, its
  next refresh rewrites the slot's token and revokes the snapshot swapdex just
  saved for the outgoing account - so switching back later logged that account
  out. swapdex now detects a running `claude` and the login slot it uses (its
  `CLAUDE_CONFIG_DIR`), and refuses the switch when a session is on the very
  slot being swapped. A session on a *different* `CLAUDE_CONFIG_DIR` profile is
  correctly ignored. If the running session's slot can't be read, it fails
  closed (refuses) rather than risk the logout.

### Added
- **`swapdex use --force`** to switch anyway when you know the running session
  is on a different account, or you have quit it. The refusal message names the
  flag and the risk.

## [0.24.6] - 2026-07-14

Onboarding and TUI robustness across less-common conditions (empty sessionwiki
index, a corrupt single-tool login, a concurrent `swapdex rm`), from a
cross-model review of the onboarding and menu paths.

### Fixed
- **An empty sessionwiki index no longer hides your real sessions.** When
  sessionwiki was installed but never `sync`ed (or its index was genuinely
  empty), `swapdex ui`'s "open a conversation" menu stopped at the empty
  sessionwiki result and showed a blank list. It now falls through to the
  native on-disk reader, so the sessions you can see on disk still appear.
- **The post-switch "open" prompt only offers tools the profile holds.** A
  Codex-only profile used to offer "c new claude"; pressing it opened your
  unrelated live Claude account in a new conversation. The plain menu now
  filters the new-conversation keys to the switched profile's own tools, the
  same rule the full TUI already applied.
- **`swapdex setup` no longer aborts when one tool's login is unreadable.** A
  corrupt or hand-edited credentials file for a single tool aborted the whole
  wizard before the other, valid tools were saved. It now warns for that tool
  and continues, just as it does for a tool you are simply not logged into.
- **The TUI no longer panics if a `swapdex rm` shrinks the list mid-session.**
  Switch, open, rename, and delete now use bounds-checked row access and clamp
  the selection after the row count changes, so a stale highlight can never
  index past the end.
- **Mouse clicks below the list no longer switch an account.** A click on the
  footer/help rows under the list box mapped to a hidden entry and could
  synthesize a switch; clicks are now confined to the list's inner area.
- **Mouse clicks on a scrolled session list open the row you clicked.** The
  click-to-row math ignored the list's scroll offset, so on a long, scrolled
  "open a conversation" menu a click opened an earlier, hidden session -
  possibly from another account. It is now offset-aware.
- **`o` (open a profile's sessions) switches to that profile first.** Opening a
  new conversation launches under whichever account is live, so pressing `o` on
  a profile you had not switched to opened your *currently live* account
  instead. `o` now switches first, exactly like Enter (it still differs by
  always showing the full menu rather than shortcutting a single-tool profile).
- **The welcome screen after deleting your last profile no longer claims you
  are logged out.** Deleting the final profile drops to the onboarding screen,
  which had stale "logged-in tools" state and hid the "save these" shortcut for
  a login the delete never touched; it is now recomputed after a delete.

## [0.24.5] - 2026-07-14

### Added
- **The native session menu now nudges you toward sessionwiki.** When
  sessionwiki is not installed, `swapdex ui`'s "open a conversation" menu shows
  a one-line footer: "install sessionwiki to search these, trace a file to its
  session, and group by account" - so you know the switching works today and
  what installing sessionwiki would add on top.

## [0.24.4] - 2026-07-14

### Fixed
- **Without sessionwiki, Codex sessions no longer show "(no prompt)".** The
  native session menu (`swapdex ui` when sessionwiki is not installed) read
  only Codex's old transcript shape; current rollouts carry the first prompt as
  `event_msg`/`user_message`, so every Codex session titled as "(no prompt)".
  It now reads all three shapes (event_msg, response_item, and the 2025-era
  bare message) and skips AGENTS.md / environment boilerplate - the same drift
  fixed in sessionwiki 0.19.3, now in swapdex's own native reader. Claude
  titles were unaffected.
- `swapdex sessions` without sessionwiki now points at `swapdex ui`, which
  lists recent sessions natively, instead of only saying "install sessionwiki".

## [0.24.3] - 2026-07-14

Hardening from a cross-model adversarial review (GPT-5.6 code pass + ChatGPT
Pro invariant pass). Both independently flagged the stale-file/Keychain issue
as the one a normal macOS user actually hits.

### Fixed
- **macOS: the authoritative Keychain is now read first.** swapdex leaves a
  `~/.claude/.credentials.json` behind on switch, but Claude refreshes its
  token in the *Keychain* (rotating the refresh token) without rewriting that
  file. Reading the file first handed back a stale, possibly-revoked token -
  and the switch-away writeback then persisted it into the profile, losing the
  live login. When the Keychain is in play it is now the source of truth; the
  file is only a fallback.
- **`swapdex quota` no longer leaks the account token to a curl trace.** curl
  reads `~/.curlrc` even with `--config -`; a user `curlrc` with `verbose` or
  `trace-ascii` could log the `Authorization: Bearer` header. curl is now run
  with `-q` first (disables curlrc), and the `SWAPDEX_CURL` test hook is
  honored only under `SWAPDEX_ROOT`, never in production.
- **macOS: switching/sign-out never touches another profile's Keychain item.**
  Keychain writes and deletes now target only the item this environment
  *derives* (never a discovered one), so a plain `swapdex` with a single
  aliased `CLAUDE_CONFIG_DIR` login can no longer overwrite or delete that
  alias profile.
- **A switch never overwrites a recoverable login it could not back up.** If
  the live login is valid (identity resolves) but a sibling file is corrupt
  (a hand-edited `~/.claude.json`, a broken Gemini `google_accounts.json`),
  `use`/`restore` now refuse for that tool and point at the repair instead of
  overwriting it with no backup. A genuinely broken login (unparseable) still
  gets replaced, as before.
- **`rm` and permission-tightening never follow a symlink out of the store.**
  A symlink planted inside the 0700 store could make secure-overwrite or chmod
  escape to an external file; the traversal now uses `lstat` and skips symlinks.
- **`swapdex quota` shows a sane reset countdown even if the endpoint returns
  milliseconds.** A 13-digit `resets_at` is normalized to seconds instead of
  rendering "resets in 21970092d".

## [0.24.2] - 2026-07-14

### Fixed
- **`swapdex setup` no longer lets you name a profile `-`.** The name `-` is
  reserved for `swapdex use -` (toggle to the previous profile), and `add` /
  `rename` already reject it - but setup's interactive save bypassed that
  guard, so answering `-` at the name prompt created a `-` profile that then
  broke `use -` ("can't tell which profile '-' means"). The shared name
  prompt (`ask_name`, used by setup, `login`, and interactive `add`) now
  rejects `-` and re-asks, matching the non-interactive commands.

## [0.24.1] - 2026-07-14

Two real-use bugs from an adversarial scenario sweep (12 sandboxed
workflows + live checks on a real multi-profile Mac).

### Fixed
- **`status` no longer cries "access token expired".** An OAuth access token
  lapses about hourly and the tool refreshes it silently; `status` still
  flagged every just-lapsed token with "access token expired, may re-prompt".
  This was the `status` twin of the 0.20.0 ls/marker fix - the same line, in a
  code path that fix missed. Now only a login older than 30 days (whose
  refresh token may actually be dead) gets a soft note. This is the daily
  false alarm behind "it keeps saying expired".
- **`add` on a corrupt `~/.claude.json` no longer claims you are "not logged
  in".** With a valid credential but a hand-edited config that has a JSON
  syntax error, `add` printed "not logged in to any selected tool" and exited
  3 - sending you to re-log-in when the real fix is to repair the file. It now
  exits 1 and points at the corrupt file (the detailed per-tool error was
  already correct; only the summary + exit code were wrong).

## [0.24.0] - 2026-07-13

### Changed
- **macOS Keychain resolution now mirrors Claude Code exactly - parallel
  CLAUDE_CONFIG_DIR profiles are finally safe.** Ground truth from a real
  multi-profile Mac (three live profiles: plain `claude` plus two
  `CLAUDE_CONFIG_DIR` aliases, three Keychain items) showed the root cause of
  "my switch did not stick" and "my other logins got wiped": the old
  suffix-preferring Keychain scan grabbed an ALIASED profile's item while the
  user's plain `claude` read the bare one - so switches wrote the wrong item,
  and add-account's cleanup deleted the wrong profile's login (plus the bare
  one). The new contract: **swapdex manages the profile of the environment it
  runs in**, derived the same deterministic way `claude` derives it (no env ->
  the bare/default item; CLAUDE_CONFIG_DIR set -> that profile's suffixed
  item). The scan remains only as a fallback when the derived item does not
  exist AND exactly one Claude login exists (alias-only setups); with several
  items it refuses to guess instead of corrupting another profile.
- Add-account's Keychain cleanup now deletes ONLY the resolved item - the old
  "also clear the bare name" extra could kill a live default profile.
- A fresh Keychain write (first switch on a Mac, or right after a sign-out)
  now creates the slot the environment derives, never a discovered one.
- `doctor` describes coexisting profiles truthfully: other Claude items are
  reported as "other CLAUDE_CONFIG_DIR profiles (or leftovers) - swapdex never
  touches them", not as stale strays to delete; a refused ambiguous resolution
  comes with the exact way out.

## [0.23.1] - 2026-07-12

Hardening release from an adversarial review of 0.21.0-0.23.0 (one reviewer
agent + a manual pass; 11 findings, the ones that matter fixed here).

### Fixed
- **macOS: SWAPDEX_ROOT now really isolates.** SWAPDEX_ROOT redirected every
  FILE path into a sandbox but Keychain writes still hit the machine-global
  login Keychain - a sandboxed test switch on a Mac could overwrite the REAL
  Claude token. All Keychain operations are now disabled under SWAPDEX_ROOT
  (file-only, like Linux).
- **Keychain resolution: exact match first.** When swapdex sees the same
  CLAUDE_CONFIG_DIR that `claude` launches with, the computed suffixed service
  name is used directly; the dump-keychain scan (which can pick a stale sibling
  when several suffixed items linger) is now only the fallback.
- **`doctor` keychain check has real teeth now.** 0.23.0's mismatch check could
  effectively never fire (the switch path resolves its target from the same
  scan). It now flags the two detectable causes: several suffixed items with no
  CLAUDE_CONFIG_DIR to break the tie (the scan can only guess), and the
  env-computed name disagreeing with the resolved target - each with the exact
  cleanup command.
- **Add-account sign-out verification is stricter.** It now also requires the
  credential to actually be GONE (not just the identity changed), so a residual
  second Keychain item can never lead to a profile pairing the OLD token with
  the NEW account's identity. Aborts and restores instead.
- **`quota`: a corrupt saved token no longer masquerades as "network down".**
  It is reported per-account ("saved token unusable") and the other accounts
  are still fetched; previously it could abort the whole run with a false
  "could not reach api.anthropic.com".
- **`quota --json` names are clean.** `name` no longer carries the " (active)"
  display suffix (the `active` field already says so) - safe to feed back into
  `swapdex use`.
- **curl is pinned** to /usr/bin/curl when present (PATH fallback otherwise) -
  the same PATH-shadowing discipline as /usr/bin/security - and a non-zero curl
  exit is now always a transport error (a partial body can not be parsed as a
  response).
- TUI: mouse wheel scrolls the doctor/usage/quota panels; `%` (quota) works
  before any profile is saved; a failed quota shows its error in the panel
  instead of rendering blank; a Down-key on an empty open-menu no longer
  underflows.
- README: the "macOS Claude is issue #1" install note was stale (Keychain
  switching shipped in 0.17-0.19); countdown format examples now match the
  actual output ("2h 14m").

### Added
- E2E tests for `quota` against a fake curl (SWAPDEX_CURL fixture hook, like
  SWAPDEX_SESSIONWIKI_JSON): clean JSON names, expired snapshots, and the
  no-false-offline behavior are now regression-locked. Unit tests for the
  countdown/bar renderers and the new keychain verdicts.

## [0.23.0] - 2026-07-10

### Added
- **`swapdex doctor` now diagnoses why a macOS switch "does not stick".** The
  #1 durable cause of "I switched but the old Claude account is still active" is
  a Keychain service-name mismatch: swapdex writes one item while Claude Code
  reads another (the suffixed `Claude Code-credentials-<hash>` that appears when
  CLAUDE_CONFIG_DIR is set). Doctor now shows Claude's real Keychain item(s),
  the one swapdex targets, and - on a mismatch - the exact fix (launch swapdex
  with the same CLAUDE_CONFIG_DIR you launch `claude` with). Read-only, macOS
  only; reuses the existing keychain discovery, so nothing new touches a
  credential. This turns a silent failure into a self-serve, actionable finding.

## [0.22.0] - 2026-07-10

### Fixed
- **CRITICAL: add-account no longer signs you out of your other accounts.**
  0.19.0 made the add-a-new-account flow run `claude auth logout` to clear the
  macOS Keychain. That command REVOKES the OAuth token server-side, which killed
  the snapshot swapdex had just saved for the current account - and, because the
  refresh token is shared, could invalidate every saved profile for that
  account. The result was "all my logged-in accounts got signed out". Sign-out
  is now LOCAL only (clear the Keychain item + credential file, exactly what
  claude-swap and Symbioose do) - it never revokes, so a saved login is always
  restorable. A regression test asserts swapdex never invokes `claude auth
  logout` and that the previously-saved profile's token survives an add-account.

  If accounts were already signed out: re-login each once (`claude`, then
  `/login`), then `swapdex add <name> --update` to re-save the fresh token.
  Normal `swapdex use` between saved accounts never had this problem.

## [0.21.0] - 2026-07-10

### Added
- **`swapdex quota` - remaining balance per Claude account.** The one opt-in
  network command: it reads each account's remaining 5h/7d quota (and per-model
  weekly windows) from Anthropic's official OAuth usage endpoint, using that
  account's *own* access token. Read-only, and it spends zero message quota. The
  active account is always live; a saved account whose token has expired reports
  so rather than showing a stale number - swapdex still never refreshes tokens,
  which is the line between a switcher and a rotator. Also in `swapdex ui` under
  the `%` key, and `swapdex quota --json` (which includes the raw response for
  any unexpected shape).

### Changed
- The "no network, ever" claim is now stated precisely: the switcher has no HTTP
  client in its dependency graph (still CI-asserted) and never touches the
  network; the new opt-in `quota` command shells out to `curl` to read your own
  balance and is the sole, hand-invoked exception. README and the network badge
  updated to say so honestly.

## [0.20.0] - 2026-07-10

### Fixed
- **No more constant "expired".** Claude access tokens live ~1h and Claude
  Code refreshes them silently, but swapdex flagged every saved Claude
  profile `(expired)` the moment the access token lapsed. The marker (and
  the switch-time warning) now fire only for a snapshot older than 30 days,
  whose refresh token may actually be dead - matching Codex/Gemini/Antigravity.
- **Opening a conversation offers only the tools the account has.** A
  Claude-only profile no longer shows Codex/Gemini/Antigravity; a single-tool
  switch goes straight to that tool's folder browser. The session list also
  falls back to any-account when none are attributed (so the menu isn't
  empty), and the sessionwiki lookup timeout is 2s -> 5s.

### Added
- **Usage in the UI** (press `u`): tokens used per account, read locally.
  Labelled honestly - swapdex is no-network, so this is tokens USED on this
  machine, not the vendor's remaining quota.

## [0.19.0] - 2026-07-08

### Fixed
- **Adding a new Claude account now works on macOS.** The flow tried to clear
  Claude's Keychain item with an external `security` call, which is not
  ACL-authorized to do so reliably - so Claude stayed signed in and dropped
  you back into the same session. swapdex now uses Claude Code's own
  non-interactive auth commands: `claude auth logout` to sign out (Claude
  holds the Keychain ACL, so it actually clears the token) and `claude auth
  login` to sign in (just the OAuth step, no workspace-trust detour). Direct
  file/Keychain cleanup stays as a fallback for older Claude builds. Same on
  Linux/WSL.

## [0.18.1] - 2026-07-08

### Fixed
- **macOS Claude add-account: target the real Keychain item, and verify the
  sign-out.** swapdex now discovers Claude's Keychain item first (preferring
  the hash-suffixed entry - the real credential - over a bare stray) rather
  than trusting a computed name, since swapdex may not see the same
  `CLAUDE_CONFIG_DIR` the user launches `claude` with. And after the local
  sign-out the add-account flow verifies the account is actually cleared; if
  swapdex couldn't clear the Keychain it aborts with guidance and restores,
  instead of opening Claude straight back into the same session.

## [0.18.0] - 2026-07-08

### Changed
- **macOS Claude Keychain, done right** (from decompiling Claude Code's own
  bundle and reading the mature switchers). The Keychain service name is now
  COMPUTED exactly as Claude Code computes it - `Claude Code-credentials`
  plus a `-sha256(CLAUDE_CONFIG_DIR)[..8]` suffix when that env var is set -
  so swapdex targets the right item even when `CLAUDE_CONFIG_DIR` is set (the
  case that hardcoding tools get wrong), with runtime discovery as a
  fallback. All Keychain calls go through `/usr/bin/security` (the same
  binary Claude used to create the item, so its ACL already trusts it - no
  "Always Allow" prompt), target the item by account (`$USER`), and pass the
  token as hex over stdin so it never appears in `ps`. Linux/WSL unchanged.

## [0.17.2] - 2026-07-08

### Fixed
- **macOS Claude Keychain: target the item by account, not service alone.**
  Reading/deleting Claude's Keychain credential matched by service name
  only, so a stray bare `Claude Code-credentials` item (an older swapdex may
  have written one) could be hit instead of Claude's real item, leaving
  Claude logged in. Read and delete now pass `-a <account>` (the item's own
  account, else `$USER`) to target exactly Claude's credential, and delete
  also clears a distinct stray. Confirmed against Anthropic's auth docs and
  the community switchers: the macOS credential is the Keychain item plus
  the `oauthAccount` block in `~/.claude.json`, and `CLAUDE_CONFIG_DIR` does
  not isolate it on macOS - a Keychain swap (what swapdex does) is correct.

## [0.17.1] - 2026-07-08

### Fixed
- **macOS Claude Keychain: use the REAL service name.** 0.17.0 assumed the
  Keychain service was exactly `Claude Code-credentials`, but Claude's item
  has a per-install hash suffix (e.g. `Claude Code-credentials-5953ba74`), so
  swapdex operated on the wrong item and Claude stayed signed in. The service
  name is now discovered at runtime from the login keychain's attributes
  (no password prompt) and read/write/delete target it. On first access
  macOS will ask to allow swapdex to read the item - choose "Always Allow".

## [0.17.0] - 2026-07-08

### Added
- **Claude Code account switching on macOS** (issue #1). Claude on macOS keeps
  its login in the login Keychain rather than a file, so swapdex previously
  refused to switch it there. The Claude adapter now reads and writes the
  Keychain (via `security`): `capture` reads the token from the file or the
  Keychain, `apply` writes it to both plus the `.claude.json` identity with
  all-or-nothing rollback, and the add-a-new-account flow deletes the Keychain
  item so Claude prompts a fresh sign-in. Linux and WSL are unchanged
  (file-based); the Keychain code is a no-op off macOS.

## [0.16.3] - 2026-07-08

### Fixed
- **A left-open `swapdex login` no longer locks the whole store.** The
  add-a-new-account flow held the store lock across the interactive tool
  sign-in (which can take minutes or be left open), so while it was open
  every other operation - rename, use, restore - failed with "another
  swapdex is mid-switch". This was the macOS "rename doesn't work" report:
  a half-finished login had permanently locked the store. The lock now
  covers only the store writes and is released during the sign-in. The busy
  message also names the likely cause.

## [0.16.2] - 2026-07-08

### Fixed
- **Renaming in the UI now mutates the store directly** instead of shelling
  out to a `swapdex rename` subprocess. The subprocess resolved the binary
  via `current_exe()`, which can misbehave under some installs/wrappers and
  make the rename a silent no-op while the UI still refreshed and looked
  fine. It now renames in-process with the same validation, lock, and
  collision check as the CLI.

## [0.16.1] - 2026-07-08

### Fixed
- **Adding a new account that signs you back into the SAME one.** swapdex
  removes the local login and opens the tool, but it cannot make the tool's
  OAuth show an account picker - with a live browser session, the tool signs
  you straight back into the same account. The old flow printed a note but
  still saved that account under the new name, leaving a duplicate profile
  and no actual new account. Now it saves nothing under the new name,
  restores the login as it was, and explains per-tool how to reach the other
  account (sign out at claude.ai / chatgpt.com, or pick the other Google
  account) - printed both up front and if it happens.

## [0.16.0] - 2026-07-08

### Changed
- **Opening a new conversation is now a folder BROWSER, not a text field.**
  You no longer type or memorize a path: each level lists its
  subdirectories, Enter/Right descends, Left/Backspace (or the `..` row)
  goes up, a `~ (home)` row jumps home, and `> open here` launches the
  conversation in the current directory. Fully mouse-driven too - scroll,
  click a folder to enter it, click "open here" to launch. Dotfiles are
  hidden and the current path is shown in the title.

## [0.15.0] - 2026-07-08

A full UI overhaul, by user request: the picker is now a designed interface,
not a plain list.

### Added
- **A logo header.** The two-tone `swapdex` wordmark (violet SWAP + dimmed
  dex - the same mark the CLI prints) crowns a rounded, violet-titled panel.
  The active profile shows a filled dot, plan tier and warnings are
  colour-coded, and the key hints render the keys in violet. The logo drops
  automatically on short terminals so the list keeps its room.
- **Every feature is reachable in the UI now**: `n` renames the selected
  profile, `?` opens a read-only `doctor` health panel (with a "checking..."
  frame so it never looks frozen), alongside the existing switch / open /
  add / restore / delete.
- **Onboarding.** An empty store opens a welcome screen that detects the
  tools you're already logged into and offers to save them as your first
  profile with one key (`s`). A bare `swapdex` opens this for a
  fresh-but-logged-in user too.
- **Mouse.** Scroll to move the selection, click a menu item to choose it,
  click a profile row to select it (Enter still performs the switch, so a
  stray click never switches by surprise).

Every UI action runs the same subprocess command path as the CLI, so there
is still exactly one implementation of each.

## [0.14.0] - 2026-07-08

Three more lenses (a threat-model security audit, a model-based random-walk
soak, and a distribution-surface pass) plus a direct user report.

### Changed
- **A bare `swapdex` on an interactive terminal now opens the picker** when
  you have saved accounts, instead of printing a banner that flashes and
  returns (which read as "it opened and closed"). Pipes, dumb terminals,
  and fresh machines still get the banner + hints, and a bare run never
  creates the store.

### Fixed
- **Security (symlink escape):** a symlinked `accounts/<name>` or store
  directory could redirect a credential write OUTSIDE the 0700 store - the
  symlink refusal only checked the final path component. Every store
  read/write now verifies each component under the store root.
- **Security (MCP):** the read-only MCP server no longer reflects an
  attacker-controlled tool/method name back into its JSON-RPC error text.
- Declining the `add --update` repoint prompt printed "not logged in to any
  selected tool" and exited 3 - a lie; it now says nothing was saved
  because you declined, and exits 0. (Found by the soak.)
- The CI "no network" guard is broadened from 5 HTTP-client names to also
  fail on tokio/rustls/native-tls/openssl/socket2/hickory/quinn/h2, so a
  future socket-capable dependency can't slip the "100% local" promise.

### Verified by the security audit (no changes needed)
- The usage cache holds no token text (only ids/timestamps/counts); error
  messages are secret-free even when the token itself is malformed; the MCP
  server is strictly read-only and exposes no token, uuid, or path; the
  atomic temp file is created 0600 with no widening window; `ensure_not_root`
  guards every credential-mutating entry point.

## [0.13.0] - 2026-07-08

Four new audit lenses (upgrade compatibility, environment torture, parser
fuzzing, docs-vs-behavior contracts) plus real-machine profiling.

### Performance
- **`usage` on a heavy machine: ~20s -> ~0.5s.** A heavy week holds ~1GB of
  transcripts inside the 7-day window; usage reparsed all of it every run.
  Files are now parsed once into a per-file events cache (keyed by
  mtime+size, pruned to the window, atomic 0600) and cache misses parse
  across up to 8 threads. Cached and uncached outputs are byte-identical.

### Fixed
- **A future-stamped backup no longer hijacks `restore`.** One switch under
  clock skew (NTP jump, VM resume) wrote a backup stamp that shadowed every
  real backup forever - restore could silently no-op or restore a stale
  THIRD account, and the ghost survived pruning. Stamps more than an hour
  in the future now sort as the oldest everywhere.
- An unwritable store says so ("store is not writable: ...") instead of the
  unwinnable "another swapdex is mid-switch; try again"; doctor-adjacent
  lock errors are distinguished from real contention.
- A legacy all-whitespace profile (0.2.x allowed creating them) is
  manageable again - the whitespace rule moved to creation time, like the
  `-` reservation, so `rm`/`rename`/`use` still work on it after upgrade.
- Two separate invocations inside one wall-clock second no longer collide
  in `restore`'s last-switch scoping: timeline events carry a
  per-invocation discriminator (legacy events fall back to ts grouping).
- `TERM=dumb` (or empty) on a real terminal gets the plain numbered prompt
  instead of raw ANSI escapes.
- The MCP server's oversized-line resync is constant-memory - a 200MB
  no-newline request used to allocate 200MB just to skip it.
- Seven doc/string drifts from the contract audit (76 contracts verified
  OK): the ui pipe-fallback claim, exit-code rows 2 and 3, the backup
  guarantee's unreadable-live exception, the ui --help text, the two-tool
  top help/banner, and the status sample's missing tier.

### Verified (no changes needed)
- Upgrade compatibility is fully clean: stores created by 0.2.1 / 0.5.0 /
  0.9.2 read perfectly (and 0.12-created stores read back on old binaries);
  timeline compaction stays bounded through 2,200 events; backups stay at
  2 per tool.
- Fuzzing: 890 mutants / ~3,000 invocations across all four credential
  parsers, store snapshots, timeline, native session files, MCP JSON-RPC,
  and every --json output - zero panics, zero hangs, zero secret leaks,
  zero wrong-account results.

## [0.12.1] - 2026-07-08

A delta audit on the bug-sweep itself (fixes breed bugs) plus the last
"observation" items.

### Fixed
- **The login repoint guard could be bypassed** when the target profile's
  saved snapshot was unreadable - corrupt and absent were conflated, so a
  corrupt snapshot let the new sign-in silently overwrite the profile. An
  unreadable snapshot now counts as "different" and asks.
- **Refusing a repoint no longer discards your completed sign-in.** You get
  to save the NEW account under a different name; only skipping that
  explicitly discards it, and the message now says so honestly (the old one
  claimed "keep both accounts" while destroying one).
- The interactive sign-in also rides out **SIGQUIT** (Ctrl+backslash), not
  just Ctrl+C.
- Ghost profile dirs (no known tools; hidden from `ls`) are treated
  consistently by `rename`: not a valid source (exit 5), and colliding with
  one as target is a clean "already exists" (exit 6, was a hard error).
- `usage` prints an honest note when gemini/antigravity are logged in -
  those CLIs keep no local token transcripts, and silence must not read as
  zero usage.
- setup skips a tool whose login cannot be read instead of aborting the
  whole wizard; the login flow's keep-name suggestion falls back to `main`
  when no email exists on disk; the ui shows what to do after the last
  profile is deleted instead of an empty box.

## [0.12.0] - 2026-07-07

The bug-sweep release: three independent adversarial audits (a fresh-user
walkthrough of every command, a logic review of the newest code, and the
add-a-second-account journey run for each tool) plus the unified login flow.
24 defects fixed, each with a regression test.

### The big ones
- **Adding a second account now truly works for ALL four tools.** The
  save-current / sign-out / fresh-sign-in / capture flow existed only for
  Claude; gemini and antigravity dead-ended in guidance whose instruction
  saved the WRONG account under the new name, and codex's "already logged
  in" no-op did the same silently. One tool-generic flow now, with
  automatic restore on any failure - including a shell Ctrl+C mid-sign-in,
  which used to leave you signed out of everything.
- **A corrupt live ~/.claude.json is diagnosed as such** - previously every
  switch blamed the profile snapshot, both suggested remedies failed, and
  doctor said everything was ok.
- **Multi-tool switches no longer abort on the first failing tool** - the
  others proceed and a summary names what failed (exit 1).
- **Enter-through setup saves all four tools** - the "replace it?" prompt
  silently skipped every tool after the first.
- **The ui no longer panics after deleting the last profile.**

### Also fixed
- login guards repointing an existing profile to a different account, and
  rejects the reserved name `-`; non-TTY login-while-logged-in exits 3.
- rename rewrites timeline attribution (usage/sessions no longer report a
  dead profile name forever).
- Multi-tool ls/ui prefer Claude's real plan tier over antigravity's
  auth_method; Antigravity saves print an honest "cannot confirm WHICH
  Google account" note (no identity exists on disk).
- doctor checks live credential file permissions for all four tools, its
  backups/tools lines cover all four, and it diagnoses corrupt
  .claude.json by name.
- A `use` typo prints one line; ls hides crash-debris dirs and unknown
  tool subdirs; whitespace-only names are rejected; the invalid-name
  message states the real rules; fresh-install apply failures clean up
  the half-written file; bare `~` expands in folder prompts; native
  session titles no longer drop real prompts starting with `<`.

## [0.11.0] - 2026-07-07

Deep account dig, round 2: the rotation invariant ("a profile always holds
this account's newest known login") now holds on EVERY path that touches the
live login, and a profile's identity can no longer change silently.

### Fixed
- **`restore` refreshes the outgoing account's profile** with its latest
  (possibly rotated) tokens before undoing a switch - the same stale-token
  fix 0.10.0 gave `use`.
- **A no-op `use` is now a sync point**: switching to the already-active
  profile refreshes its snapshot from the live login (tokens rotate while
  you work). No backup and no timeline event - nothing is switching.
- **`add --update` no longer silently repoints a profile** to a different
  account. Logged into B while updating a profile that holds A: on a
  terminal it asks; non-interactively it refuses with exit 7 and shows both
  the keep-both and the explicit-repoint commands. Same-account updates
  (the documented stale-token refresh) pass through unchanged.

## [0.10.0] - 2026-07-07

A deep dig into account handling itself.

### Fixed
- **Stale-profile token rotation** - the deepest account bug a switcher can
  have. Providers ROTATE refresh tokens while an account is in use, so a
  profile snapshot goes stale the moment you work on that account; switching
  away and back later could restore a refresh token the provider had already
  revoked, forcing a re-login and making the switch look broken. Now `use`
  (and the `login` flow's stash) write the outgoing live capture - the
  freshest known tokens - back into EVERY profile holding that account
  before switching. A profile now always means "this account's newest known
  login", not "the login as of the day you saved it".
- **Store permissions self-tighten.** Snapshots are tokens, and doctor's
  store check only looked at the top-level directory - `cp -r`, backup
  tools, or a loose umask could leave a world-readable token file inside
  unnoticed. Opening the store now walks it and re-tightens every dir to
  0700 and every file to 0600, best-effort, on every command.

### Verified in the same dig (no changes needed)
- Symlinked credential files are refused with a non-zero exit.
- Two profiles holding the same account both stay fresh under the new
  rotation rule; the active marker points at the first match.

## [0.9.2] - 2026-07-07

Another angle-testing round as a user (tiny terminals, Unicode names, wrong
keys, error paths, full journeys through a pty). Four fixes.

### Fixed
- **Ctrl+C now quits the ui** from any screen. Raw mode swallows the signal,
  so the key was silently ignored - and it is the first key a user in
  trouble reaches for.
- **setup's "add another account" step asks WHICH tool** (all four) and runs
  the same one-flow login. The old block was Codex-only - the root of "it
  keeps asking about Codex accounts" in real use.
- setup's intro line names all four tools, not "Claude Code / Codex".
- `login` without `--tool`: a wrong number at the tool question re-prompts
  instead of silently cancelling.

### Verified in the same round (no changes needed)
- 4-line terminals render without panicking; Unicode/CJK profile names align;
  `--open`/`--dir` error paths exit non-zero with clear messages; the full
  ui add-account journey returns to the picker with the new profile active.

## [0.9.1] - 2026-07-07

### Fixed
- Esc in the folder prompt goes back ONE step (to the conversation menu),
  not two - a double-tapped Esc could accidentally quit the whole ui.
  Found by driving the ui end-to-end as a user through a pty.

## [0.9.0] - 2026-07-07

Two more real-use asks, same day.

### Added
- **Sessions without sessionwiki.** The post-switch menu now reads recent
  sessions STRAIGHT from each tool's own store (`~/.claude/projects`,
  `~/.codex/sessions`) when sessionwiki is absent - titles from the first
  user message, resume via the tool's native mechanism (`claude --resume
  <id>` in the session's own folder, `codex resume <id>`). A session's
  recorded cwd is only trusted when it exists as a real local directory.
  sessionwiki, when installed, still provides the richer cross-tool view.
- **The ui stays up** (ccusage-style): one persistent full-screen session.
  Switching shows its condensed result in the status line and refreshes the
  list in place; `o` opens the conversation menu for the selected profile
  (recent sessions + new-conversation entries with an in-UI folder prompt);
  Esc returns to the list. Opening a conversation is the one action that
  leaves - that is the point of a switch. Internally a switch runs this same
  binary as a subprocess, so there is still exactly one switching
  implementation.

## [0.8.0] - 2026-07-07

### Added
- **Switch, land in a conversation.** The post-switch menu now opens the tool
  itself: pick a recent session by number to resume it in its own folder
  (via sessionwiki), or `c`/`x`/`g`/`a` to open a NEW claude/codex/gemini/agy
  conversation - it asks which project folder (Enter keeps the current one,
  `~` expands). And `swapdex use <name> --tool claude --open [--dir <path>]`
  does switch-and-launch in one command. Real-use feedback: switching is not
  done until the conversation is open.

## [0.7.0] - 2026-07-07

Real-use feedback release: the three things that actually hurt.

### Added
- **Add a NEW account in one flow**: `swapdex login <name> --tool claude`
  while already logged in now does the whole thing - saves your current
  login (profile + store backup), signs you out locally, opens Claude Code
  for the fresh sign-in, and captures the new account. If the sign-in does
  not complete, your previous login is restored automatically; it can never
  be lost. (Previously this case printed instructions and stopped - the
  single most-hit wall in real use.)
- **Full-screen `ui`** on a real terminal: arrow keys, Enter to switch, `a`
  add a new account, `r` restore, `d` delete (with confirm), `q` quit -
  the llmux-style experience, by direct request. Every action runs the
  exact same command path as the CLI; piped stdin falls back to the plain
  numbered prompt. (ratatui with the crossterm backend only; the "no HTTP
  client in the dependency graph" guarantee is unchanged.)

### Changed
- `login` without `--tool` ASKS which tool instead of silently preferring
  Codex when it is installed - the old guess kept steering Claude users to
  the wrong tool.
- Tool ordering everywhere (setup, ls, status, doctor) leads with Claude
  Code, then Codex, Gemini, Antigravity.

## [0.6.0] - 2026-07-07

### Added
- **Antigravity support** (Google's agentic CLI, binary `agy`): its token at
  `~/.gemini/antigravity-cli/antigravity-oauth-token` is a fourth switchable
  tool - one profile can hold Claude Code + Codex + Gemini + Antigravity and
  a single `use` switches all four. No email or account id is stored on disk,
  so the profile match uses a one-way fingerprint of the refresh token (a
  fresh re-login honestly degrades to "not saved" until you re-add).

### Changed
- Gemini's `ls` marker is `stale` (snapshot refreshed >30 days ago, like
  Codex) instead of `expired`: Gemini access tokens live about an hour and
  the CLI refreshes them silently, so "expired right now" was pure noise.

## [0.5.0] - 2026-07-07

Two headline features: a third tool, and per-account usage.

### Added
- **Gemini CLI support**: `~/.gemini/oauth_creds.json` +
  `~/.gemini/google_accounts.json` are switched together with the same
  both-or-neither rollback the Claude adapter uses. One profile can now hold
  Claude Code + Codex + Gemini and a single `use` switches all three;
  `--tool gemini` scopes any command; `ls`/`status`/`ui`/`doctor`/`restore`
  cover it like the others; sessionwiki's account badges pick Gemini sessions
  up automatically (the timeline join is tool-generic). `--tool all` is the
  explicit everything-selector (alias `both` kept for scripts).
- **`usage` is per-account once a switch history exists**: every token event
  is attributed to the profile active at its timestamp - the same honest join
  `sessions` uses - so "how much have I used on EACH account" finally has an
  answer. What predates your first switch shows as untagged; no history, no
  guessing. JSON grows an `accounts` object per tool.

## [0.4.2] - 2026-07-07

Ecosystem-walkthrough fixes: the integrated flows, from a fresh user's chair.

### Fixed
- The `ui` resume handoff passes `--no-sync`: on a large store the exec used
  to kick off a full index sync - minutes of progress spam that looked like a
  hang in the flagship flow. sessionwiki still self-syncs when the id is not
  yet indexed.
- A present-but-never-synced sessionwiki no longer reads as "0 sessions":
  `sessions` and `status` say "index empty - run `sessionwiki sync` once".
- The sessionwiki read cap rose 1000 -> 50000, so the status summary cannot
  silently understate a large store.

### Added
- `sessions --json`: {"available", "accounts", "total"} for scripting
  (available=false distinguishes "no sessionwiki" from "zero sessions").

## [0.4.1] - 2026-07-07

Fixes from an adversarial audit of the 0.4.0 delta.

### Fixed
- `ui` no longer panics on a session id with multibyte characters (the id
  prefix was a byte slice; now char-based).
- The "any account" continuity fallback now fires on the FIRST real switch -
  the very case it was written for. (The empty-timeline check ran after the
  switch had already written its own event, so it only ever fired on a no-op
  pick.)
- `exec` handoff passes the session id after a `--` separator, so an id that
  begins with `-` can never be parsed as a flag.
- The `SWAPDEX_SESSIONWIKI_JSON` test fixture hook is only honored together
  with `SWAPDEX_ROOT` - a stray env var can no longer redirect a production
  run.

### Docs
- The README demo now shows the full integrated loop: `ui` -> switch ->
  recent sessions -> resume handoff -> `status --short`.

## [0.4.0] - 2026-07-07

### Added
- `ui` completes the loop: pick a recent session by number after the switch
  and swapdex hands off to `sessionwiki resume <id>` directly (a one-shot
  `exec` of the official reopen flow - the session's own tool takes over the
  terminal). Enter skips; nothing ever launches unasked. This is the same
  precedent as `login` driving the official sign-in: an explicit hand-off is
  not a wrapper - swapdex `exec`s and is gone.

## [0.3.1] - 2026-07-07

### Added
- `ui` shows a continuity hint after the switch: the picked account's recent
  sessions (id, relative age, tool, title) with the one command to reopen one
  (`sessionwiki resume <id>`) - switch, land back in the work you switched
  for. Before the first recorded switch, when nothing can be attributed yet,
  it honestly falls back to the most recent sessions of any account and says
  so. Requires sessionwiki; silently absent otherwise.

## [0.3.0] - 2026-07-07

### Added
- `swapdex ui`: an interactive picker - every profile with its account,
  active marker, and the session summary; type a number to switch, Enter or
  `q` cancels. The selection runs the exact same safe `use` path (backup,
  validate, atomic apply), so a human picking a number IS the explicit
  switch - the no-auto-rotation bright line is untouched. Deliberately
  stdin-only: no raw-mode TUI crate, nothing socket-shaped enters the
  dependency graph.

## [0.2.2] - 2026-07-07

### Fixed
- `ls` aligns by display width, so a CJK profile name (two columns per
  character) no longer shears the table.

### Docs
- The `status --short` line drops straight into Claude Code's own status line
  (`statusLine` snippet in the README) - the active account stays visible
  inside the tool you are switching.
- An honest Alternatives section (claude-swap, aisw, caam) with each
  project's trade-offs and when to pick them over swapdex.

## [0.2.1] - 2026-07-06

Fixes from an adversarial audit of the 0.2.0 delta, plus scripting/completion
polish.

### Fixed
- `use ""` (an unset shell variable) matched a single profile as a "unique
  prefix" and performed a real switch; an empty name is now rejected (exit 2)
  with the live login untouched.
- `use -` can no longer re-pick the profile you are already on when the live
  identity is unreadable (the newest switch's destination is excluded); the
  refusal message says the real reason when both profiles are active; and
  `--tool` now scopes the `-` resolution.
- macOS Keychain-mode installs: a bare `use`/`restore` skips claude-code with
  a note and keeps switching Codex, instead of aborting the whole command.
- `doctor`: the store-permission check could never fire (the store self-heals
  its mode on open) - it now reports what it found; the expired/stale remedy
  says "log in to that account" first, so following it verbatim can no longer
  overwrite the profile with whatever account happened to be live.
- `rm` checks the profile exists before asking y/N.
- `manpage` failures exit 1 instead of printing nothing successfully.
- A legacy profile literally named `-` stays manageable after the upgrade
  (`-` is rejected only when creating/renaming).
- A bare `swapdex` no longer creates the store directory as a side effect.

### Added
- `ls --names`: bare profile names one per line; the docs gain a verified
  bash/zsh snippet that tab-completes profile names for `use`/`rm`/`rename`.
- `add` with no name asks on a terminal (name suggested from the live
  account); non-interactively it errors with the fix.
- `doctor` verdicts are colored on a TTY; NO_COLOR is respected everywhere.
- The demo GIF shows `use -`, `status --short`, and the colored doctor.

## [0.2.0] - 2026-07-06

Daily-driver ergonomics: the goal is a switch in two keystrokes and zero
guessing about where you stand.

### Added
- `swapdex use -`: toggle to the previous/other profile, like `cd -` /
  `git switch -`. With two profiles it is simply the other one; with more it
  is the profile you were on before (from the switch timeline). `-` is now a
  reserved name.
- Unique-prefix matching on `use`: `swapdex use w` resolves to `work` and says
  so; an ambiguous prefix refuses and lists the candidates (switching is a
  write - it never guesses).
- `swapdex status --short`: one compact `claude:work codex:personal` line for
  shell prompts and statuslines (starship/PS1 snippet in the README).
- A bare `swapdex` now shows the active accounts under the banner, so the
  naked command answers "where am I?".

### Changed
- `rm` asks y/N on a terminal instead of demanding `--yes`; scripts keep the
  explicit `--yes` requirement (exit 7 when stdin is not a tty).

## [0.1.9] - 2026-07-06

### Added
- `swapdex manpage`: prints the man page (roff) to stdout. Homebrew installs
  it - and shell completions - automatically.
- A demo GIF of the core loop (ls -> use -> status -> restore -> doctor) at
  the top of the README.

### Fixed
- `use`/`restore` no longer print the running-session warning under
  `SWAPDEX_ROOT`: an isolated root's credentials are not the ones a live
  session uses, so the warning was a false positive there.

## [0.1.8] - 2026-07-06

### Added
- `swapdex doctor`: local health check - store permissions, every saved
  snapshot (unreadable/expired/stale), both live logins (including the
  corrupt-file case), backups, `.claude.json` permissions, and the CLIs on
  PATH. Each finding ends with its remedy. Exit 0 healthy, 9 when problems
  were found. Local only, never the network.

### Changed
- The switch timeline file is bounded (compacts to the newest 1000 events)
  instead of growing forever.
- `add` hints about quoting when a profile name contains spaces.

## [0.1.7] - 2026-07-06

Findings from a two-track review (adversarial code audit + a new-user
walkthrough), all fixed and regression-tested.

### Added
- `swapdex restore [--tool ...] [--dry-run]`: put back the login that was live
  before the last switch. `use` has always backed up the outgoing login (even
  one never saved as a profile), but there was no command to bring it back - a
  bad switch meant hand-copying files. `restore` backs up the current login
  first, so running it again toggles between the two. A bare `restore` scopes
  itself to the tool(s) the last switch touched, and it skips a torn backup in
  favor of an older intact one.
- `use` warns when the OUTGOING login is not saved as any profile (only the
  last 2 backups remember it), and when a live session of the switched tool is
  running.

### Fixed
- `usage` was wrong in both directions: Codex was undercounted 10-100x (it
  read the per-request `last_token_usage` as if it were cumulative; now it
  windows the deltas of the monotonic `total_token_usage` by event time) and
  Claude was overcounted ~2.5x (one line per content block repeats the same
  `message.id`, and resumed sessions copy messages into new files; now deduped
  by message id). Also ~9x faster (streaming + pre-filter instead of
  whole-file reads; 12.2s -> 1.3s on a 927MB transcript set).
- A corrupt live credential file no longer blocks recovery: `use <profile>`
  warns and replaces it (previously it aborted - the one command that could
  fix the file refused to run), `status` reports "login file unreadable" per
  tool instead of dying mid-output, and `restore` tolerates it too.
- macOS: `use`/`add`/`restore` on a Keychain-mode Claude Code install now
  refuse with an explanation instead of half-switching (writing a credentials
  file the CLI ignores while flipping the reported identity). `status` and
  `add` explain the Keychain situation. Codex switching works on macOS.
- `rename` to an existing name exits 6 ("already exists", like `add`) instead
  of a generic hard error, and takes the store lock like every other mutation.
- `login <name> --tool claude` with no CLI on PATH exits 3 on stderr (was:
  exit 0 on stdout - scripts saw success where nothing was saved).
- A corrupt saved snapshot is now visible as `(unreadable)` in `ls` with a
  remedy footer, and a failing `use` names the profile and the fix.
- Claude apply: if the rollback after a failed config write ALSO fails (e.g.
  disk full), the error now says so instead of claiming a clean rollback.
- `restore` attributes its timeline event to the restored profile's name, so
  `sessions` no longer blames an account literally named "(backup)".
- setup: Ctrl-D (EOF) at a prompt exits cleanly instead of spinning forever.
- Timestamps with fractional seconds AND a numeric timezone offset
  ("...00.123+09:00") now parse the offset instead of ignoring it.

### Changed
- `use` prints "{tool}: profile 'x' has no {tool} login - left unchanged" when
  a logged-in tool is skipped, instead of silently half-switching; `--dry-run`
  shows the target account's email.
- `ls` aligns by characters (not bytes) and truncates over-long names/emails
  with an ellipsis so one long row cannot shear the table (full values in
  `--json`).
- `status --json` has a stable shape: every key present on every row (null
  when unknown) plus an `unreadable` flag.
- Parent directories swapdex creates for credential files (e.g. a fresh
  `~/.codex`) are 0700, not umask-default.

## [0.1.6] - 2026-07-06

### Added
- `swapdex usage [--json]`: recent local token usage per tool over the last 5h
  and 7d, summed from `~/.claude` and `~/.codex` session logs. A machine-wide
  activity gauge (not tagged by account, not the billed quota) so you can tell
  when to switch. Reads local files only - never the network, keeping the
  switcher-not-rotator stance intact.
- `use` now warns (best-effort) when the tool being switched has a live session
  running: a running session holds the old token and can overwrite the login
  you just switched to on its next refresh, so it prints a note to restart it.
  Detection is an exact process-name match (never a false alarm from a stray
  path), local only.

## [0.1.5] - 2026-07-06

### Changed
- `swapdex login --tool claude` now drives the flow instead of only printing
  guidance: if you are not logged in it opens Claude Code so you can sign in and
  auto-captures the result; if you already are, it guides the add/switch step.
  (Claude Code has no login subcommand, so a re-login to a different account is
  done inside the app.)

## [0.1.4] - 2026-07-06

### Added
- Guided onboarding: `swapdex setup` (interactive wizard - saves the accounts
  you are logged into, offers to add more, shows how to switch) and
  `swapdex login <name>` (log in and save in one step). The empty state and the
  no-argument banner now point new users to `swapdex setup`.

### Fixed
- `login`/`setup` back up the current Codex login before running `codex login`
  (which deletes `~/.codex/auth.json`), so an interrupted login is never lost.

## [0.1.3] - 2026-07-04

### Fixed
- `ls`, `status`, and the MCP `list_accounts` track the active account per tool
  (`active_tools`), fixing a mixed cross-tool state that marked both profiles
  active with a bare `*`.
- Removed the dead `active.json` hint - the live login drives every marker, so
  this dropped per-switch fsync churn and a corrupt-file surface.
- `ls` uses two-pass column widths and falls back to the tier when an email is
  missing (no stray leading-space `[tier]`).
- `session_link` skips the sessionwiki shell-out under `SWAPDEX_ROOT` so an
  isolated run never reads the host's real sessions.

## [0.1.2] - 2026-07-03

### Fixed
- `--tool` is a strict value set: a typo (`--tool cluade`) is rejected with the
  possible values instead of silently falling through to both tools.
- `use` no longer reports "already active" when the account id is empty, which
  could have kept the wrong account.
- `ls`/`status` inspect all of a profile's tools; Codex identity and the
  stale/expired marker were previously hidden behind the alphabetically-first
  `claude-code`.
- `add` (default) attaches a newly-available tool without forcing `--update`.

### Added
- The npm package ships its README (was blank on npmjs).

## [0.1.1] - 2026-07-03

### Added
- Shell completions: `swapdex completions <bash|zsh|fish|...>`.
- `status --json` for scripting.
- `ls` marks a saved login `(expired)` (Claude) or `(stale)` (Codex) so you know
  to re-capture it.

## [0.1.0] - 2026-07-03

### Added
- Initial release. Switch between multiple Claude Code and Codex login accounts
  locally: `add`, `use`, `ls`, `status`, `rm`, `rename`, `sessions`, and a
  read-only `mcp` server. In-place credential file swap, hardened for safety
  (0600 files, back-up-then-apply, symlink/root refusal, atomic writes, and a
  build-enforced no-network guarantee). Distributed via crates.io, Homebrew,
  npm, and prebuilt release binaries.
