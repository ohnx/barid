# Fuzzing barid

Three [libFuzzer](https://llvm.org/docs/LibFuzzer.html) harnesses, built with
AddressSanitizer and UndefinedBehaviorSanitizer:

| target         | what it exercises                                                |
|----------------|------------------------------------------------------------------|
| `fuzz_smtp`    | a whole client session, through the same steps that the worker threads run: `networker_step()` (epoll, line buffering, the SMTP state machine, address and DATA handling) and `serworker_step()` (delivery, the mbox writer, the reply) |
| `fuzz_forward` | forwarding (`src/forward.c`): what barid makes of the replies from the server that it passes mails on to |
| `fuzz_spf`     | barid's SPF check (`src/spfcheck.c`, on libspf2) of an attacker-controlled MAIL FROM address against attacker-controlled DNS packets, the way the delivery workers make it |

`fuzz_smtp` inputs are raw session transcripts, like the old AFL seeds (now in
`corpus/smtp/afl-*`). An input can start with `!` and a flags byte that picks
the account/domain whitelists, STARTTLS, failing mailbox writes, forwarding, and
how the input is split across `read()` calls; see the comment at the top of
`fuzz_smtp.c`. Mailbox writes go to memory, and TLS is a stand-in that doesn't
encrypt but holds on to whole records like mbed TLS does.

Besides sanitizer reports, the harness fails when a session doesn't add up:
every command must get exactly one reply; a mail must get a 250 if and only if
it was delivered, as it was sent (apart from what the mbox format changes) and
only to safe mailbox names on the whitelists; no mbox message may contain a forged `From ` line; no client
may be left waiting with unread data; and the outcome must not depend on how
the input was split up (each input runs twice, split differently).

When mails are forwarded, a stand-in for the other server gets them. It has to
get exactly what the client sent, and nothing that servers could disagree about:
no bare CR or LF, and no address that can be read in two ways. The client has to
get the replies that this server gave.

## Building and running

Needs clang with the libFuzzer runtime (on Debian/Ubuntu: `libclang-rt-dev`).
Build barid normally first so the libraries in `dist/` exist, then:

```sh
make fuzz
mkdir -p /tmp/corpus-smtp /tmp/corpus-forward /tmp/corpus-spf
fuzz/fuzz_smtp    -dict=fuzz/smtp.dict    -close_fd_mask=2 /tmp/corpus-smtp    fuzz/corpus/smtp
fuzz/fuzz_forward -dict=fuzz/forward.dict -close_fd_mask=2 /tmp/corpus-forward fuzz/corpus/forward
fuzz/fuzz_spf     -dict=fuzz/spf.dict     -close_fd_mask=2 /tmp/corpus-spf     fuzz/corpus/spf
```

The first directory collects new inputs; the second holds the seeds.
`-close_fd_mask=2` keeps barid's log output quiet; harness check failures are
printed to stdout. Add `-fork=N -ignore_crashes=1` to keep going after a crash.
Replay a crash with `fuzz/fuzz_smtp crash-<hash>`.

The fuzz build shrinks barid's limits (`-DLINEBUF=128 -DLARGEBUF=128
-DMAIL_MAX_TO_C=512 -DMAIL_MAX_DATA_C=1500`) so that overlong lines and full
buffers are reachable with small inputs. Build with `make fuzz FUZZ_LIMITS=` to
fuzz with the real limits (and pass a larger `-max_len`).

`fuzz_forward` inputs are the other server's replies, separated by `|`, after two
bytes that say how they arrive and how the connection ends; see the comment at
the top of `fuzz_forward.c`. barid passes on a mail for two recipients
meanwhile, and the harness fails if it doesn't say to that server and to its
client exactly what it should.

`fuzz_spf` inputs are lines: the MAIL FROM address, its domain's SPF record, an
explanation record, the client IP and EHLO name, and a record for names deep
under `inc.fuzz.test` (so that chains of `include:` can end cleanly, as a
sender's own DNS server can make them). What follows them corrupts the DNS
packets that the harness answers libspf2's lookups with; see the comment at the
top of `fuzz_spf.c`. Besides sanitizer reports (for reading past the end of a packet
too), the harness fails when a check makes more than `SPFCHECK_MAX_LOOKUPS`
lookups (`corpus/spf/include-fanout` makes libspf2 on its own do 2186) or
passes a sender that has no SPF record.

`fuzz_spf` compiles libspf2 from `dist/libspf2` with the sanitizers, minus
three known, harmless cases of undefined behaviour listed in `spf.ignorelist`
(they are in upstream libspf2 too, and would otherwise stop every run).

AFL++ can drive the same harnesses: build with `make fuzz FUZZ_CC=afl-clang-fast`.
