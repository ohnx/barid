# Fuzzing barid

Two [libFuzzer](https://llvm.org/docs/LibFuzzer.html) harnesses, built with
AddressSanitizer and UndefinedBehaviorSanitizer:

| target      | what it exercises                                                   |
|-------------|---------------------------------------------------------------------|
| `fuzz_smtp` | a whole client session through `networker_process()` (line buffering, the SMTP state machine, address and DATA handling), then delivery through `serworker_process()` and the mbox writer |
| `fuzz_spf`  | libspf2 evaluating an attacker-controlled SPF record for an attacker-controlled MAIL FROM domain, the way the delivery workers call it |

`fuzz_smtp` inputs are raw session transcripts, like the old AFL seeds (now in
`corpus/smtp/afl-*`). An input can start with `!` and a flags byte that picks
the account/domain whitelists, STARTTLS, and how the input is split across
`read()` calls; see the comment at the top of `fuzz_smtp.c`. Besides sanitizer
reports, the harness fails when delivery would use an unsafe mailbox file name,
mail reaches an account or domain outside the whitelists, an mbox message
contains a forged `From ` line, or the worker thread would exit. Mailbox writes
go to memory, never to disk.

## Building and running

Needs clang with the libFuzzer runtime (on Debian/Ubuntu: `libclang-rt-dev`).
Build barid normally first so the libraries in `dist/` exist, then:

```sh
make fuzz
mkdir -p /tmp/corpus-smtp /tmp/corpus-spf
fuzz/fuzz_smtp -dict=fuzz/smtp.dict -close_fd_mask=2 /tmp/corpus-smtp fuzz/corpus/smtp
fuzz/fuzz_spf  -dict=fuzz/spf.dict  -close_fd_mask=2 /tmp/corpus-spf  fuzz/corpus/spf
```

The first directory collects new inputs; the second holds the seeds.
`-close_fd_mask=2` keeps barid's log output quiet; harness check failures are
printed to stdout. Add `-fork=N -ignore_crashes=1` to keep going after a crash.
Replay a crash with `fuzz/fuzz_smtp crash-<hash>`.

The fuzz build shrinks barid's limits (`-DLARGEBUF=128 -DMAIL_MAX_TO_C=512
-DMAIL_MAX_DATA_C=2048`) so that overlong lines and full buffers are reachable
with small inputs. Build with `make fuzz FUZZ_LIMITS=` to fuzz with the real
limits (and pass a larger `-max_len`).

`fuzz_spf` compiles libspf2 from `dist/libspf2` with the sanitizers, minus
two known, harmless cases of undefined behaviour listed in `spf.ignorelist`
(they are in upstream libspf2 too, and would otherwise stop every run).

AFL++ can drive the same harnesses: build with `make fuzz FUZZ_CC=afl-clang-fast`.
