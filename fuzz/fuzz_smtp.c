/*
 * libFuzzer harness for barid's SMTP session handling.
 *
 * Each input is what one client sends during a session, e.g.
 *
 *   EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<alice@example.com>\r\nDATA\r\n...
 *
 * It goes through a socketpair and epoll to networker_step() and
 * serworker_step(), which is what the worker threads run, so line buffering,
 * the SMTP state machine, and passing clients between the workers all work as
 * they do in the server. Mailbox writes go to memory, and TLS is replaced by a
 * layer that doesn't encrypt but, like the real one, reads whole records from
 * the socket and holds on to what wasn't asked for yet.
 *
 * An input may start with '!' and one flags byte:
 *   bit 0     restrict accounts to "alice bob postmaster" (default "*")
 *   bit 1     accept every domain, "*" (default "example.com example.net")
 *   bit 2     offer STARTTLS
 *   bits 3-5  write the first 200 chunks of the input 1, 2, 3, 7, 64, 1000 or
 *             4096 bytes at a time, to vary read() boundaries (0: all at once)
 *   bit 6     mailbox writes fail
 *
 * Besides sanitizer reports, the harness aborts when:
 *   - a mailbox file name used for delivery is not a plain safe name, or not
 *     on the lists
 *   - an mbox message has a line starting with "From " other than its own
 *     separator line (a forged message)
 *   - a command doesn't get exactly one reply
 *   - a mail gets a 250 without having been delivered, is delivered without
 *     getting a 250, isn't delivered exactly as it was sent, or is refused
 *     without a reason
 *   - the client is forgotten about: data left unread, or not dropped once it
 *     hangs up
 *   - any of the replies or deliveries depend on how the input was split up
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <netdb.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#include "common.h"
#include "networker.h"
#include "serworker.h"
#include "mail.h"
#include "net.h"
#include "smtp.h"

static struct barid_conf conf;
static struct networker nw;
static struct serworker sw;

/* the client's end of the connection, and whether barid closed it */
static int peer, closed;
/* everything that came out of a session: replies, and mbox messages (each
 * after a NUL, "account\n" and followed by a NUL) */
static FILE *out;
static int fail_writes;

/* stdout, because the fuzzer is usually run with stderr closed (barid logs) */
#define FAIL(...) do { \
        printf("FUZZ CHECK FAILED: " __VA_ARGS__); \
        printf("\n"); fflush(stdout); abort(); \
    } while (0)

/* ------------------------------------------------------------ stand-ins */

/* TLS without the encryption. a record is larger than barid's line buffer */
static struct { int fd; size_t off, len; unsigned char buf[300]; } tls;

int __wrap_net_sssl(struct client *client) {
    if (client->state == S_SSL_HS) { client->state = S_HELO; return 0; }
    if (client->ssl || !(client->ssl = calloc(1, sizeof(*client->ssl)))) return -1;
    client->state = S_SSL_HS;
    tls.fd = client->cfd;
    tls.off = tls.len = 0;
    return 0;
}

int __wrap_mbedtls_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len) {
    ssize_t n;
    (void)ssl;
    if (tls.off == tls.len) {
        n = read(tls.fd, tls.buf, sizeof(tls.buf));
        if (n <= 0) return n ? MBEDTLS_ERR_SSL_WANT_READ : 0;
        tls.off = 0;
        tls.len = n;
    }
    if (len > tls.len - tls.off) len = tls.len - tls.off;
    memcpy(buf, tls.buf + tls.off, len);
    tls.off += len;
    return len;
}

int __wrap_mbedtls_ssl_check_pending(const mbedtls_ssl_context *ssl) {
    (void)ssl;
    return tls.off < tls.len;
}

int __wrap_mbedtls_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf, size_t len) {
    (void)ssl;
    return write(tls.fd, buf, len);
}

/* mailboxes in memory. no clock and no DNS, so that a session can be repeated */
int __wrap_mail_serialize_mbox(struct mail *email, const char *account) {
    int r;
    if (fail_writes) return -1;
    fprintf(out, "%c%s\n", 0, account);
    r = mail_mbox_write(email, out);
    fputc(0, out);
    return r;
}

time_t __wrap_time(time_t *t) { if (t) *t = 0; return 0; }

int __wrap_getnameinfo(const struct sockaddr *a, socklen_t al, char *h, socklen_t hl, char *s, socklen_t sl, int f) {
    (void)a; (void)al; (void)h; (void)hl; (void)s; (void)sl; (void)f;
    return EAI_NONAME;
}

/* ------------------------------------------------------------ the client */

/* let the workers handle everything there is, and collect the replies */
static void pump(void) {
    char b[4096];
    ssize_t n;
    int more;

    do {
        more = networker_step(&nw, 0);
        while ((n = read(peer, b, sizeof(b))) > 0) fwrite(b, 1, n, out);
        if (n == 0) closed = 1;
        more |= serworker_step(&sw);
    } while (more);
    if (!closed && tls.off < tls.len) FAIL("%zu bytes of a TLS record left unread", tls.len - tls.off);
}

/* run a session, and return everything that came out of it */
static char *run(const char *data, size_t size, size_t chunk, size_t *len) {
    struct epoll_event evt = {0};
    struct client *c;
    size_t off, n, i;
    ssize_t w;
    char *res;
    int sv[2], left = 200;

    if (!(out = open_memstream(&res, len))) abort();
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) < 0) abort();
    peer = sv[1];
    closed = 0;
    tls.off = tls.len = 0;

    /* the same as server.c does */
    if (!(c = calloc(1, sizeof(*c)))) abort();
    c->cfd = sv[0];
    c->state = S_BRANDNEW;
    evt.events = EPOLLOUT | EPOLLONESHOT | EPOLLRDHUP;
    evt.data.ptr = c;
    if (epoll_ctl(nw.efd, EPOLL_CTL_ADD, c->cfd, &evt) < 0) abort();
    pump();

    for (off = 0; off < size && !closed; off += w) {
        n = chunk && chunk < size - off && left-- > 0 ? chunk : size - off;
        /* clients wait for the reply to STARTTLS (what they send before that
         * is thrown away, so it would depend on the chunks) */
        for (i = 1; i < n; i++)
            if (off + i >= 10 && !strncasecmp(data + off + i - 10, "STARTTLS\r\n", 10)) n = i;
        if ((w = write(peer, data + off, n)) <= 0) FAIL("can't send any more: %s", strerror(errno));
        pump();
    }

    shutdown(peer, SHUT_WR);
    pump();
    if (!closed) FAIL("client not dropped after it hung up");
    close(peer);
    fclose(out);
    return res;
}

/* ------------------------------------------------------------ the checks */

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static void check_account(const char *s, size_t n) {
    static const char *const list[] = {"alice", "bob", "postmaster"};
    size_t i;

    if (n == 0 || n > 64 || !is_alnum(*s)) FAIL("unsafe mailbox name \"%.*s\"", (int)n, s);
    for (i = 1; i < n; i++)
        if (!is_alnum(s[i]) && !strchr("._-", s[i])) FAIL("unsafe mailbox name \"%.*s\"", (int)n, s);
    if (*conf.accounts == '*') return;
    for (i = 0; i < 3; i++)
        if (n == strlen(list[i]) && !memcmp(s, list[i], n)) return;
    FAIL("mail delivered to \"%.*s\", not in \"%s\"", (int)n, s, conf.accounts);
}

/* read the next reply from a session's output. mail delivered before it has to
 * be exactly mbox (NULL: there must not be any). returns 0 at the end */
static int next_reply(const char **p, const char *end, const char *mbox, size_t mboxlen, int *delivered) {
    const char *nl;
    int more, code;

    *delivered = 0;
    while (*p < end && !**p) {
        nl = strchr(++(*p), '\n');
        check_account(*p, nl - *p);
        *p = nl + 1;
        if (!mbox) FAIL("mail delivered out of the blue");
        if (strncmp(*p, "From ", 5) || !(nl = strchr(*p, '\n'))) FAIL("no From line in the mbox message");
        nl++;
        if (strlen(nl) != mboxlen + 1 || memcmp(nl, mbox, mboxlen) || nl[mboxlen] != '\n')
            FAIL("mail not delivered as it was sent");
        if (!strncmp(nl, "From ", 5) || strstr(nl, "\nFrom ")) FAIL("forged From line in the mbox message");
        *p = nl + strlen(nl) + 1;
        ++*delivered;
    }

    do {
        if (*p == end) return 0;
        if (end - *p < 6 || !(nl = memmem(*p, end - *p, "\r\n", 2))) FAIL("incomplete reply");
        code = atoi(*p);
        more = (*p)[3] == '-';
        *p = nl + 2;
    } while (more);
    if (code < 200 || code > 599) FAIL("bad reply code %d", code);
    return code;
}

/* go through a session as the client sees it: one reply for each command, and
 * one for each mail, which was delivered (in full) if that is a 250 */
static void check_session(const char *data, size_t size, const char *p, size_t len) {
    const char *end = p + len, *eol, *line = data;
    char *mbox = NULL;
    size_t mboxlen = 0;
    FILE *f = NULL;
    int code, delivered, bol = 1, bad = 0;

    if (next_reply(&p, end, NULL, 0, &delivered) != 220) FAIL("no greeting");
    for (; (eol = memmem(line, data + size - line, "\r\n", 2)); line = eol + 2) {
        if (f && !(eol - line == 1 && *line == '.')) {
            /* a line of a mail: without its first '.', and with a '>' in front
             * of each "From " (after a bare LF too) */
            if (eol - line > LARGEBUF - 3 || memchr(line, 0, eol - line)) bad = 1;
            for (line += *line == '.'; line <= eol; line++) {
                if (bol && eol - line >= 5 && !memcmp(line, "From ", 5)) fputc('>', f);
                fputc(line < eol ? *line : '\n', f);
                bol = line == eol || *line == '\n';
            }
            continue;
        }

        if (f) fclose(f);
        code = next_reply(&p, end, f ? mbox : NULL, mboxlen, &delivered);
        if (f && (code == 250) != (delivered > 0)) FAIL("reply %d, but %d deliveries", code, delivered);
        if (f && code != 250 && !bad && !fail_writes && mboxlen < MAIL_MAX_DATA_C / 2) FAIL("good mail refused with a %d", code);
        if (f) free(mbox);
        f = NULL;
        if (!code || code == 221) break; /* barid hung up */

        if (code == 354) {
            if (!(f = open_memstream(&mbox, &mboxlen))) abort();
            bol = 1;
            bad = 0;
        }
    }
    if (f) { fclose(f); free(mbox); }

    /* the start of a line that is too long gets its reply early */
    if (!eol && !f && data + size - line >= LARGEBUF - 1) next_reply(&p, end, NULL, 0, &delivered);
    if (p < end) FAIL("more replies than commands: %.*s", (int)(end - p), p);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    int pfd[2];
    (void)argc; (void)argv;

    signal(SIGPIPE, SIG_IGN);
    conf.host = "fuzz.example";
    if (smtp_gendynamic(&conf) || pipe2(pfd, O_NONBLOCK | O_CLOEXEC) < 0) abort();
    if ((nw.efd = epoll_create1(EPOLL_CLOEXEC)) < 0) abort();
    nw.pfd = pfd[1];
    sw.pfd = pfd[0];
    sw.efd = nw.efd;
    nw.sconf = sw.sconf = &conf;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *in, size_t size) {
    static const size_t chunks[8] = {0, 1, 2, 3, 7, 64, 1000, 4096};
    const char *data = (const char *)in;
    char *a, *b;
    size_t alen, blen;
    int flags = 0;

    if (size >= 2 && *data == '!') {
        flags = data[1];
        data += 2;
        size -= 2;
    }
    conf.accounts = flags & 1 ? "alice bob postmaster" : "*";
    conf.domains = flags & 2 ? "*" : "example.com example.net";
    conf.ssl_enabled = !!(flags & 4);
    fail_writes = !!(flags & 64);
    mail_set_allowed(&conf);

    a = run(data, size, chunks[(flags >> 3) & 7], &alen);
    check_session(data, size, a, alen);

    b = run(data, size, flags & 56 ? 0 : 5, &blen);
    if (alen != blen || memcmp(a, b, alen)) FAIL("the result depends on how the input is split up");
    free(a);
    free(b);
    return 0;
}
