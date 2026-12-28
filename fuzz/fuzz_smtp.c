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
 *   bits 3-5  write the first 200 chunks of the input 1, 2, 3, 7, 64 or 1000
 *             bytes at a time, or one line at a time, to vary read() boundaries
 *             (0: all at once)
 *   bit 6     mailbox writes fail
 *   bit 7     forward mails to another server. It says no to names, addresses
 *             and mails that start with an 'x', and hangs up if it is a 'z'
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
 *   - the server that mails are forwarded to gets anything but the recipients
 *     and mails that the client sent, or something that servers could disagree
 *     about, or the client gets another reply than that server gave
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
#include <arpa/inet.h>
#include <poll.h>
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

/* the two ends of the connection, the client's and barid's, and whether barid has
 * closed it */
static int peer, cfd = -1, closed;
/* everything that came out of a session: replies, and mbox messages (each
 * after a NUL, "account\n" and followed by a NUL) or what the server that mails
 * are forwarded to got (between NULs) */
static FILE *out;
static int fail_writes;

/* stdout, because the fuzzer is usually run with stderr closed (barid logs) */
#define FAIL(...) do { \
        printf("ERROR: fuzz check failed: " __VA_ARGS__); \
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

/* the server that mails are forwarded to */
#define PROXY_LINE "PROXY TCP6 :: 2001:db8::2 0 25\r\n"
static const char *up_reply;
static int up_data, up_fd = -1;

/* its reply to a name, an address or a mail ("": it hangs up) */
static const char *verdict(const char *s) {
    return *s == 'x' ? "550 no\r\n" : *s == 'z' ? "" : "250 ok\r\n";
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    (void)addr; (void)len;
    if (up_fd != fd && fcntl(up_fd, F_GETFD) != -1) FAIL("two connections to the other server");
    up_fd = fd;
    up_data = 0;
    return 0;
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
    static int more;
    const char *s = buf;

    if (fd < 0) FAIL("there is no connection to send this over");
    fputc(0, out);
    fwrite(s, 1, len, out);
    fputc(0, out);
    if (!more) {
        if (up_data) up_reply = verdict(s);
        else switch (*s) {
        case 'P': up_reply = "220 hi\r\n"; break;
        case 'E': up_reply = verdict(s + 5); break;
        case 'M': up_reply = verdict(s + 11); break;
        case 'R': up_reply = verdict(s + 9); break;
        case 'D': up_reply = "354 go\r\n"; break;
        default: up_reply = ""; break;
        }
        up_data = !up_data && *s == 'D';
    }
    more = flags & MSG_MORE;
    return len;
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags) {
    size_t n = strlen(up_reply);
    (void)fd; (void)len; (void)flags;
    memcpy(buf, up_reply, n);
    return n;
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)addr;
    (void)fd; (void)len;
    in6->sin6_port = htons(2525);
    inet_pton(AF_INET6, "2001:db8::2", &in6->sin6_addr);
    return 0;
}

time_t __wrap_time(time_t *t) { if (t) *t = 0; return 0; }

int __wrap_getnameinfo(const struct sockaddr *a, socklen_t al, char *h, socklen_t hl, char *s, socklen_t sl, int f) {
    (void)a; (void)al; (void)h; (void)hl; (void)s; (void)sl; (void)f;
    return EAI_NONAME;
}

/* ------------------------------------------------------------ the client */

/* collect the replies */
static void drain(void) {
    char b[4096];
    ssize_t n;

    while ((n = read(peer, b, sizeof(b))) > 0) fwrite(b, 1, n, out);
    if (n == 0) closed = 1;
}

/* the client always makes room for the next reply: barid hangs up when there
 * isn't any, which would depend on how many commands it gets at once */
ssize_t __real_write(int fd, const void *buf, size_t len);
ssize_t __wrap_write(int fd, const void *buf, size_t len) {
    if (fd == cfd) drain();
    return __real_write(fd, buf, len);
}

/* let the workers handle everything there is */
static void pump(void) {
    int more;

    do {
        more = networker_step(&nw, 0);
        drain();
        more |= serworker_step(&sw);
    } while (more);
    if (!closed && tls.off < tls.len) FAIL("%zu bytes of a TLS record left unread", tls.len - tls.off);
}

/* a chunk size: one line at a time, like most clients do. what barid finds behind
 * a line in its buffer is then left over from earlier ones */
#define A_LINE ((size_t)-1)

/* run a session, and return everything that came out of it */
static char *run(const char *data, size_t size, size_t chunk, size_t *len) {
    struct epoll_event evt = {0};
    struct pollfd pfd;
    struct client *c;
    const char *eol;
    size_t off, n, i;
    ssize_t w;
    char *res;
    int sv[2], left = 200;

    if (!(out = open_memstream(&res, len))) abort();
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) < 0) abort();
    peer = pfd.fd = sv[1];
    pfd.events = POLLIN;
    closed = 0;
    tls.off = tls.len = 0;
    up_fd = -1;

    /* the same as server.c does */
    if (!(c = calloc(1, sizeof(*c)))) abort();
    c->cfd = cfd = sv[0];
    c->state = S_BRANDNEW;
    evt.events = EPOLLOUT | EPOLLONESHOT | EPOLLRDHUP;
    evt.data.ptr = c;
    if (epoll_ctl(nw.efd, EPOLL_CTL_ADD, c->cfd, &evt) < 0) abort();
    pump();

    for (off = 0; off < size && !closed; off += w) {
        n = size - off;
        if (chunk && left-- > 0) {
            if (chunk == A_LINE) n = (eol = memmem(data + off, n, "\r\n", 2)) ? (size_t)(eol + 2 - data) - off : n;
            else if (chunk < n) n = chunk;
        }
        /* clients wait for the reply to STARTTLS (what they send before that
         * is thrown away, so it would depend on the chunks) */
        for (i = 1; i < n; i++)
            if (off + i >= 10 && !strncasecmp(data + off + i - 10, "STARTTLS\r\n", 10)) n = i;
        if ((w = write(peer, data + off, n)) <= 0) FAIL("can't send any more: %s", strerror(errno));
        pump();
    }

    shutdown(peer, SHUT_WR);
    pump();
    /* (a socket that barid has closed stays open for a moment if another process
     * is just looking at it, like ss -p does) */
    if (!closed && poll(&pfd, 1, 1000) > 0) drain();
    if (!closed) FAIL("client not dropped after it hung up");
    close(peer);
    cfd = -1;
    if (fcntl(up_fd, F_GETFD) != -1) FAIL("connection to the other server left open");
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
 * be exactly mbox (NULL: there must not be any), and the same goes for what the
 * server got that mails are forwarded to. returns 0 at the end */
static int next_reply(const char **p, const char *end, const char *mbox, size_t mboxlen, int *delivered) {
    const char *nl;
    size_t n, got;
    int more, code;

    *delivered = 0;
    if (conf.delivery_mode == DELIVER_FORWARD) {
        for (got = 0; *p < end && !**p; *p += n + 2, got += n) {
            n = strlen(*p + 1);
            if (n > mboxlen - got || memcmp(*p + 1, mbox + got, n))
                FAIL("the other server got %s at the end of %.*s", *p + 1, (int)mboxlen, mbox);
        }
        if (got && got != mboxlen) FAIL("the other server got only %zu bytes of %.*s", got, (int)mboxlen, mbox);
        *delivered = got > 0;
    } else while (*p < end && !**p) {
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
    size_t mboxlen = 0, total = 0;
    FILE *f = NULL;
    int code, delivered, bol = 1, bad = 0;

    if (next_reply(&p, end, NULL, 0, &delivered) != 220) FAIL("no greeting");
    for (; (eol = memmem(line, data + size - line, "\r\n", 2)); line = eol + 2) {
        if (f && !(eol - line == 1 && *line == '.')) {
            /* a line of a mail: without its first '.', and with a '>' in front
             * of each "From " (after a bare LF too) */
            total += eol + 2 - line;
            if (eol - line > LINEBUF - 3 || memchr(line, 0, eol - line) || total > MAIL_MAX_DATA_C) bad = 1;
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
        if (f && code == 250 && bad) FAIL("delivered a bad mail");
        if (f && code != 250 && !bad && !fail_writes) FAIL("good mail refused with a %d", code);
        if (f) free(mbox);
        f = NULL;
        if (!code || code == 221) break; /* barid hung up */

        if (code == 354) {
            if (!(f = open_memstream(&mbox, &mboxlen))) abort();
            bol = 1;
            total = bad = 0;
        }
    }
    if (f) { fclose(f); free(mbox); }

    /* the start of a line that is too long gets its reply early */
    if (!eol && !f && data + size - line >= LINEBUF - 1) next_reply(&p, end, NULL, 0, &delivered);
    if (p < end) FAIL("more replies than commands: %.*s", (int)(end - p), p);
}

/* an address that is passed on has to mean the same to every server, so there
 * must be no doubt about where it ends and what the domain is (with nothing
 * before the '@' it is just invalid) */
static void check_address(const char *s, size_t n) {
    size_t i, at = 0;

    for (i = 1; i + 1 < n; i++) {
        if (strchr("<>\x7f", s[i]) || (unsigned char)s[i] < ' ' || (s[i] == '@' && at)) break;
        if (s[i] == '@') at = i;
    }
    if (i + 1 < n || *s != '<' || s[n - 1] != '>' || at < 2 || at == n - 2)
        FAIL("passed on the address %.*s", (int)n, s);
}

/* the same as check_session(), for mails that are forwarded. the other server
 * has to get all that a client sends for it, and the client what it replies */
static void check_forwarded(const char *data, size_t size, const char *p, size_t len) {
    enum { CLOSED, OPEN, LOST } conn = CLOSED, next;
    const char *end = p + len, *line = data, *eol, *arg, *r;
    char name[LINEBUF], from[LINEBUF] = "", *want, *w;
    int code, sent, rcpt, rcpts = 0, hello = 0, mail = 0, bad = 0;
    size_t n, total = 0;

    /* what the other server gets next, unless barid objects */
    if (!(want = malloc(size + 2 * LINEBUF + 200))) abort();
    if (next_reply(&p, end, NULL, 0, &sent) != 220) FAIL("no greeting");

    for (; (eol = memmem(line, data + size - line, "\r\n", 2)); line = eol + 2) {
        n = eol - line;
        if (mail && !(n == 1 && *line == '.')) {
            if (n > LINEBUF - 3 || memchr(line, 0, n) || memchr(line, '\r', n) || memchr(line, '\n', n)) bad = 1;
            memcpy(w, line, n + 2);
            w += n + 2;
            if (w - (want + 6) > MAIL_MAX_DATA_C) bad = 1;
            continue;
        }

        if (mail) {
            /* this is the end of it */
            r = verdict(want + 6);
            w += sprintf(w, "%s.\r\n%s", w == want + 6 ? "\r\n" : "", *r ? "QUIT\r\n" : "");
            code = next_reply(&p, end, want, w - want, &sent);
            if (sent && (bad || conn != OPEN)) FAIL("passed on a bad mail");
            if (!sent && !bad && conn == OPEN) FAIL("good mail refused with a %d", code);
            if (sent ? code != (*r ? atoi(r) : 451) : code < 400) FAIL("got a %d for the mail, not %s", code, r);
            conn = CLOSED;
            *from = mail = 0;
            continue;
        }

        /* a recipient is the only command that the other server hears about */
        rcpt = !strncasecmp(line, "RCPT", 4);
        for (arg = line + (rcpt ? 8 : 10); arg < eol && *arg == ' '; arg++) ;
        w = want;
        r = "250";
        next = conn;
        if (rcpt && *from && conn != LOST && arg < eol) {
            if (conn == CLOSED) {
                w += sprintf(w, PROXY_LINE "EHLO %s\r\n", name);
                if (*(r = verdict(name)) == '2') {
                    w += sprintf(w, "MAIL FROM:%s\r\n", from);
                    r = verdict(from + 1);
                }
            }
            if (*r == '2') {
                w += sprintf(w, "RCPT TO:%.*s\r\n", (int)(eol - arg), arg);
                r = verdict(arg + 1);
                next = OPEN;
            }
            if (!*r) next = LOST;
        }

        code = next_reply(&p, end, want, w - want, &sent);
        if (!code || code == 221) break; /* barid hung up */

        if (sent) {
            conn = next;
            check_address(arg, eol - arg);
            if (*conf.domains != '*' && strncasecmp(eol - 13, "@example.com>", 13) && strncasecmp(eol - 13, "@example.net>", 13))
                FAIL("passed on %.*s", (int)(eol - arg), arg);
            if (code != (*r ? atoi(r) : 451)) FAIL("got a %d for a recipient, not %s", code, r);
            rcpts += code == 250;
            total += eol - arg;
        } else if (rcpt) {
            if (code < 400) FAIL("recipient accepted, but not passed on");
            if (*from && conn != LOST && total < MAIL_MAX_TO_C / 2 && !memchr(line, 0, n) && eol - arg == 15 &&
                *arg == '<' && is_alnum(arg[1]) && !strncasecmp(arg + 2, "@example.com>", 13))
                FAIL("good recipient refused with a %d", code);
        } else if (code >= 400) {
            if (hello && !*from && !strncasecmp(line, "MAIL FROM:<>\r\n", 14)) FAIL("null sender refused with a %d", code);
        } else if (code == 354) {
            if (!rcpts) FAIL("DATA accepted without a recipient");
            w = want + sprintf(want, "DATA\r\n");
            mail = 1;
            bad = 0;
        } else if (code == 220 || (code == 250 && strncasecmp(line, "NOOP", 4))) {
            /* STARTTLS, RSET, HELO, EHLO or MAIL: this is a new start */
            conn = CLOSED;
            *from = rcpts = total = 0;
            if (code == 220) hello = 0;
            if (!strncasecmp(line, "EHLO", 4) || !strncasecmp(line, "HELO", 4)) {
                hello = 1;
                sprintf(name, "%.*s", (int)n - 5, line + 5);
            }
            if (!strncasecmp(line, "MAIL", 4)) {
                n = eol - arg;
                if (n > 10 && !strncasecmp(eol - 10, " BODY=7BIT", 10)) n -= 10;
                memcpy(from, arg, n);
                from[n] = '\0';
                if (n > 14 && !strncasecmp(eol - 14, " BODY=8BITMIME", 14)) memcpy(from + (n -= 14), " BODY=8BITMIME", 14);
                if (n != 2 || memcmp(from, "<>", 2)) check_address(from, n);
            }
        }
    }

    /* the start of a line that is too long gets its reply early */
    if (!eol && !mail && data + size - line >= LINEBUF - 1) next_reply(&p, end, NULL, 0, &sent);
    if (p < end) FAIL("more replies than commands: %.*s", (int)(end - p), p);
    free(want);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    int pfd[2];
    (void)argc; (void)argv;

    signal(SIGPIPE, SIG_IGN);
    conf.host = "fuzz.example";
    conf.forward_host = "127.0.0.1";
    conf.forward_port = 25;
    if (smtp_gendynamic(&conf) || pipe2(pfd, O_NONBLOCK | O_CLOEXEC) < 0) abort();
    if ((nw.efd = epoll_create1(EPOLL_CLOEXEC)) < 0) abort();
    nw.pfd = pfd[1];
    sw.pfd = pfd[0];
    sw.efd = nw.efd;
    nw.sconf = sw.sconf = &conf;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *in, size_t size) {
    static const size_t chunks[8] = {0, 1, 2, 3, 7, 64, 1000, A_LINE};
    const char *data;
    char *copy, *a, *b;
    size_t alen, blen;
    int flags = 0;

    /* (with NULs at the end, for comparisons with something longer) */
    if (!(data = copy = calloc(1, size + 16))) abort();
    memcpy(copy, in, size);
    if (size >= 2 && *data == '!') {
        flags = in[1];
        data += 2;
        size -= 2;
    }
    conf.accounts = flags & 1 ? "alice bob postmaster" : "*";
    conf.domains = flags & 2 ? "*" : "example.com example.net";
    conf.ssl_enabled = !!(flags & 4);
    fail_writes = !!(flags & 64);
    conf.delivery_mode = flags & 128 ? DELIVER_FORWARD : DELIVER_MBOX;
    mail_set_allowed(&conf);

    a = run(data, size, chunks[(flags >> 3) & 7], &alen);
    if (flags & 128) check_forwarded(data, size, a, alen);
    else check_session(data, size, a, alen);

    b = run(data, size, flags & 56 ? 0 : 5, &blen);
    if (alen != blen || memcmp(a, b, alen)) FAIL("the result depends on how the input is split up");
    free(a);
    free(b);
    free(copy);
    return 0;
}
