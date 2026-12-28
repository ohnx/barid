/*
 * libFuzzer harness for forwarding mails (src/forward.c): what barid makes of
 * the replies from the other server.
 *
 * barid passes on one mail for two recipients, and the input is all that the
 * server says meanwhile. It is split at each '|', and each command (the PROXY
 * line, EHLO, MAIL, RCPT, RCPT, DATA, the mail) gets the next part as its reply:
 *
 *   220 hi\r\n|250-a\r\n250 b\r\n|250 ok\r\n|250 ok\r\n|550 no\r\n|354 go\r\n|250 ok\r\n
 *
 * Two bytes come before that:
 *   - how many bytes a send() or recv() passes on at most (0: all of them)
 *   - bit 0: what happens after the last byte of a part (0: the server hangs up,
 *     1: it doesn't say anything any more). bit 1: it can't be connected to.
 *     bit 2: it can't be sent anything after its last reply.
 *
 * The harness works out for itself what has to happen, and aborts if barid tells
 * the client or the server anything else, or leaves a connection open.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "common.h"
#include "forward.h"
#include "mail.h"

#define PROXY_LINE  "PROXY TCP6 2001:db8::1 2001:db8::2 1234 25\r\n"
#define EHLO_LINE   "EHLO client.example\r\n"
#define MAIL_LINE   "MAIL FROM:<a@b.example> BODY=8BITMIME\r\n"
#define MESSAGE     "Subject: \xe9\r\n\r\n..\r\nbye\r\n"
#define TRY_AGAIN   "451 TRY AGAIN LATER\r\n"

static const char *const rcpts[2] = {"c@example.com", "d@example.com"};

/* what the server has left to say, and to what */
static const char *in, *in_end;
/* the reply to the current command */
static const char *part;
static size_t part_len, part_off;
static size_t chunk;
static int silent, down, deaf;

/* what barid sent to the server, and what it should have */
static char sent[2048], want[2048];
static size_t sent_len, want_len;

/* stdout, because the fuzzer is usually run with stderr closed (barid logs) */
#define FAIL(...) do { \
        printf("ERROR: fuzz check failed: " __VA_ARGS__); \
        printf("\n"); fflush(stdout); abort(); \
    } while (0)

/* --------------------------------------------------------------- the server */

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    (void)fd; (void)addr; (void)len;
    errno = ECONNREFUSED;
    return down ? -1 : 0;
}

ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
    size_t n = chunk && len > chunk ? chunk : len;
    if (fd < 0) FAIL("there is no connection to send this over");
    if (deaf && in == in_end) { errno = EPIPE; return -1; }
    if (sent_len + n > sizeof(sent)) FAIL("barid won't stop talking");
    memcpy(sent + sent_len, buf, n);
    sent_len += n;

    /* on to the next reply, once this command (not only a part of it) is there */
    if (n < len || (flags & MSG_MORE)) return n;
    part = in;
    part_off = 0;
    part_len = in == in_end ? 0 : strcspn(in, "|");
    in += part_len;
    if (in < in_end) in++;
    return len;
}

ssize_t __wrap_recv(int fd, void *buf, size_t len, int flags) {
    (void)fd; (void)flags;
    if (chunk && len > chunk) len = chunk;
    if (len > part_len - part_off) len = part_len - part_off;
    if (!len) { errno = EAGAIN; return silent ? -1 : 0; }
    memcpy(buf, part + part_off, len);
    part_off += len;
    return len;
}

int __wrap_getsockname(int fd, struct sockaddr *addr, socklen_t *len) {
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)addr;
    (void)fd;
    if (*len < sizeof(*in6)) FAIL("no room for the address");
    in6->sin6_port = htons(2525);
    inet_pton(AF_INET6, "2001:db8::2", &in6->sin6_addr);
    return 0;
}

/* ------------------------------------------------- what barid should make of it */

/* returns the code of a reply, 0 if it isn't complete, or -1 if it isn't valid */
static int reply_code(const char *s, size_t len) {
    const char *first = s;
    int i, last;

    while (len) {
        const char *cr = memchr(s, '\r', len);
        size_t n = cr ? (size_t)(cr - s) : len;

        if (!cr || n + 1 == len) return 0;
        for (i = 0; i < 3; i++) if ((size_t)i >= n || s[i] < '0' || s[i] > '9' || s[i] != first[i]) return -1;
        if (s[0] == '0' || s[0] == '1' || s[0] > '5' || s[n + 1] != '\n') return -1;
        last = n == 3 || s[3] == ' ';
        if (!last && s[3] != '-') return -1;
        while (n-- > 3) if ((s[n] >= 0 && s[n] < ' ' && s[n] != '\t') || s[n] == 127) return -1;
        len -= cr + 2 - s;
        s = cr + 2;
        if (last) return len ? -1 : (first[0] - '0') * 100 + (first[1] - '0') * 10 + first[2] - '0';
    }
    return 0;
}

/* one step, the way it should go: the server gets cmd, and says something that
 * goes in reply. returns 0 if that starts with ok. if not, the client is told
 * what is in reply then. that is a 451 for this step and all others from the one
 * on where the server doesn't make sense any more (lost) */
static int lost;
static int step(const char *cmd, int ok, char *reply) {
    size_t len = 0, n, max = chunk ? chunk : LARGEBUF;
    const char *s = in, *end = s + strcspn(s, "|");
    int code = 0;

    strcpy(reply, TRY_AGAIN);
    if (deaf && in == in_end) lost = 1;
    if (lost) return 1;
    memcpy(want + want_len, cmd, strlen(cmd));
    want_len += strlen(cmd);
    in = end < in_end ? end + 1 : end;

    /* look at the reply whenever another chunk of it has come in */
    while (!code) {
        n = end - s - len < max ? end - s - len : max;
        if (n > LARGEBUF - 1 - len) n = LARGEBUF - 1 - len;
        code = n ? reply_code(s, len += n) : -1;
    }

    /* some refusals are meant for barid, not for its client */
    if (code / 100 != ok && (code < 400 || code == 421 || (strchr("PEM", *cmd) &&
                             (code == 530 || (code >= 500 && code <= 504 && code != 501))))) {
        lost = 1;
        return 1;
    }
    memcpy(reply, s, len);
    reply[len] = '\0';
    return code / 100 != ok;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static struct barid_conf conf = {.domains = "example.com", .accounts = "*",
        .delivery_mode = DELIVER_FORWARD, .forward_host = "127.0.0.1", .forward_port = 25};
    struct client client = {.peer.sin6_port = htons(1234), .state = S_RCPT};
    char reply[LARGEBUF], replies[3][LARGEBUF], cmd[64], *buf;
    int i, r, fd, connected = 0, accepted = 0, codes[2];

    if (size < 2) return 0;
    chunk = data[0];
    silent = data[1] & 1;
    lost = down = data[1] & 2;
    deaf = data[1] & 4;
    /* (with a NUL at the end, for strcspn()) */
    if (!(buf = calloc(1, size - 1))) return 0;
    memcpy(buf, data + 2, size - 2);
    in_end = buf + size - 2;
    fd = dup(0);
    close(fd);

    /* what should happen */
    in = buf;
    want_len = 0;
    for (i = 0; i < 2; i++) {
        snprintf(cmd, sizeof(cmd), "RCPT TO:<%s>\r\n", rcpts[i]);
        r = 0;
        if (!connected) r = step(PROXY_LINE, 2, replies[i]) || step(EHLO_LINE, 2, replies[i]) ||
                            step(MAIL_LINE, 2, replies[i]);
        connected = !r || lost;
        codes[i] = r || step(cmd, 2, replies[i]);
        accepted += !codes[i];
    }
    if (accepted && !step("DATA\r\n", 3, replies[2])) step(MESSAGE ".\r\n", 2, replies[2]);
    if (accepted && !lost && !(deaf && in == in_end)) {
        memcpy(want + want_len, "QUIT\r\n", chunk && chunk < 6 ? chunk : 6);
        want_len += chunk && chunk < 6 ? chunk : 6;
    }

    /* what does happen */
    in = buf;
    sent_len = 0;
    mail_set_allowed(&conf);
    inet_pton(AF_INET6, "2001:db8::1", &client.peer.sin6_addr);
    if (!(client.mail = mail_new())) abort();
    if (mail_setattr(client.mail, FROMS, "client.example") ||
        mail_setattr(client.mail, FROM, "<a@b.example> BODY=8BITMIME")) FAIL("sender refused");
    for (i = 0; i < 2; i++) {
        snprintf(cmd, sizeof(cmd), "<%s>", rcpts[i]);
        if (mail_addattr(client.mail, TO, cmd)) FAIL("recipient refused");
        *reply = '\0';
        forward_rcpt(&conf, &client, reply);
        if (strcmp(reply, replies[i])) FAIL("recipient %d got %s instead of %s", i, reply, replies[i]);
    }
    if ((client.state == S_DATA) != (accepted > 0)) FAIL("wrong state");
    if (client.mail->to_n != accepted) FAIL("%d recipients instead of %d", client.mail->to_n, accepted);
    if (accepted && strcmp(client.mail->to_v, rcpts[codes[0]])) FAIL("wrong recipient %s", client.mail->to_v);
    if (accepted) {
        if (mail_appenddata(client.mail, MESSAGE, strlen(MESSAGE))) abort();
        *reply = '\0';
        forward_mail(&conf, &client, reply);
        if (strcmp(reply, replies[2])) FAIL("the mail got %s instead of %s", reply, replies[2]);
    }
    if (sent_len != want_len || memcmp(sent, want, want_len))
        FAIL("the server got:\n%.*s\ninstead of:\n%.*s", (int)sent_len, sent, (int)want_len, want);
    mail_destroy(client.mail);
    i = dup(0);
    if (i != fd) FAIL("a connection was left open");
    close(i);
    free(buf);
    return 0;
}
