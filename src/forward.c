/* this file passes mails on to another server (delivery mode "forward") */
/* atoi() */
#include <stdlib.h>
/* snprintf(), vsnprintf() */
#include <stdio.h>
/* va_list, va_start(), va_end() */
#include <stdarg.h>
/* memmem(), memrchr(), strspn(), etc. */
#include <string.h>
/* errno */
#include <errno.h>
/* close() */
#include <unistd.h>
/* socket(), connect(), send(), recv(), setsockopt() */
#include <sys/socket.h>
/* struct timeval */
#include <sys/time.h>
/* getaddrinfo() */
#include <netdb.h>
/* ntohs() */
#include <arpa/inet.h>

/* struct client, struct mail */
#include "common.h"
#include "forward.h"
/* net_ntop() */
#include "net.h"
/* logger_log() */
#include "logger.h"

/*
 * look at what the server has sent so far. returns the code of its reply, 0 if
 * there is more of it to come, or -1 if it isn't exactly one valid reply
 */
static int forward_parse(const char *buf, size_t len) {
    const char *line = buf, *end = buf + len, *eol, *p;

    for (; (eol = memmem(line, end - line, "\r\n", 2)); line = eol + 2) {
        /* a code (the same one on every line), and maybe some text */
        if (strspn(line, "0123456789") != 3 || memcmp(line, buf, 3)) return -1;
        if (*line < '2' || *line > '5') return -1;
        for (p = line + 3; p < eol; p++)
            if (((unsigned char)*p < 0x20 && *p != '\t') || *p == 0x7f) return -1;

        /* a '-' after the code means that this isn't the last line */
        if (line[3] == '-') continue;
        if (line[3] != ' ' && eol != line + 3) return -1;
        return eol + 2 == end ? atoi(line) : -1;
    }

    return 0;
}

/* put the reason why something failed (NULL: it is in errno) in reply */
static int forward_error(char *reply, const char *why) {
    if (!why) why = errno == EAGAIN || errno == EINPROGRESS ? "timed out" : strerror(errno);
    snprintf(reply, LARGEBUF, "%s", why);
    return -1;
}

static int forward_send(int fd, const char *buf, size_t len, int flags) {
    ssize_t n;

    for (; len; buf += n, len -= n)
        if ((n = send(fd, buf, len, flags)) <= 0) return -1;
    return 0;
}

/*
 * send a command and wait for the reply to it. returns 0 if that is the kind we
 * want (2 for a 2xx, 3 for a 3xx), its code if the server refuses (4xx or 5xx),
 * or -1, with the reason in reply, if there is no getting on with this server
 */
static int forward_cmd(int fd, char *reply, int want, const char *fmt, ...) {
    char cmd[LARGEBUF];
    va_list args;
    size_t len;
    ssize_t n;
    int code;

    /* (FWD_FAILED: we have already given up on it) */
    if (fd < 0) return -1;

    va_start(args, fmt);
    len = vsnprintf(cmd, sizeof(cmd), fmt, args);
    va_end(args);

    /* (it always fits: networker.c only takes commands of up to 600 bytes) */
    if (len >= sizeof(cmd)) return forward_error(reply, "command too long");
    if (forward_send(fd, cmd, len, 0)) return forward_error(reply, NULL);

    len = 0;
    do {
        n = recv(fd, reply + len, LARGEBUF - 1 - len, 0);
        if (n < 0) return forward_error(reply, NULL);
        if (n == 0) return forward_error(reply, len < LARGEBUF - 1 ? "it hung up" : "reply too long");
        len += n;
    } while (!(code = forward_parse(reply, len)));
    reply[len] = '\0';

    if (code / 100 == want) return 0;
    /* a 421 isn't an answer either: the server is about to hang up */
    return code < 400 || code == 421 ? -1 : code;
}

/* connect to the server and start a mail. returns the same as forward_cmd() */
static int forward_open(struct barid_conf *conf, struct client *client, char *reply) {
    struct mail *mail = client->mail;
    struct addrinfo hints = {0}, *res, *ai;
    struct timeval tv = {FORWARD_TIMEOUT, 0};
    struct sockaddr_in6 self;
    socklen_t selflen = sizeof(self);
    char port[8], src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    int fd = -1, r;

    /* (looked up every time, because it can change while barid is running) */
    snprintf(port, sizeof(port), "%d", conf->forward_port);
    hints.ai_socktype = SOCK_STREAM;
    if ((r = getaddrinfo(conf->forward_host, port, &hints, &res)))
        return forward_error(reply, gai_strerror(r));

    /* the timeouts are for each connect(), send() and recv() */
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0 && !setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) &&
            !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) &&
            !connect(fd, ai->ai_addr, ai->ai_addrlen)) break;
        forward_error(reply, NULL);
        if (fd >= 0) close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;
    mail->fwd = fd;

    /* say who the client is, and then the same things that it said. (the port is
     * always 25, even if a redirect brought the client to another one: a server
     * may go by that to tell other mail servers from users, who must log in) */
    if (getsockname(client->cfd, (struct sockaddr *)&self, &selflen) < 0)
        return forward_error(reply, NULL);
    net_ntop(&client->peer.sin6_addr, src);
    net_ntop(&self.sin6_addr, dst);
    r = forward_cmd(fd, reply, 2, "PROXY TCP%c %s %s %d 25\r\n", strchr(src, ':') ? '6' : '4',
                    src, dst, ntohs(client->peer.sin6_port));
    if (!r) r = forward_cmd(fd, reply, 2, "EHLO %s\r\n", mail->froms_v);
    if (!r) r = forward_cmd(fd, reply, 2, "MAIL FROM:<%s>%s\r\n", mail->from_v,
                            mail->eightbit ? " BODY=8BITMIME" : "");

    switch (r) {
    case 500: case 502: case 503: case 504: case 530:
        /* it doesn't know this command, or wants a login first: this server
         * isn't set up for us. the client can't help that, and must not give up
         * on its mail */
        return -1;
    }
    return r;
}

/*
 * no more of this mail can be forwarded, not even over a new connection: the
 * client was told that the recipients so far are fine, and the server has
 * forgotten them. so everything gets a 451 until the client starts over
 */
static void forward_failed(struct barid_conf *conf, struct mail *mail, char *reply) {
    if (mail->fwd != FWD_FAILED)
        logger_log(WARN, "Can't forward mail to %s port %d: %.*s", conf->forward_host,
                   conf->forward_port, (int)strcspn(reply, "\r\n"), reply);
    if (mail->fwd >= 0) close(mail->fwd);
    mail->fwd = FWD_FAILED;
    strcpy(reply, "451 TRY AGAIN LATER\r\n");
}

void forward_rcpt(struct barid_conf *conf, struct client *client, char *reply) {
    struct mail *mail = client->mail;
    char *rcpt;
    int r = 0;

    /* the new recipient is the last one in the list */
    rcpt = memrchr(mail->to_v, '\0', mail->to_c - 1);
    rcpt = rcpt ? rcpt + 1 : mail->to_v;

    if (mail->fwd == FWD_NONE && (r = forward_open(conf, client, reply)) > 0) {
        /* refused already. the next recipient can try again */
        close(mail->fwd);
        mail->fwd = FWD_NONE;
    }
    if (!r) r = forward_cmd(mail->fwd, reply, 2, "RCPT TO:<%s>\r\n", rcpt);
    if (r < 0) forward_failed(conf, mail, reply);

    if (!r) {
        client->state = S_DATA;
    } else {
        mail->to_c = rcpt - mail->to_v;
        mail->to_n--;
    }
}

void forward_mail(struct barid_conf *conf, struct client *client, char *reply) {
    struct mail *mail = client->mail;
    struct timeval tv = {FORWARD_TIMEOUT_MAIL, 0};
    int r;

    r = forward_cmd(mail->fwd, reply, 3, "DATA\r\n");
    if (!r) {
        /* the mail is still the way the client sent it, so there is nothing to
         * add but the end. (a server may only look for that after a line, so it
         * needs an empty line in an empty mail) */
        setsockopt(mail->fwd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        if (forward_send(mail->fwd, mail->data_v, mail->data_c, MSG_MORE)) r = forward_error(reply, NULL);
        else r = forward_cmd(mail->fwd, reply, 2, mail->data_c ? ".\r\n" : "\r\n.\r\n");
    }

    if (r < 0) forward_failed(conf, mail, reply);
    else send(mail->fwd, "QUIT\r\n", 6, MSG_DONTWAIT);
}
