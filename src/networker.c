/* this file does most of the real network i/o and processing */
/* free() */
#include <stdlib.h>
/* epoll-family functions */
#include <sys/epoll.h>
/* memmem(), strncmp() */
#include <string.h>
/* strncasecmp() */
#include <strings.h>
/* write() */
#include <unistd.h>

/* MBEDTLS_ERR_SSL_* */
#include "mbedtls/ssl.h"

/* struct client */
#include "common.h"
/* struct networker */
#include "networker.h"
/* mail family functions */
#include "mail.h"
/* smtp_handlecode() */
#include "smtp.h"
/* net family functions */
#include "net.h"
/* logger_log() */
#include "logger.h"

#define xstr(s) str(s)
#define str(s) #s

/* pthread_mutex_lock() */
#include <pthread.h>
/* shutdown() */
#include <sys/socket.h>
/* clock_gettime() */
#include <time.h>

/* every connected client, for the connection limits and the idle timeout */
static pthread_mutex_t clients_lock = PTHREAD_MUTEX_INITIALIZER;
static struct client *clients = NULL;
static int clients_n = 0;

static time_t networker_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static int networker_sameip(const struct in6_addr *a, const struct in6_addr *b) {
    /* anyone with IPv6 has at least a /64 of addresses, so a /64 counts as one
     * address. IPv4 addresses are mapped into IPv6 (::ffff:a.b.c.d) */
    return !memcmp(a, b, IN6_IS_ADDR_V4MAPPED(a) || IN6_IS_ADDR_V4MAPPED(b) ? 16 : 8);
}

/*
 * start keeping track of a newly accepted client (client->peer must be set).
 * returns -1, and does nothing, if that would make more than max_total
 * clients, or more than max_per_ip from the client's address (0 = no limit).
 */
int networker_track(struct client *client, int max_total, int max_per_ip) {
    struct client *c;
    int n = 0;

    pthread_mutex_lock(&clients_lock);
    if (max_total > 0 && clients_n >= max_total) goto full;
    if (max_per_ip > 0) {
        for (c = clients; c; c = c->next)
            if (networker_sameip(&(c->peer.sin6_addr), &(client->peer.sin6_addr)) &&
                ++n >= max_per_ip) goto full;
    }

    client->last_active = networker_now();
    client->prev = NULL;
    client->next = clients;
    if (clients) clients->prev = client;
    clients = client;
    clients_n++;
    client->tracked = 1;
    pthread_mutex_unlock(&clients_lock);
    return 0;

full:
    pthread_mutex_unlock(&clients_lock);
    return -1;
}

static void networker_untrack(struct client *client) {
    pthread_mutex_lock(&clients_lock);
    if (client->tracked) {
        if (client->prev) client->prev->next = client->next;
        else clients = client->next;
        if (client->next) client->next->prev = client->prev;
        clients_n--;
        client->tracked = 0;
    }
    pthread_mutex_unlock(&clients_lock);
}

/* the client isn't idle (and with busy set, won't be until the next call) */
static void networker_touch(struct client *client, int busy) {
    pthread_mutex_lock(&clients_lock);
    client->last_active = networker_now();
    client->busy = busy;
    pthread_mutex_unlock(&clients_lock);
}

/*
 * disconnect clients that have done nothing for more than timeout seconds (or
 * 10, while max_total clients are connected and nobody else can get in).
 * shutting the socket down makes epoll report it, and the worker that gets
 * that event drops the client. (clients are taken off the list before their
 * socket is closed, so this never touches a closed or reused descriptor.)
 */
void networker_reap(int timeout, int max_total) {
    struct client *c;
    time_t now;

    if (timeout <= 0) return;
    now = networker_now();

    pthread_mutex_lock(&clients_lock);
    if (max_total > 0 && clients_n >= max_total && timeout > 10) timeout = 10;
    for (c = clients; c; c = c->next)
        if (!c->busy && now - c->last_active > timeout)
            shutdown(c->cfd, SHUT_RDWR);
    pthread_mutex_unlock(&clients_lock);
}

/* free everything associated with a client */
void networker_drop(struct client *client) {
    networker_untrack(client);
    net_close(client);
    if (client->mail) mail_destroy(client->mail);
    free(client);
}

/*
 * wait for the next event for a client. another worker may get that event, and
 * drop the client, right away: don't touch the client after calling this
 */
void networker_rearm(int efd, struct client *client, uint32_t events) {
    struct epoll_event evt = {0};

    evt.events = events | EPOLLONESHOT | EPOLLRDHUP;
    evt.data.ptr = client;
    if (epoll_ctl(efd, EPOLL_CTL_MOD, client->cfd, &evt) < 0) {
        logger_log(WARN, "Failed to listen to client %d!", client->cfd);
        networker_drop(client);
    }
}

/* what to do with a client after networker_process() */
enum nw_result {
    NW_KEEP,    /* wait for more from the client */
    NW_DELIVER, /* pass the client to a delivery worker, for its mail, or (when
                 * mails are forwarded) its latest recipient */
    NW_CLOSE    /* drop the client */
};

/* handle one epoll event for a client */
static enum nw_result networker_process(struct networker *self, struct client *client, uint32_t events) {
    int rcn, ll, i, lc, seen = 0;
    int forward = self->sconf->delivery_mode == DELIVER_FORWARD;
    unsigned char *lns, *lptr;
    enum known_verbs lverb;

    /* error occurred */
    if ((events & EPOLLRDHUP) ||
        (events & EPOLLERR) ||
        (events & EPOLLHUP)) goto client_cleanup;

    if (client->state == S_BRANDNEW) {
        /* brand new connection */
        if (smtp_handlecode(client, 220)) goto client_cleanup;

        /* update stage */
        client->state = S_HELO;

        goto next_evt;
    }

    /* back from a delivery worker: the buffer may hold more lines already */
    if (events & EPOLLOUT) goto parse;

    /* for some states it is unsafe to perform a read right away */
    if (client->state == S_SSL_HS) {
        /* in the middle of an SSL handshake */
        if (net_sssl(client)) goto client_cleanup;
        else goto next_evt;
    }

rx_again:
    /* now we know we can read data safely */
    rcn = net_rx(client);

    /* check for errors */
    if (rcn == 0 || rcn == MBEDTLS_ERR_SSL_CONN_EOF) { /* Remote host closed connection */
        goto client_cleanup;
    } else if (rcn < 0) { /* Error on socket */
        switch (rcn) {
        case MBEDTLS_ERR_SSL_WANT_READ:
        case MBEDTLS_ERR_SSL_WANT_WRITE:
        case MBEDTLS_ERR_SSL_ASYNC_IN_PROGRESS:
        case MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS:
        case MBEDTLS_ERR_SSL_CLIENT_RECONNECT:
            /* no error, just need to read some more data */
            goto next_evt;
        default:
            goto client_cleanup;
        }
    }

    /* null-terminate data */
    client->buf[client->bio + rcn] = 0; /* null terminate for strstr safety */

    /* update the offset. there is no end of a line in what was here before, but
     * its last byte may be the CR of one */
    seen = client->bio ? client->bio - 1 : 0;
    client->bio += rcn;

parse:
    /* start from the start of the buffer */
    lns = client->buf;
    lptr = NULL;

next_line:
    /* update our search to begin at the end of lptr */
    if (lptr) lns = lptr + 2;

    /* find the end of this line (by length: the line may contain NULs) */
    lptr = memmem(lns + seen, client->buf + client->bio - lns - seen, "\r\n", 2);
    seen = 0;
    if (!lptr) goto parsing_done; /* done reading all lines */

    /* the rest of a line that was too long: throw it away too */
    if (client->skip_line) {
        client->skip_line = 0;
        goto next_line;
    }

    /* this line starts at lns and ends at lptr */
    ll = lptr - lns;

    /* we don't really want the newlines here */
    *lptr = '\0';

    /* Check if we are in data mode */
    if (client->state == S_END_DATA) {
        if (ll == 1 && *lns == '.') {
            /* end of data */
            client->state = S_MAIL;

            /* if anything went wrong while receiving it, this is the time to
             * say so (and to drop the mail) */
            if (client->data_err) {
                lc = client->data_err;
                client->data_err = 0;
                mail_reset(client->mail);
                goto line_handle_code;
            }

            goto deliver;
        }

        /* this mail has already failed; just wait for the end */
        if (client->data_err) goto next_line;

        /* NUL bytes have no place in a mail. neither do a CR or LF on their
         * own: servers don't agree on whether those end a line, so the next one
         * could see the end of this mail, and more commands, in the middle of
         * it (SMTP smuggling). mailboxes don't have that problem */
        if (memchr(lns, '\0', ll) ||
            (forward && (memchr(lns, '\r', ll) || memchr(lns, '\n', ll)))) {
            client->data_err = 554;
            goto next_line;
        }

        /* the CRLF is part of the mail */
        *lptr = '\r';

        i = mail_appenddata(client->mail, (char *)(lns), ll + 2);
        switch (i) {
        case MAIL_ERROR_NONE: break;
        case MAIL_ERROR_DATAMAX: client->data_err = 552; break;
        default: client->data_err = 451; break;
        }
        goto next_line;
    }

    /* commands with NUL bytes in them are not valid either */
    if (memchr(lns, '\0', ll)) {
        lc = 8500;
        goto line_handle_code;
    }

    /* at this point we are expecting a verb */
    if (ll < 4) {
        /* if the line is only 4 characters there is no way to have a valid verb */
        lc = 502;
        goto line_handle_code;
    }

    /* convert verb to upper case if it's in lower case */
    for (i = 0; i < 4; i++) {
        if (lns[i] >= 'a' && lns[i] <= 'z') {
            lns[i] -= 32;
        }
    }

    /* this is slightly faster than strcmp'ing each verb, i think */
    lverb = V_UNKN;
    switch (*lns) {
    case 'D': if (!strncmp((char *)lns, "DATA", 4)) lverb = V_DATA; break;
    case 'E': if (!strncmp((char *)lns, "EHLO", 4)) lverb = V_EHLO; break;
    case 'H': if (!strncmp((char *)lns, "HELO", 4)) lverb = V_HELO; break;
    case 'M': if (!strncmp((char *)lns, "MAIL", 4)) lverb = V_MAIL; break;
    case 'N': if (!strncmp((char *)lns, "NOOP", 4)) lverb = V_NOOP; break;
    case 'Q': if (!strncmp((char *)lns, "QUIT", 4)) lverb = V_QUIT; break;
    case 'R': if (!strncmp((char *)lns, "RSET", 4)) lverb = V_RSET;
              else if (!strncmp((char *)lns, "RCPT", 4)) lverb = V_RCPT;
              break;
    case 'S': if (!strncasecmp((char *)lns, "STARTTLS", 8)) lverb = V_STLS; break;
    }

    /* no command needs to be longer than this (RFC 5321 allows 512 bytes, and an
     * extension like 8BITMIME a few more). all that a huge name is good for is
     * to make the SPF check a lot of work */
    if (ll > 600 && lverb != V_UNKN) {
        lc = 500;
        goto line_handle_code;
    }

    /* default = 250 OK */
    lc = 250;

    switch (lverb) {
    case V_NOOP: break;
    case V_UNKN:
        lc = 502; /* 502 command unknown */
        if (client->state != S_HELO) break;

        /* no mail server starts with one of those, but a web browser that a
         * web page made connect here does: "POST / HTTP/1.1". hang up before
         * getting to the commands that the page put in the rest of it */
        smtp_handlecode(client, lc);
        goto client_cleanup;
    case V_QUIT: lc = 221; break;
    case V_RSET:
        /* reset the mail (but a client that hasn't said EHLO yet, or
         * again since STARTTLS, still has to) */
        if (client->mail) mail_reset(client->mail);
        if (client->state != S_HELO) client->state = S_MAIL;

        lc = 250;
        break;
    case V_EHLO:
    case V_HELO:
        if (client->state != S_HELO) { lc = 503; break; } /* 503 wrong sequence */
        if (ll < 6) {
            /* line too short - no way to have a server name here */
            lc = 501;
            break;
        }

        /* initialize the mail struct */
        if (client->mail) mail_reset(client->mail);
        else client->mail = mail_new();
        if (!(client->mail)) {
            logger_log(WARN, "Server out of memory!");
            goto client_cleanup;
        }

        /* store the server in the mail struct */
        i = mail_setattr(client->mail, FROMS, (char *)(lns + 5)); /* +5 skips EHLO */
        switch (i) {
        case MAIL_ERROR_PARSE: lc = 501; break;
        case MAIL_ERROR_OOM: lc = 451; break;
        case MAIL_ERROR_NONE:
            if (lverb == V_EHLO) lc = 8250; /* 8250 is a custom code for EHLO response */
            else lc = 250;

            /* update state */
            client->state = S_MAIL;
            break;
        default:
            /* a bug, but not a reason to stop serving everyone else */
            logger_log(ERR, "Uncaught exception "__FILE__ ":" xstr(__LINE__) " in " MAILVER);
            lc = 451; break;
        }
        break;
    case V_STLS:
        /* TODO: check memory leak if we overwrite server after STARTTLS - should be covered in mail, right? */
        if (!(self->sconf->ssl_enabled)) { lc = 502; break; } /* 502 command unknown */
        if (client->ssl || client->state != S_MAIL) { lc = 503; break; } /* 503 wrong sequence */
        if (ll != 8) { lc = 501; break; } /* STARTTLS takes no arguments */

        /*
         * anything the client sent after STARTTLS was sent before TLS
         * started, so it may come from a man in the middle: throw it away
         * rather than run it as if it had come over TLS (CVE-2011-0411).
         * and forget the EHLO, which the client has to send again.
         */
        client->bio = 0;
        client->skip_line = 0;
        if (client->mail) mail_reset(client->mail);
        if (smtp_handlecode(client, 8220)) goto client_cleanup;
        goto next_evt;
    case V_MAIL:
        if (client->state != S_MAIL) { lc = 503; break; } /* 503 wrong sequence */

        /* ensure valid MAIL FROM: message */
        if (ll < 10) { lc = 501; break; } /* 501 argument error */

        /* skip past whitespace */
        for (i = 10; i < ll; i++)
            if (lns[i] != ' ') break;

        /* store the address from in the mail struct */
        i = mail_setattr(client->mail, FROM, (char *)(lns + i));
        switch (i) {
        case MAIL_ERROR_PARSE:
        case MAIL_ERROR_INVALIDEMAIL: lc = 501; break;
        case MAIL_ERROR_OOM: lc = 451; break;
        case MAIL_ERROR_NONE:
            lc = 250;
            /* update state */
            client->state = S_RCPT; break;
        default:
            /* a bug, but not a reason to stop serving everyone else */
            logger_log(ERR, "Uncaught exception "__FILE__ ":" xstr(__LINE__) " in " MAILVER);
            lc = 451; break;
        }
        break;
    case V_RCPT:
        if (client->state != S_RCPT && client->state != S_DATA)
            { lc = 503; break; } /* 503 wrong sequence */

        /* ensure valid RCPT TO: message */
        if (ll < 8) { lc = 501; break; } /* 501 argument error */

        /* skip past whitespace */
        for (i = 8; i < ll; i++)
            if (lns[i] != ' ') break;

        /* add another mail recipient */
        i = mail_addattr(client->mail, TO, (char *)(lns + i));
        switch (i) {
        case MAIL_ERROR_PARSE: lc = 501; break;
        case MAIL_ERROR_OOM: lc = 451; break;
        case MAIL_ERROR_INVALIDEMAIL: lc = 450; break;
        case MAIL_ERROR_RCPTMAX: lc = 452; break;
        case MAIL_ERROR_USRNOTLOCAL: lc = 550; break;
        case MAIL_ERROR_NONE:
            /* the other server has to agree */
            if (forward) goto deliver;
            lc = 250;
            /* update state */
            client->state = S_DATA; break;
        default:
            /* a bug, but not a reason to stop serving everyone else */
            logger_log(ERR, "Uncaught exception "__FILE__ ":" xstr(__LINE__) " in " MAILVER);
            lc = 451; break;
        }
        break;
    case V_DATA:
        if (client->state != S_DATA) { lc = 503; break; } /* 503 wrong sequence */

        /* update state */
        client->state = S_END_DATA;

        lc = 354; /* 354 CONTINUE */
        break;
    }

line_handle_code:
    /* send the code for this line */
    if (smtp_handlecode(client, lc))
        /* error sending response */
        goto client_cleanup;
    else
        /* no problemo, go to next line */
        goto next_line;

deliver:
    /* a delivery worker takes over, and replies once it is done. keep what else
     * the client has sent for after that */
    lns = lptr + 2;
    client->bio -= lns - client->buf;
    memmove(client->buf, lns, client->bio);
    return NW_DELIVER;

parsing_done:
    if (lns == client->buf) {
        if (client->bio + 1 >= LINEBUF) {
            /*
             * no newlines found and the data is at max length; this line is
             * too long. throw all of it away, up to the next CRLF: carrying
             * on part-way through it would let the rest of a long line be
             * taken as a separate line (a command, or the "." that ends
             * DATA), which is how SMTP smuggling works.
             */
            if (!client->skip_line) {
                if (client->state == S_END_DATA) {
                    /* report it once the mail ends */
                    if (!client->data_err) client->data_err = 500;
                } else if (smtp_handlecode(client, 500)) {
                    goto client_cleanup;
                }
                client->skip_line = 1;
            }

            /* keep a trailing CR, it may be the start of the CRLF */
            if (client->buf[client->bio - 1] == '\r') {
                client->buf[0] = '\r';
                client->bio = 1;
            } else {
                client->bio = 0;
            }
        }
        /* no newlines here, but there's still room, so just read more. */
    } else {
        /* subtract how much we have consumed */
        client->bio -= (lns - client->buf);

        /* shift over the unused memory */
        memmove(client->buf, lns, client->bio);
    }

    /* read what epoll can't tell us about, but no more: the other clients want
     * their turn too */
    if (net_pending(client)) goto rx_again;

next_evt:
    return NW_KEEP;

client_cleanup:
    return NW_CLOSE;
}

int networker_step(struct networker *self, int timeout) {
    struct epoll_event evt;
    struct client *client;

    if (epoll_wait(self->efd, &evt, 1, timeout) < 1) return 0;
    client = evt.data.ptr;
    networker_touch(client, 0);

    switch (networker_process(self, client, evt.events)) {
    case NW_KEEP:
        networker_rearm(self->efd, client, EPOLLIN);
        break;
    case NW_DELIVER:
        networker_touch(client, 1);
        if (write(self->pfd, &client, sizeof(client)) == (ssize_t)sizeof(client)) break;
        logger_log(WARN, "Failed to pass client %d to a delivery worker!", client->cfd);
        /* fall through */
    case NW_CLOSE:
        networker_drop(client);
    }

    return 1;
}

void *networker_loop(void *z) {
    for (;;) networker_step((struct networker *)z, -1);
    return NULL;
}
