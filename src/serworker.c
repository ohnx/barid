/* this file does most of disk i/o */
/* read() */
#include <unistd.h>
/* EPOLLOUT */
#include <sys/epoll.h>
/* strlen() */
#include <string.h>
/* INET6_ADDRSTRLEN */
#include <netinet/in.h>
/* getnameinfo() */
#include <netdb.h>

/* struct client, struct mail */
#include "common.h"
/* struct serworker */
#include "serworker.h"
/* networker_rearm(), networker_drop() */
#include "networker.h"
/* logger_log() */
#include "logger.h"
/* mail_serialize_mbox(), etc. */
#include "mail.h"
/* forward_rcpt(), forward_mail() */
#include "forward.h"
/* net_tx(), net_ntop() */
#include "net.h"
/* smtp_handlecode() */
#include "smtp.h"
/* spfcheck_mailfrom() */
#include "spfcheck.h"

/* check, log and deliver the mail a client has sent. returns the reply for the
 * client, which will try again later if that is a 451 (or 0 if it is in reply) */
static int serworker_process(struct serworker *self, struct client *client, char *reply) {
    struct mail *mail = client->mail;
    const char *tls = client->ssl ? "(secured using TLS)" : "(not secure)";
    const char *why;
    char ip[INET6_ADDRSTRLEN], hst[NI_MAXHOST], mbox[MAIL_MAILBOX_MAX + 1];
    int i, r, code = 250;

    /* ip info */
    net_ntop(&client->peer.sin6_addr, ip);
    if (getnameinfo((struct sockaddr *)&client->peer, sizeof(client->peer), hst, sizeof(hst), NULL, 0, NI_NAMEREQD))
        strcpy(hst, ip);

    /* check SPF (for the null sender, with the name from its EHLO) */
    if (self->spf && (r = spfcheck_mailfrom(self->spf, &client->peer.sin6_addr,
                                            *mail->from_v ? mail->from_v : mail->froms_v, &why))) {
        /* SPF verification failed, so skip delivering the mail */
        logger_log(INFO, "REJECTED mail from %s (%s) %s to %s due to %s", hst, ip, tls, mail->to_v, why);
        return r > 0 ? 8550 : 451;
    }

    if (self->sconf->delivery_mode == DELIVER_FORWARD) {
        forward_mail(self->sconf, client, reply);
        logger_log(INFO, "FORWARDED mail from %s (%s) %s to %s: %.*s", hst, ip, tls, mail->to_v,
                   (int)strcspn(reply, "\r\n"), reply);
        return 0;
    }

    /* Display log */
    logger_log(INFO, "ACCEPTED mail from %s (%s) %s to %s", hst, ip, tls, mail->to_v);

    /* loop through each of the addresses to deliver to */
    for (i = 0; i < mail->to_c; i += strlen(mail->to_v + i) + 1) {
        /* the mailbox (file) name was already checked at RCPT time, but check
         * again here rather than trust it. then call serialize function */
        if (mail_mailbox(mail->to_v + i, mbox, sizeof(mbox)) || mail_serialize_mbox(mail, mbox)) {
            logger_log(WARN, "Failed to deliver mail to %s!", mail->to_v + i);
            code = 451;
        }
    }

    return code;
}

int serworker_step(struct serworker *self) {
    struct client *client;
    char reply[LARGEBUF] = "";
    int code = 0;

    /* read in the pointer to the client */
    if (read(self->pfd, &client, sizeof(client)) != (ssize_t)sizeof(client)) return 0;

    if (client->state != S_MAIL) {
        /* there is no mail yet, only another recipient to forward */
        forward_rcpt(self->sconf, client, reply);
    } else {
        code = serworker_process(self, client, reply);
        mail_reset(client->mail);
    }

    /* reply, and let the network workers carry on with this client */
    if (code ? smtp_handlecode(client, code) : net_tx(client, (unsigned char *)reply, strlen(reply)) <= 0)
        networker_drop(client);
    else
        networker_rearm(self->efd, client, EPOLLOUT);

    return 1;
}

void *serworker_loop(void *z) {
    for (;;) serworker_step((struct serworker *)z);
    return NULL;
}
