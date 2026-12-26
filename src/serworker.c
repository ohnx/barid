/* this file does most of disk i/o */
/* read() */
#include <unistd.h>
/* EPOLLOUT */
#include <sys/epoll.h>
/* strlen() */
#include <string.h>
/* inet_ntop() */
#include <arpa/inet.h>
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
/* smtp_handlecode() */
#include "smtp.h"
/* spfcheck_mailfrom() */
#include "spfcheck.h"

/* check, log and deliver the mail a client has sent. returns the reply for the
 * client, which will try again later if that is a 451 */
static int serworker_process(struct serworker *self, struct client *client) {
    struct mail *mail = client->mail;
    const char *tls = client->ssl ? "(secured using TLS)" : "(not secure)";
    const char *why;
    char ip[INET6_ADDRSTRLEN], hst[NI_MAXHOST], mbox[MAIL_MAILBOX_MAX + 1];
    int i, code = 250;

    /* ip info */
    if (IN6_IS_ADDR_V4MAPPED(&client->peer.sin6_addr))
        inet_ntop(AF_INET, &client->peer.sin6_addr.s6_addr[12], ip, sizeof(ip));
    else
        inet_ntop(AF_INET6, &client->peer.sin6_addr, ip, sizeof(ip));
    if (getnameinfo((struct sockaddr *)&client->peer, sizeof(client->peer), hst, sizeof(hst), NULL, 0, NI_NAMEREQD))
        strcpy(hst, ip);

    /* check SPF */
    if (self->spf && spfcheck_mailfrom(self->spf, (struct sockaddr_storage *)&client->peer,
                                       strrchr(mail->from_v, '@') + 1, &why)) {
        /* SPF verification failed, so skip delivering the mail */
        logger_log(INFO, "REJECTED mail from %s (%s) %s to %s due to %s", hst, ip, tls, mail->to_v, why);
        return 8550;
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
    int code;

    /* read in the pointer to the client */
    if (read(self->pfd, &client, sizeof(client)) != (ssize_t)sizeof(client)) return 0;

    code = serworker_process(self, client);
    mail_reset(client->mail);

    /* reply, and let the network workers carry on with this client */
    if (smtp_handlecode(client, code)) networker_drop(client);
    else networker_rearm(self->efd, client, EPOLLOUT);

    return 1;
}

void *serworker_loop(void *z) {
    for (;;) serworker_step((struct serworker *)z);
    return NULL;
}
