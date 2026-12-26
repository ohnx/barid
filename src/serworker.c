/* this file does most of disk i/o */
/* free() */
#include <stdlib.h>
/* write(), read() */
#include <unistd.h>
/* strlen() */
#include <string.h>
/* inet_ntop() */
#include <arpa/inet.h>
/* getnameinfo() */
#include <netdb.h>

/* running flag */
#include "common.h"
/* struct serworker */
#include "serworker.h"
/* logger_log() */
#include "logger.h"
/* mail_destroy() */
#include "mail.h"
/* spfcheck_mailfrom() */
#include "spfcheck.h"

int serworker_deliver(int fd, struct mail *mail) {
    return sizeof(mail) - write(fd, &mail, sizeof(mail));
}

/* check, log and deliver one mail, then free it */
void serworker_process(struct serworker *self, struct mail *mail) {
    int i;
    char ip[46], hst[NI_MAXHOST], mbox[MAIL_MAILBOX_MAX + 1];
    const char *at, *why;

    /* ip info */
    if (mail->extra.origin_ip.ss_family == AF_INET6) {
        if (!inet_ntop(AF_INET6, &(((struct sockaddr_in6 *)&(mail->extra.origin_ip))->sin6_addr), ip, 46))
            strcpy(ip, "?");
    } else if (mail->extra.origin_ip.ss_family == AF_INET) {
        if (!inet_ntop(AF_INET, &(((struct sockaddr_in *)&(mail->extra.origin_ip))->sin_addr), ip, 46))
            strcpy(ip, "?");
    } else {
        strcpy(ip, "?");
    }
    if (getnameinfo((struct sockaddr *)(&(mail->extra.origin_ip)), sizeof(mail->extra.origin_ip), hst, sizeof(hst), NULL, 0, 0))
        strcpy(hst, ip);

    /* check SPF */
    if (self->spf) {
        at = mail->from_v ? strrchr(mail->from_v, '@') : NULL;
        if (spfcheck_mailfrom(self->spf, &(mail->extra.origin_ip), at ? at + 1 : NULL, &why)) {
            /* SPF verification failed, so skip delivering the mail */
            logger_log(INFO, "REJECTED mail from %s (%s) %s to %s due to %s",
                        strncmp(hst, "::ffff:", 7)?hst:&hst[7],
                        strncmp(ip, "::ffff:", 7)?ip:&ip[7],
                        (mail->extra).using_ssl?"(secured using TLS)":"(not secure)",
                        mail->to_v,
                        why
                        );
            goto cleanup_mail;
        }
    }

    /* Display log */
    logger_log(INFO, "ACCEPTED mail from %s (%s) %s to %s",
                strncmp(hst, "::ffff:", 7)?hst:&hst[7],
                strncmp(ip, "::ffff:", 7)?ip:&ip[7],
                (mail->extra).using_ssl?"(secured using TLS)":"(not secure)",
                mail->to_v
                );

    /* loop through each of the addresses to deliver to */
    for (i = 0; i < mail->to_c; i += strlen(mail->to_v + i) + 1) {
        /* the mailbox (file) name was already checked at RCPT time, but
         * check again here rather than trust it */
        if (mail_mailbox(mail->to_v + i, mbox, sizeof(mbox))) {
            logger_log(WARN, "Refusing to deliver mail to %s!", mail->to_v + i);
            continue;
        }

        /* call serialize function to file */
        if (self->sconf->delivery_mode == DELIVER_MBOX) {
            if (mail_serialize_mbox(mail, mbox))
                logger_log(WARN, "Failed to deliver mail to %s!", mail->to_v + i);
        } else {
            if (mail_serialize_maildir(mail, mbox))
                logger_log(WARN, "Failed to deliver mail to %s!", mail->to_v + i);
        }
    }

cleanup_mail:
    /* cleanup when done */
    mail_destroy(mail);
}

#ifndef USE_PTHREADS
int serworker_loop(void *z) {
#else
void *serworker_loop(void *z) {
#endif
    struct serworker *self = (struct serworker *)z;
    struct mail *mail;
    unsigned int len;

    while (running) {
        /* read in the pointer to the mail object to serialize */
        len = read(self->pfd, &mail, sizeof(mail));

        /* data read was not a pointer */
        if (len != sizeof(mail)) continue;

        serworker_process(self, mail);
    }

    return 0;
}
