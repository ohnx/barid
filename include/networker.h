#ifndef __NETWORKER_H_INC
#define __NETWORKER_H_INC

/* uint32_t */
#include <stdint.h>

/* struct barid_conf */
#include "common.h"

/* pthread_t */
#include <pthread.h>

/* verbs that this server supports */
enum known_verbs {
    V_DATA,
    V_EHLO,
    V_HELO,
    V_MAIL,
    V_NOOP,
    V_QUIT,
    V_RSET,
    V_RCPT,
    V_STLS, /* starttls */
    V_UNKN /* unknown */
};

/* handle for networkers */
struct networker {
    /* thread handle */
    pthread_t thread;

    /* main barid config */
    struct barid_conf *sconf;

    /* epoll fd */
    int efd;

    /* serialization fd */
    int pfd;
};

/* wait up to timeout ms (-1: forever) for something to happen to a client, and
 * handle it. returns 0 if nothing did */
int networker_step(struct networker *self, int timeout);
void *networker_loop(void *z);
void networker_rearm(int efd, struct client *client, uint32_t events);
void networker_drop(struct client *client);
int networker_track(struct client *client, int max_total, int max_per_ip);
void networker_reap(int timeout, int max_total);

#endif /* __NETWORKER_H_INC */
