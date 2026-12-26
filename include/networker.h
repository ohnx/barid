#ifndef __NETWORKER_H_INC
#define __NETWORKER_H_INC

/* uint32_t */
#include <stdint.h>

/* struct barid_conf */
#include "common.h"

#ifndef USE_PTHREADS
int networker_loop(void *z);
#else
#include <pthread.h>
void *networker_loop(void *z);
#endif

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
#ifndef USE_PTHREADS
    /* thread handle and stack */
    int pid;
    void *stack;
#else
    /* thread handle */
    pthread_t thread;
#endif

    /* main barid config */
    struct barid_conf *sconf;

    /* epoll fd */
    int efd;

    /* serialization fd */
    int pfd;
};

/* what to do with a client after networker_process() */
enum nw_result {
    NW_KEEP,  /* re-arm the client in epoll */
    NW_CLOSE, /* drop the client */
    NW_EXIT   /* stop this worker */
};

enum nw_result networker_process(struct networker *self, struct client *client, uint32_t events);
void networker_drop(struct client *client);
int networker_track(struct client *client, int max_total, int max_per_ip);
void networker_reap(int timeout);

#endif /* __NETWORKER_H_INC */
