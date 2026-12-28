#ifndef __SERWORKER_H_INC
#define __SERWORKER_H_INC

/* struct spfcheck */
#include "spfcheck.h"

/* pthread_t */
#include <pthread.h>

/* handle for serworkers */
struct serworker {
    /* thread handle */
    pthread_t thread;

    /* main barid config */
    struct barid_conf *sconf;

    /* SPF checker for this worker (NULL when SPF is off) */
    struct spfcheck *spf;

    /* clients with a mail to deliver come in here (as pointers) */
    int pfd;

    /* and go back to the network workers here (epoll fd) */
    int efd;
};

/* wait for a client, deliver its mail, and reply to it. returns 0 if there was
 * no client */
int serworker_step(struct serworker *self);
void *serworker_loop(void *z);

#endif /* __SERWORKER_H_INC */
