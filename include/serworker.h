#ifndef __SERWORKER_H_INC
#define __SERWORKER_H_INC

/* struct spfcheck */
#include "spfcheck.h"

/* queue a mail for the delivery workers: 0 if queued, 1 if the queue is full
 * (try again later), -1 on error. a queued mail belongs to the workers */
int serworker_deliver(int fd, struct mail *mail);
#ifndef USE_PTHREADS
int serworker_loop(void *z);
#else
#include <pthread.h>
void *serworker_loop(void *z);
#endif

/* handle for serworkers */
struct serworker {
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

    /* SPF checker for this worker (NULL when SPF is off) */
    struct spfcheck *spf;

    /* serialization fd */
    int pfd;
};

void serworker_process(struct serworker *self, struct mail *mail);

#endif /* __SERWORKER_H_INC */
