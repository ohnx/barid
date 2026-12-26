#ifndef __FORWARD_H_INC
#define __FORWARD_H_INC

/* struct client, struct barid_conf */
#include "common.h"

/* how many seconds the other server gets each time: to accept a connection, to
 * read what it is sent, and to reply */
#ifndef FORWARD_TIMEOUT
#define FORWARD_TIMEOUT         30
#endif
/* and to reply to a whole mail. this has to be longer: if it accepts the mail
 * after we have given up, the client sends it again and it arrives twice */
#ifndef FORWARD_TIMEOUT_MAIL
#define FORWARD_TIMEOUT_MAIL    300
#endif

/*
 * pass on the recipient that a client has just given, or its complete mail, and
 * wait for the answer. it goes in reply (LARGEBUF bytes), ready to be sent to
 * the client: a 451 if the other server is down or too slow
 */
void forward_rcpt(struct barid_conf *conf, struct client *client, char *reply);
void forward_mail(struct barid_conf *conf, struct client *client, char *reply);

#endif /* __FORWARD_H_INC */
