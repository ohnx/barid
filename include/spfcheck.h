#ifndef __SPFCHECK_H_INC
#define __SPFCHECK_H_INC

/* struct sockaddr_storage */
#include <sys/socket.h>
/* ns_type: libspf2 is built with this one, so make its headers use it too
 * rather than declare their own */
#include <arpa/nameser.h>
#ifndef HAVE_NS_TYPE
#define HAVE_NS_TYPE 1
#endif
/* SPF_dns_server_t */
#include "spf.h"

/*
 * libspf2 applies RFC 7208's limit of 10 DNS lookups to each record on its
 * own, not to the whole check, so a sender's records can nest include:s to
 * make a single check do millions of lookups. These limit the whole check.
 * (A check within RFC 7208's limits makes at most about 115 lookups:
 * libspf2 asks for an SPF and a TXT record each time it fetches a record.)
 */
#ifndef SPFCHECK_MAX_LOOKUPS
#define SPFCHECK_MAX_LOOKUPS    150
#endif
/* RFC 7208 4.6.4: a time limit should allow at least 20 seconds */
#ifndef SPFCHECK_MAX_SECONDS
#define SPFCHECK_MAX_SECONDS    20
#endif

struct spfcheck;

/*
 * make a checker, for one thread to use at a time. dns is the DNS layer to
 * look records up with (not freed with the checker), or NULL for the system
 * resolver with a cache
 */
struct spfcheck *spfcheck_new(SPF_dns_server_t *dns, int debug);
void spfcheck_free(struct spfcheck *c);

/*
 * check whether SPF lets ip send mail from domain: returns 0 if it does
 * (pass), or else -1 and sets *why to the reason (a static string)
 */
int spfcheck_mailfrom(struct spfcheck *c, const struct sockaddr_storage *ip,
                      const char *domain, const char **why);

#endif /* __SPFCHECK_H_INC */
