#ifndef __SPFCHECK_H_INC
#define __SPFCHECK_H_INC

/* struct in6_addr */
#include <netinet/in.h>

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

/* make a checker, for one thread to use at a time */
struct spfcheck *spfcheck_new(int debug);
void spfcheck_free(struct spfcheck *c);

/*
 * check whether SPF lets ip (or the IPv4 address mapped into it), which said
 * that its name is helo, send mail from an address ("", the null sender: from
 * helo). returns 0 if it does (pass). or else sets *why to the reason (a static
 * string), and returns 1 if it doesn't, or -1 if there was a temporary problem
 * and the client should try again later
 */
int spfcheck_mailfrom(struct spfcheck *c, const struct in6_addr *ip,
                      const char *helo, const char *from, const char **why);

#endif /* __SPFCHECK_H_INC */
