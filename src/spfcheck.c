/* SPF checks, with limits on the DNS lookups each one may make */
/* calloc(), free() */
#include <stdlib.h>
/* memcpy() */
#include <string.h>
/* clock_gettime() */
#include <time.h>
/* struct sockaddr_in, struct sockaddr_in6, IN6_IS_ADDR_V4MAPPED() */
#include <netinet/in.h>
/* NO_RECOVERY */
#include <netdb.h>

/* (first: it sets libspf2's headers up) */
#include "spfcheck.h"

/* SPF_server_new_dns(), SPF_request_*(), SPF_dns_lookup() */
#include "spf.h"
/* SPF_dns_resolv_new() */
#include "spf_dns_resolv.h"
/* SPF_dns_cache_new() */
#include "spf_dns_cache.h"

struct spfcheck {
    /* our DNS layer, which libspf2 calls for every lookup. it comes first
     * so that the lookup callback can find the rest of the struct */
    SPF_dns_server_t layer;
    SPF_server_t *server;
    /* the resolver we made, if we made one */
    SPF_dns_server_t *own;

    /* the check in progress */
    unsigned int lookups;
    time_t deadline;
    int limited;
};

static time_t spfcheck_now(void) {
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec;
}

static SPF_dns_rr_t *spfcheck_lookup(SPF_dns_server_t *layer, const char *domain,
                                     ns_type type, int should_cache) {
    struct spfcheck *c = (struct spfcheck *)layer;

    if (c->lookups >= SPFCHECK_MAX_LOOKUPS || spfcheck_now() >= c->deadline) {
        /* over the limits: every lookup fails from now on */
        c->limited = 1;
        return SPF_dns_rr_new_init(layer, domain, type, 0, NO_RECOVERY);
    }

    c->lookups++;
    return SPF_dns_lookup(layer->layer_below, domain, type, should_cache);
}

struct spfcheck *spfcheck_new(SPF_dns_server_t *dns, int debug) {
    struct spfcheck *c;
    SPF_dns_server_t *resolv;

    c = calloc(1, sizeof(struct spfcheck));
    if (!c) return NULL;

    if (!dns) {
        /* what SPF_server_new(SPF_DNS_CACHE, debug) uses */
        resolv = SPF_dns_resolv_new(NULL, NULL, debug);
        if (!resolv) goto fail;
        c->own = SPF_dns_cache_new(resolv, NULL, debug, 8);
        if (!c->own) {
            SPF_dns_free(resolv);
            goto fail;
        }
        dns = c->own;
    }

    /* layer.destroy stays NULL, so libspf2 never frees the layer itself */
    c->layer.lookup = spfcheck_lookup;
    c->layer.layer_below = dns;
    c->layer.name = "limits";
    c->layer.debug = debug;

    c->server = SPF_server_new_dns(&c->layer, debug);
    if (!c->server) goto fail;

    return c;

fail:
    if (c->own) SPF_dns_free(c->own);
    free(c);
    return NULL;
}

void spfcheck_free(struct spfcheck *c) {
    if (!c) return;
    SPF_server_free(c->server);
    if (c->own) SPF_dns_free(c->own);
    free(c);
}

int spfcheck_mailfrom(struct spfcheck *c, const struct sockaddr_storage *ip,
                      const char *domain, const char **why) {
    const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)ip;
    SPF_request_t *req;
    SPF_response_t *resp = NULL;
    struct in_addr v4;
    int r = -1;

    *why = "SPF check failure";

    if (!domain || !*domain) {
        *why = "missing sender domain";
        return -1;
    }

    req = SPF_request_new(c->server);
    if (!req) return -1;

    if (ip->ss_family == AF_INET) {
        if (SPF_request_set_ipv4(req, ((const struct sockaddr_in *)ip)->sin_addr))
            goto done;
    } else if (ip->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
        /* an IPv4 client on a dual-stack socket */
        memcpy(&v4, &in6->sin6_addr.s6_addr[12], sizeof(v4));
        if (SPF_request_set_ipv4(req, v4))
            goto done;
    } else if (ip->ss_family == AF_INET6) {
        if (SPF_request_set_ipv6(req, in6->sin6_addr))
            goto done;
    } else {
        goto done;
    }

    if (SPF_request_set_env_from(req, domain)) {
        *why = "invalid sender domain";
        goto done;
    }

    c->lookups = 0;
    c->limited = 0;
    c->deadline = spfcheck_now() + SPFCHECK_MAX_SECONDS;

    SPF_request_query_mailfrom(req, &resp);

    if (c->limited) {
        /* whatever libspf2 made of the failed lookups, don't trust it */
        *why = "SPF check over its DNS lookup or time limit";
    } else if (resp) {
        *why = SPF_strresult(SPF_response_result(resp));
        if (SPF_response_result(resp) == SPF_RESULT_PASS)
            r = 0;
    }

done:
    if (resp) SPF_response_free(resp);
    SPF_request_free(req);
    return r;
}
