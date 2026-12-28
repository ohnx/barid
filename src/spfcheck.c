/* SPF checks, with limits on the DNS lookups each one may make */
/* calloc(), free() */
#include <stdlib.h>
/* memcpy() */
#include <string.h>
/* clock_gettime() */
#include <time.h>
/* NO_RECOVERY */
#include <netdb.h>

/* ns_type: libspf2 is built with this one, so make its headers use it too
 * rather than declare their own */
#include <arpa/nameser.h>
#define HAVE_NS_TYPE 1
/* SPF_server_new_dns(), SPF_request_*(), SPF_dns_lookup() */
#include "spf.h"
/* SPF_dns_resolv_new() */
#include "spf_dns_resolv.h"

#include "spfcheck.h"

struct spfcheck {
    /* our DNS layer, which libspf2 calls for every lookup. it comes first
     * so that the lookup callback can find the rest of the struct */
    SPF_dns_server_t layer;
    SPF_server_t *server;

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

struct spfcheck *spfcheck_new(int debug) {
    struct spfcheck *c;

    /* libspf2 writes these straight to stderr, some of them even when it isn't
     * debugging and with data from DNS in them */
    if (!debug) SPF_warning_handler = SPF_info_handler = SPF_debug_handler = NULL;

    c = calloc(1, sizeof(struct spfcheck));
    if (!c) return NULL;

    /*
     * straight to the system's resolver, without libspf2's cache: that keeps
     * all records (and errors) for 30 minutes, however many there are, so any
     * sender could fill the memory with theirs. the DNS server has a cache.
     * (layer.destroy stays NULL, so libspf2 never frees the layer itself)
     */
    c->layer.lookup = spfcheck_lookup;
    c->layer.layer_below = SPF_dns_resolv_new(NULL, NULL, debug);
    c->layer.name = "limits";
    c->layer.debug = debug;
    if (!c->layer.layer_below) goto fail;

    c->server = SPF_server_new_dns(&c->layer, debug);
    if (!c->server) goto fail;

    return c;

fail:
    spfcheck_free(c);
    return NULL;
}

void spfcheck_free(struct spfcheck *c) {
    if (!c) return;
    if (c->server) SPF_server_free(c->server);
    if (c->layer.layer_below) SPF_dns_free(c->layer.layer_below);
    free(c);
}

int spfcheck_mailfrom(struct spfcheck *c, const struct in6_addr *ip,
                      const char *helo, const char *from, const char **why) {
    SPF_request_t *req;
    SPF_response_t *resp = NULL;
    struct in_addr v4;
    int r = -1;

    *why = "SPF check failure";

    req = SPF_request_new(c->server);
    if (!req) return -1;

    if (IN6_IS_ADDR_V4MAPPED(ip)) {
        /* an IPv4 client */
        memcpy(&v4, &ip->s6_addr[12], sizeof(v4));
        if (SPF_request_set_ipv4(req, v4)) goto done;
    } else if (SPF_request_set_ipv6(req, *ip)) {
        goto done;
    }

    /* (some domains' records ask for the first one: %{h}) */
    if (SPF_request_set_helo_dom(req, helo) || SPF_request_set_env_from(req, from)) goto done;

    c->lookups = 0;
    c->limited = 0;
    c->deadline = spfcheck_now() + SPFCHECK_MAX_SECONDS;

    SPF_request_query_mailfrom(req, &resp);

    if (c->limited) {
        /* whatever libspf2 made of the failed lookups, don't trust it */
        *why = "SPF check over its DNS lookup or time limit";
        /* out of time may only mean that DNS has a bad day */
        if (c->lookups >= SPFCHECK_MAX_LOOKUPS) r = 1;
    } else if (resp) {
        *why = SPF_strresult(SPF_response_result(resp));
        if (SPF_response_result(resp) == SPF_RESULT_PASS) r = 0;
        else if (SPF_response_result(resp) != SPF_RESULT_TEMPERROR) r = 1;
    }

done:
    if (resp) SPF_response_free(resp);
    SPF_request_free(req);
    return r;
}
