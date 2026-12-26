/*
 * libFuzzer harness for barid's SPF checks (src/spfcheck.c, on libspf2),
 * made the way barid's delivery workers make them (serworker.c): the sending
 * client controls the MAIL FROM domain and every DNS record published under
 * it. Records come from an in-memory zone, so nothing goes to the network.
 *
 * Lookups of names that can't exist in real DNS (over 253 characters, or a
 * label over 63) get NXDOMAIN, as a real resolver would refuse to send them.
 * Without that, macros like include:%{d}.%{d} grow the name at every level of
 * include and the fuzzer runs out of memory, which can't happen with real DNS.
 *
 * Like a sender's own DNS server could, it answers TXT lookups of names
 * LEAF_LABELS or more labels long under inc.fuzz.test with a second record,
 * so chains of include: can end without an error and fan out (which made
 * libspf2 alone do millions of lookups for one check). The harness aborts if
 * one check sends more than SPFCHECK_MAX_LOOKUPS lookups to DNS.
 *
 * Input, as lines (missing lines are empty):
 *   1  MAIL FROM domain (barid passes only the part after the '@')
 *   2  its SPF TXT record, also served at inc.fuzz.test and at every name
 *      under it, for include:
 *   3  TXT record at exp.fuzz.test, for exp=exp.fuzz.test
 *   4  client IP address (IPv4, IPv6 or IPv4-mapped IPv6; default 192.0.2.1)
 *   5  TXT record for names LEAF_LABELS or more labels long under
 *      inc.fuzz.test
 */
#ifdef HAVE_CONFIG_H
#include "config.h" /* libspf2's, from its configure */
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <netdb.h>

#include "spf.h"
#include "spf_dns_zone.h"

#include "spfcheck.h"

/* lookups that reached DNS in this check */
static unsigned int dns_lookups;

#define LEAF_LABELS 10
#define INC_SUFFIX ".inc.fuzz.test"

static char *next_line(char **p) {
    char *s = *p, *nl;
    if (!s) return "";
    nl = strchr(s, '\n');
    if (nl) {
        *nl = '\0';
        *p = nl + 1;
    } else {
        *p = NULL;
    }
    return s;
}

/* the DNS layer barid would really talk to refuses impossible names */
static SPF_dns_rr_t *real_dns(SPF_dns_server_t *self, const char *domain,
                              ns_type type, int should_cache) {
    size_t len = strlen(domain), label = 0, labels = 1, i;

    if (++dns_lookups > SPFCHECK_MAX_LOOKUPS) abort();

    for (i = 0; i < len; i++) {
        label = domain[i] == '.' ? 0 : label + 1;
        if (label > 63) break;
        if (domain[i] == '.') labels++;
    }
    if (len > 253 || i < len)
        return SPF_dns_rr_new_nxdomain(self, domain);
    if (type == ns_t_txt && labels >= LEAF_LABELS && len > strlen(INC_SUFFIX)
            && !strcasecmp(domain + len - strlen(INC_SUFFIX), INC_SUFFIX))
        domain = "leaf.fuzz.test";
    return SPF_dns_lookup(self->layer_below, domain, type, should_cache);
}

static void parse_ip(const char *s, struct sockaddr_storage *ss) {
    struct sockaddr_in *in = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)ss;

    memset(ss, 0, sizeof(*ss));
    if (inet_pton(AF_INET6, s, &in6->sin6_addr) == 1) {
        in6->sin6_family = AF_INET6;
        return;
    }
    in->sin_family = AF_INET;
    if (inet_pton(AF_INET, s, &in->sin_addr) != 1)
        inet_pton(AF_INET, "192.0.2.1", &in->sin_addr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    SPF_dns_server_t dns;
    SPF_dns_server_t *zone;
    struct spfcheck *check;
    struct sockaddr_storage ss;
    const char *why = NULL;
    char *buf, *p, *dom, *rec, *exp, *ip, *leaf;

    buf = malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';
    p = buf;
    dom = next_line(&p);
    rec = next_line(&p);
    exp = next_line(&p);
    ip = next_line(&p);
    leaf = next_line(&p);

    /* libspf2's in-memory zone (a test resolver) can't hold an empty name */
    if (!*dom) dom = "fuzz.test";

    zone = SPF_dns_zone_new(NULL, "fuzz", 0);
    if (!zone) abort();
    SPF_dns_zone_add_str(zone, dom, ns_t_txt, NETDB_SUCCESS, rec);
    SPF_dns_zone_add_str(zone, dom, ns_t_a, NETDB_SUCCESS, "192.0.2.1");
    SPF_dns_zone_add_str(zone, dom, ns_t_aaaa, NETDB_SUCCESS, "2001:db8::1");
    SPF_dns_zone_add_str(zone, dom, ns_t_mx, NETDB_SUCCESS, "mx.fuzz.test");
    SPF_dns_zone_add_str(zone, "mx.fuzz.test", ns_t_a, NETDB_SUCCESS, "192.0.2.2");
    SPF_dns_zone_add_str(zone, "inc.fuzz.test", ns_t_txt, NETDB_SUCCESS, rec);
    SPF_dns_zone_add_str(zone, "*.inc.fuzz.test", ns_t_txt, NETDB_SUCCESS, rec);
    SPF_dns_zone_add_str(zone, "exp.fuzz.test", ns_t_txt, NETDB_SUCCESS, exp);
    SPF_dns_zone_add_str(zone, "leaf.fuzz.test", ns_t_txt, NETDB_SUCCESS, leaf);
    SPF_dns_zone_add_str(zone, "1.2.0.192.in-addr.arpa", ns_t_ptr, NETDB_SUCCESS, dom);

    /* destroy == NULL: not owned (or freed) by the SPF server */
    memset(&dns, 0, sizeof(dns));
    dns.lookup = real_dns;
    dns.layer_below = zone;
    dns.name = "fuzz";

    check = spfcheck_new(&dns, 0);
    if (!check) abort();

    parse_ip(ip, &ss);
    dns_lookups = 0;
    spfcheck_mailfrom(check, &ss, dom, &why);
    if (!why || !*why) abort();

    spfcheck_free(check);
    SPF_dns_free(zone);
    free(buf);
    return 0;
}
