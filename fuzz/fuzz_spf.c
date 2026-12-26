/*
 * libFuzzer harness for SPF evaluation in libspf2, called the way barid's
 * delivery workers call it (serworker.c): the sending client controls the
 * MAIL FROM domain and every DNS record published under it. Records come
 * from an in-memory zone, so nothing goes to the network.
 *
 * Input, as lines (missing lines are empty):
 *   1  MAIL FROM domain (barid passes only the part after the '@')
 *   2  its SPF TXT record, also served at inc.fuzz.test for include:
 *   3  TXT record at exp.fuzz.test, for exp=exp.fuzz.test
 *   4  client IP address (IPv4 or IPv6; default 192.0.2.1)
 */
#ifdef HAVE_CONFIG_H
#include "config.h" /* libspf2's, from its configure */
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/nameser.h>
#include <netdb.h>

#include "spf.h"
#include "spf_dns_zone.h"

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    SPF_dns_server_t *zone;
    SPF_server_t *server;
    SPF_request_t *req;
    SPF_response_t *resp = NULL;
    char *buf, *p, *dom, *rec, *exp, *ip;

    buf = malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';
    p = buf;
    dom = next_line(&p);
    rec = next_line(&p);
    exp = next_line(&p);
    ip = next_line(&p);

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
    SPF_dns_zone_add_str(zone, "exp.fuzz.test", ns_t_txt, NETDB_SUCCESS, exp);
    SPF_dns_zone_add_str(zone, "1.2.0.192.in-addr.arpa", ns_t_ptr, NETDB_SUCCESS, dom);

    server = SPF_server_new_dns(zone, 0);
    if (!server) abort();
    req = SPF_request_new(server);
    if (!req) abort();

    if (strchr(ip, ':') ? SPF_request_set_ipv6_str(req, ip) : SPF_request_set_ipv4_str(req, ip))
        SPF_request_set_ipv4_str(req, "192.0.2.1");

    if (SPF_request_set_env_from(req, dom) == 0) {
        SPF_request_query_mailfrom(req, &resp);
        if (resp) {
            (void)SPF_strresult(SPF_response_result(resp));
            SPF_response_free(resp);
        }
    }

    SPF_request_free(req);
    SPF_server_free(server);
    SPF_dns_free(zone);
    free(buf);
    return 0;
}
