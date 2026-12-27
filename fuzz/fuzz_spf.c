/*
 * libFuzzer harness for barid's SPF checks (src/spfcheck.c, on libspf2),
 * made the way the delivery workers make them (serworker.c): the sending client
 * controls the MAIL FROM address and every DNS answer about its domain.
 *
 * Only the system resolver is replaced (the binary is linked with
 * --wrap=res_nquery): each lookup is answered with a DNS packet made here, so
 * libspf2's packet parser runs too, and nothing goes to the network.
 *
 * Input, as lines (missing lines are empty):
 *   1  MAIL FROM address (or only its domain)
 *   2  the domain's SPF record, also served at inc.fuzz.test and every name
 *      under it, for include: ('|' separates several TXT records)
 *   3  TXT record at exp.fuzz.test, for exp=exp.fuzz.test
 *   4  client IP address (IPv4, IPv6 or IPv4-mapped IPv6; default 192.0.2.1).
 *      then maybe a space, and the name in its EHLO (default: the domain)
 *   5  TXT record for names LEAF_LABELS or more labels long under
 *      inc.fuzz.test, so that chains of include: can end without an error and
 *      fan out (libspf2 alone does millions of lookups for some of these)
 * What is left of the input corrupts every packet: 3 bytes at a time, a
 * 16-bit offset and a value to XOR the byte there with.
 *
 * Names under fail.test get a temporary error. Besides sanitizer reports (also
 * for reading past the end of a packet), the harness aborts if a check makes
 * more than SPFCHECK_MAX_LOOKUPS lookups, or passes without an SPF record.
 */
/* strcasestr() */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <arpa/nameser_compat.h>
#include <netdb.h>
#include <resolv.h>
#include <sanitizer/asan_interface.h>

#include "spfcheck.h"

#define LEAF_LABELS 10

static unsigned int lookups;
static const char *dom, *rec, *expl, *leaf;
static const uint8_t *corrupt;
static size_t corrupt_n;

static char *next_line(char **p) {
    char *s = *p, *nl = strchr(s, '\n');

    *p = nl ? nl + 1 : s + strlen(s);
    if (nl) *nl = '\0';
    return s;
}

/* is name equal to, or under, zone? */
static int under(const char *name, const char *zone) {
    size_t n = strlen(name), z = strlen(zone);

    return n >= z && !strcasecmp(name + n - z, zone) && (n == z || name[n - z - 1] == '.');
}

static const char *txt_at(const char *name) {
    int dots = 0;
    const char *p;

    for (p = name; *p; p++) dots += *p == '.';
    if (!strcasecmp(name, dom)) return rec;
    if (!strcasecmp(name, "exp.fuzz.test")) return expl;
    if (under(name, "inc.fuzz.test")) return dots + 1 >= LEAF_LABELS ? leaf : rec;
    return NULL;
}

int __wrap_res_nquery(res_state st, const char *name, int class, int type,
                      u_char *ans, int anslen) {
    static u_char pkt[NS_MAXMSG];
    HEADER *h = (HEADER *)pkt;
    u_char *p = pkt + HFIXEDSZ, *end = pkt + sizeof(pkt), *rd;
    const char *txt = type == ns_t_txt ? txt_at(name) : NULL;
    int n, more, count = 0;
    size_t i, len, part;

    /* (libspf2 asks again, with a larger buffer, if an answer is over 2 KB: only
     * its first try is a lookup) */
    if (anslen <= 2048 && ++lookups > SPFCHECK_MAX_LOOKUPS) abort();

    /* the question (this fails for names that can't exist, as it really does) */
    memset(h, 0, HFIXEDSZ);
    h->qr = 1;
    h->qdcount = htons(1);
    n = dn_comp(name, p, end - p, NULL, NULL);
    if (n < 0) {
        st->res_h_errno = NO_RECOVERY;
        return -1;
    }
    p += n;
    NS_PUT16(type, p);
    NS_PUT16(class, p);

    /* the answers */
    do {
        len = txt ? strcspn(txt, "|") : 0;
        more = txt && txt[len];
        if ((size_t)(end - p) < 12 + 256 + len + len / 255 + 1) break;
        rd = p + 12;
        n = 0;
        if (txt) {
            do {
                part = len > 255 ? 255 : len;
                rd[n++] = part;
                memcpy(rd + n, txt, part);
                n += part;
                txt += part;
                len -= part;
            } while (len);
            txt++;
        } else if (type == ns_t_a) {
            memcpy(rd, "\xc0\0\2\1", n = 4);
        } else if (type == ns_t_aaaa) {
            memcpy(rd, "\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\1", n = 16);
        } else if (type == ns_t_mx) {
            memcpy(rd, "\0\1\2mx\4fuzz\4test", n = 16);
        } else if (type == ns_t_ptr) {
            n = dn_comp(dom, rd, end - rd, NULL, NULL);
        }
        if (n <= 0) break;
        NS_PUT16(0xc000 | HFIXEDSZ, p); /* the same name as the question */
        NS_PUT16(type, p);
        NS_PUT16(class, p);
        NS_PUT32(60, p);
        NS_PUT16(n, p);
        p += n;
        count++;
    } while (more);
    h->ancount = htons(count);
    if (!count) h->rcode = under(name, "fail.test") ? SERVFAIL : NXDOMAIN;

    n = p - pkt;
    for (i = 0; i + 3 <= corrupt_n; i += 3)
        pkt[(corrupt[i] << 8 | corrupt[i + 1]) % n] ^= corrupt[i + 2];

    /* what res_nquery() itself makes of an answer */
    if (h->rcode != NOERROR || !h->ancount) {
        st->res_h_errno = h->rcode == NXDOMAIN ? HOST_NOT_FOUND :
                          h->rcode == SERVFAIL ? TRY_AGAIN :
                          h->rcode == NOERROR ? NO_DATA : NO_RECOVERY;
        return -1;
    }
    memcpy(ans, pkt, n < anslen ? n : anslen);
    /* reading past the end of the answer is a bug, even inside the buffer */
    if (n < anslen) ASAN_POISON_MEMORY_REGION(ans + n, anslen - n);
    return n;
}

/* IPv4 addresses are mapped into IPv6, as in the server */
static void parse_ip(const char *s, struct in6_addr *ip) {
    char mapped[64];

    snprintf(mapped, sizeof(mapped), "::ffff:%s", s);
    if (inet_pton(AF_INET6, s, ip) != 1 && inet_pton(AF_INET6, mapped, ip) != 1)
        inet_pton(AF_INET6, "::ffff:192.0.2.1", ip);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    struct in6_addr ip;
    struct spfcheck *check;
    const char *why = NULL, *from, *helo = NULL;
    char *buf, *p, *client, *name;
    int r;

    p = buf = malloc(size + 1);
    if (!buf) return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';
    from = next_line(&p);
    rec = next_line(&p);
    expl = next_line(&p);
    client = next_line(&p);
    leaf = next_line(&p);
    corrupt = (uint8_t *)p;
    corrupt_n = buf + size - p;

    if ((name = strchr(client, ' '))) {
        *name = '\0';
        helo = name + 1;
    }
    parse_ip(client, &ip);
    /* (a mail from the null sender comes from the EHLO name) */
    dom = helo && !*from ? helo : from;
    if (strrchr(dom, '@')) dom = strrchr(dom, '@') + 1;
    if (!helo) helo = dom;

    if (!(check = spfcheck_new(0))) abort();
    lookups = 0;
    r = spfcheck_mailfrom(check, &ip, helo, from, &why);
    if (!why || !*why) abort();
    /* (libspf2 lets the local host send anything) */
    if (r == 0 && !corrupt_n && !strcasestr(rec, "v=spf1") && !IN6_IS_ADDR_LOOPBACK(&ip) &&
        !(IN6_IS_ADDR_V4MAPPED(&ip) && ip.s6_addr[12] == 127)) abort();
    spfcheck_free(check);
    free(buf);
    return 0;
}
