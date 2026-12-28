/* this file is in charge of abstracting network i/o in case of SSL */
/* calloc() */
#include <stdlib.h>
/* strerror() */
#include <string.h>
/* errno */
#include <errno.h>
/* write(), read(), access() */
#include <unistd.h>
/* inet_ntop() */
#include <arpa/inet.h>
/* all the stuff for mbed TLS */
#include "mbedtls/ssl.h"
/* psa_crypto_init() */
#include "psa/crypto.h"
/* struct client, global vars */
#include "common.h"
/* function defs and stuff */
#include "net.h"
/* logger */
#include "logger.h"

static mbedtls_ssl_config ssl_conf;
static mbedtls_x509_crt srvcert;
static mbedtls_pk_context pkey;
static char ssl_init = 0;

/* the curves for the key exchange: X25519 only if the client doesn't have P-384
 * (see dist/barid_tls_config.h) */
static const uint16_t curves[] = {
    MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1, MBEDTLS_SSL_IANA_TLS_GROUP_X25519, MBEDTLS_SSL_IANA_TLS_GROUP_NONE
};

/* what mbed TLS may still read for the client that this worker is serving */
static __thread int budget;

/* mbed TLS reads from and writes to the client through these two */
static int net_recv(void *cfd, unsigned char *buf, size_t len) {
    int r;

    /* after a while it is the turn of the other clients. (epoll knows that there
     * is more to read here, so this one gets another turn as well) */
    if (budget <= 0) return MBEDTLS_ERR_SSL_WANT_READ;

    if ((r = read(*(int *)cfd, buf, len)) < 0)
        return errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_CONN_EOF;
    budget -= r;
    return r;
}

static int net_send(void *cfd, const unsigned char *buf, size_t len) {
    int r = write(*(int *)cfd, buf, len);

    if (r >= 0) return r;
    return errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_CONN_EOF;
}

/* write an address (or the IPv4 address mapped into it) as text in out, which
 * holds INET6_ADDRSTRLEN bytes */
void net_ntop(const struct in6_addr *addr, char *out) {
    if (IN6_IS_ADDR_V4MAPPED(addr)) inet_ntop(AF_INET, &addr->s6_addr[12], out, INET6_ADDRSTRLEN);
    else inet_ntop(AF_INET6, addr, out, INET6_ADDRSTRLEN);
}

/* called in a thread context */
int net_rx(struct client *client) {
    if (!(client->ssl))
        return client->ret = read(client->cfd, client->buf + client->bio, LARGEBUF - client->bio - 1);
    budget = MBEDTLS_SSL_IN_CONTENT_LEN;
    return client->ret = mbedtls_ssl_read(client->ssl, (unsigned char *)(client->buf + client->bio), LARGEBUF - client->bio - 1);
}

/* called in a thread context */
/* mbed TLS reads whole records from the socket. is there more left in one? */
int net_pending(struct client *client) {
    return client->ssl && mbedtls_ssl_check_pending(client->ssl);
}

/* called in a thread context */
int net_tx(struct client *client, unsigned char *buf, size_t bufsz) {
    if (!(client->ssl))
        return client->ret = write(client->cfd, buf, bufsz);
    return client->ret = mbedtls_ssl_write(client->ssl, (unsigned char *)buf, bufsz);
}

/* log why a client that asked for TLS doesn't get it. some of them then send their
 * mail unencrypted, but others don't send it at all */
static void net_log_failure(struct client *client) {
    char ip[INET6_ADDRSTRLEN], other[40];
    const char *why = other;

    switch (client->ret) {
    case MBEDTLS_ERR_SSL_BAD_PROTOCOL_VERSION: why = "it doesn't have TLS 1.2"; break;
    case MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE: why = "it offered nothing that barid supports"; break;
    case MBEDTLS_ERR_SSL_CONN_EOF: why = "it hung up, or took too long"; break;
    case MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE:
        snprintf(other, sizeof(other), "it gave up with TLS alert %d", mbedtls_ssl_get_fatal_alert(client->ssl));
        break;
    default: snprintf(other, sizeof(other), "mbed TLS error %d", client->ret);
    }

    net_ntop(&client->peer.sin6_addr, ip);
    logger_log(WARN, "No TLS with %s (EHLO %s): %s", ip, client->mail->froms_v, why);
}

/* called in a thread context */
/* initiate SSL handshake */
int net_sssl(struct client *client) {
    if (!ssl_init || !client) return -1;

    if (client->ssl) {
        if (client->state == S_SSL_HS) goto hs_step;
        else return -2; /* SSL already started */
    }

    /* allocate memory for this context */
    client->ssl = calloc(sizeof(mbedtls_ssl_context), 1);
    if (!client->ssl) return -3;

    /* initialize ssl context */
    mbedtls_ssl_init(client->ssl);

    /* get context ready */
    if (mbedtls_ssl_setup(client->ssl, &ssl_conf)) return -3;
    mbedtls_ssl_set_bio(client->ssl, &(client->cfd), net_send, net_recv, NULL);

    /* set the correct state */
    client->state = S_SSL_HS;

hs_step:
    /* perform SSL handshake */
    budget = MBEDTLS_SSL_IN_CONTENT_LEN;
    client->ret = mbedtls_ssl_handshake(client->ssl);

    switch (client->ret) {
    case 0:
        /* handshake done */
        client->state = S_HELO;
        break;
    case MBEDTLS_ERR_SSL_WANT_READ:
    case MBEDTLS_ERR_SSL_WANT_WRITE:
    case MBEDTLS_ERR_SSL_ASYNC_IN_PROGRESS:
    case MBEDTLS_ERR_SSL_CRYPTO_IN_PROGRESS:
        /* handshake not done but will need more time */
        break;
    default:
        /* some sort of error here */
        net_log_failure(client);
        return -4;
    }

    return 0;
}

/* called in a thread context */
int net_close(struct client *client) {
    if (client->ssl) {
        /* the client is gone in the middle of the handshake. if it said why, that
         * is still waiting to be read (either way, this logs it) */
        if (client->state == S_SSL_HS && client->ret == MBEDTLS_ERR_SSL_WANT_READ) net_sssl(client);

        /* send close notify if required */
        if (client->ret > 0 || client->ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            mbedtls_ssl_close_notify(client->ssl);

        /* free context data and stuff */
        mbedtls_ssl_free(client->ssl);

        /* free the ssl context itself */
        free(client->ssl);
        client->ssl = NULL;
    }

    /* and the socket, TLS or not (it used to leak with TLS) */
    return close(client->cfd);
}

/* log why the certificate or key can't be used. returns -1 */
static int net_bad_file(const char *file, const char *what, int r) {
    if (access(file, R_OK)) logger_log(ERR, "Can't read the %s `%s`: %s", what, file, strerror(errno));
    /* (a number above 0 is how many of the certificates in the file can't be
     * used, such as an intermediate one with a P-256 key) */
    else if (r > 0) logger_log(ERR, "Can't use %d of the certificates in `%s`, see barid.sample.ini", r, file);
    else if (r == MBEDTLS_ERR_PK_UNKNOWN_NAMED_CURVE)
        logger_log(ERR, "The %s `%s` uses a curve other than P-384, see barid.sample.ini", what, file);
    else logger_log(ERR, "Can't use the %s `%s` (mbed TLS error %d), see barid.sample.ini", what, file, r);
    return -1;
}

int net_init_ssl(const char *ssl_cert, const char *ssl_key) {
    int r;

    /* initialize all the variables */
    mbedtls_x509_crt_init(&srvcert);
    mbedtls_pk_init(&pkey);
    mbedtls_ssl_config_init(&ssl_conf);

    /* the cryptography, and its random number generator */
    if (psa_crypto_init()) {
        logger_log(ERR, "Failed to set up cryptography");
        return -1;
    }

    /* the certificates and the private key */
    if ((r = mbedtls_x509_crt_parse_file(&srvcert, ssl_cert))) return net_bad_file(ssl_cert, "certificate", r);
    if ((r = mbedtls_pk_parse_keyfile(&pkey, ssl_key, NULL))) return net_bad_file(ssl_key, "private key", r);
    if (mbedtls_pk_check_pair(&srvcert.pk, &pkey)) {
        logger_log(ERR, "The private key `%s` doesn't belong to the certificate `%s`", ssl_key, ssl_cert);
        return -1;
    }

    /* (dist/barid_tls_config.h leaves nothing else to choose here but TLS 1.2 and
     * AES-256-GCM) */
    if (mbedtls_ssl_config_defaults(&ssl_conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) ||
        mbedtls_ssl_conf_own_cert(&ssl_conf, &srvcert, &pkey)) {
        logger_log(ERR, "Failed to configure SSL");
        return -1;
    }
    mbedtls_ssl_conf_groups(&ssl_conf, curves);

    ssl_init = 1;
    return 0;
}
