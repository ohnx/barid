/* this file is in charge of abstracting network i/o in case of SSL */
/* calloc() */
#include <stdlib.h>
/* write(), read() */
#include <unistd.h>
/* inet_ntop() */
#include <arpa/inet.h>
/* all the stuff for mbed TLS */
#include "mbedtls/net_sockets.h"
#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/certs.h"
#include "mbedtls/x509.h"
#include "mbedtls/error.h"
/* struct client, global vars */
#include "common.h"
/* function defs and stuff */
#include "net.h"
/* logger */
#include "logger.h"

#include <stdio.h>

static mbedtls_entropy_context entropy;
static mbedtls_ctr_drbg_context ctr_drbg;
static mbedtls_ssl_config ssl_conf;
static mbedtls_x509_crt srvcert;
static mbedtls_pk_context pkey;
static char ssl_init = 0;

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
    mbedtls_ssl_set_bio(client->ssl, &(client->cfd), mbedtls_net_send, mbedtls_net_recv, NULL);

    /* set the correct state */
    client->state = S_SSL_HS;

hs_step:
    /* perform SSL handshake */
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
        return -4;
    }

    return 0;
}

/* called in a thread context */
int net_close(struct client *client) {
    if (client->ssl) {
        /* send close notify if required */
        if (client->ret > 0
            || client->ret == MBEDTLS_ERR_NET_CONN_RESET
            || client->ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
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

int net_init_ssl(const char *ssl_cert, const char *ssl_key) {
    int r;
    char err_buf[256];

    /* initialize all the variables */
    mbedtls_x509_crt_init(&srvcert);
    mbedtls_pk_init(&pkey);
    mbedtls_ssl_config_init(&ssl_conf);
    mbedtls_ctr_drbg_init(&ctr_drbg);
    mbedtls_entropy_init(&entropy);

    /* parse the certificates */
    r = mbedtls_x509_crt_parse_file(&srvcert, ssl_cert);
    if (r) {
        mbedtls_strerror(r, err_buf, sizeof(err_buf));
        logger_log(ERR, "Failed to parse certificate file `%s`: %s", ssl_cert, err_buf); return r;
    }

    /* parse the private key */
    r = mbedtls_pk_parse_keyfile(&pkey, ssl_key, NULL);
    if (r) {
        mbedtls_strerror(r, err_buf, sizeof(err_buf));
        logger_log(ERR, "Failed to parse private key file `%s`: %s", ssl_key, err_buf); return r;
    }

    /* seed the RNG */
    r = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, (const unsigned char *)MAILVER, sizeof(MAILVER));
    if (r) {
        mbedtls_strerror(r, err_buf, sizeof(err_buf));
        logger_log(ERR, "Failed to seed random number generator: %s", err_buf); return r;
    }

    /* set up SSL configuration */
    r = mbedtls_ssl_config_defaults(&ssl_conf,
                    MBEDTLS_SSL_IS_SERVER,
                    MBEDTLS_SSL_TRANSPORT_STREAM,
                    MBEDTLS_SSL_PRESET_DEFAULT);
    if (r) {
        mbedtls_strerror(r, err_buf, sizeof(err_buf));
        logger_log(ERR, "Failed to configure SSL: %s", err_buf); return r;
    }

    /* set up rng to use the entropy source ctr_drbg */
    mbedtls_ssl_conf_rng(&ssl_conf, mbedtls_ctr_drbg_random, &ctr_drbg);

    /* TLS 1.0 and 1.1 are deprecated (RFC 8996) */
    mbedtls_ssl_conf_min_version(&ssl_conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);

    /* configure own certificate */
    r = mbedtls_ssl_conf_own_cert(&ssl_conf, &srvcert, &pkey);
    if (r) {
        mbedtls_strerror(r, err_buf, sizeof(err_buf));
        logger_log(ERR, "Failed to set own certificate: %s", err_buf); return r;
    }

    ssl_init = 1;
    return 0;
}
