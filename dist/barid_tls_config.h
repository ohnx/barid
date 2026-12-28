/*
 * what barid uses of mbed TLS (and barid_crypto_config.h: of its cryptography). what
 * isn't in here doesn't get compiled, and nobody can attack what isn't there.
 *
 * so there is nothing but a TLS 1.2 server with one cipher suite for each kind
 * of key it can have: ECDHE-ECDSA-AES256-GCM-SHA384 for a P-384 key, and
 * ECDHE-RSA-AES256-GCM-SHA384 for an RSA one, with the key exchange over P-384.
 * every mail server of the last ten years knows those. TLS 1.3 would add little
 * here, and is a lot more code. there is also no renegotiation, no session
 * resumption, no compression, no client certificates, etc.
 *
 * the 256-bit curves, P-256 and X25519, are not used on purpose: since late 2026
 * they are suspected of being weaker than they were thought to be, and P-384 is
 * the curve of the NSA's CNSA suite. the TLS libraries that mail servers use all
 * offer P-384 as well. X25519 is only there for the rare client that doesn't
 * (see net.c), because the choice then isn't between X25519 and P-384, but
 * between X25519 and a mail that comes unencrypted, or not at all.
 *
 * AES-128 is left out too, as CNSA asks: nothing is known against it, but almost
 * every client that has AES-128-GCM has AES-256-GCM as well.
 */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
/* of the four suites that this and barid_crypto_config.h make, only the two
 * with AES-256. (mbed TLS takes this list as it is: a suite that they don't
 * make would break the handshake with every client that offers it) */
#define MBEDTLS_SSL_CIPHERSUITES \
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, \
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384

/* reading the server's own certificate */
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_REMOVE_INFO
