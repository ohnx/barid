/*
 * what barid uses of mbed TLS (and barid_crypto_config.h: of its cryptography). what
 * isn't in here doesn't get compiled, and nobody can attack what isn't there.
 *
 * so there is nothing but a TLS 1.2 server that picks one of these:
 *   ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384,
 *   ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256
 * with the key exchange over P-384, and the server's own key RSA or P-384.
 * every mail server of the last ten years knows those. TLS 1.3 would add little
 * here, and is a lot more code. there is also no renegotiation, no session
 * resumption, no compression, no client certificates, etc.
 *
 * the 256-bit curves, P-256 and X25519, are left out on purpose: since late
 * 2026 they are suspected of being weaker than they were thought to be, and
 * P-384 is the curve of the NSA's CNSA suite. the TLS libraries that mail
 * servers use all offer P-384 as well.
 */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED

/* reading the server's own certificate */
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_REMOVE_INFO
