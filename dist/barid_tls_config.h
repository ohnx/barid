/*
 * what barid uses of mbed TLS (and barid_crypto_config.h: of its cryptography). what
 * isn't in here doesn't get compiled, and nobody can attack what isn't there.
 *
 * so there is a TLS 1.2 and 1.3 server. over 1.2 it picks one of these:
 *   ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384,
 *   ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-RSA-AES128-GCM-SHA256
 * over 1.3: TLS_AES_256_GCM_SHA384 or TLS_AES_128_GCM_SHA256. either way the
 * key exchange is ephemeral (forward secrecy) over X25519, P-256 or P-384, and
 * the server's own key is RSA, P-256 or P-384. every mail server of the last
 * ten years can do this. the 1.3 is deliberately the plain case: ephemeral key
 * exchange only (no PSK), and no 0-RTT/early data and no session tickets, so
 * there is nothing to resume. there is also no renegotiation (gone in 1.3
 * anyway), no compression, and no client certificates.
 */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED

/* reading the server's own certificate */
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_REMOVE_INFO

/* TLS 1.3 in mbed TLS needs this, though barid never asks for a client's
 * certificate (so there is none to keep) */
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE

/* mbed TLS only offers to sign with RSA-PSS if it can also read certificates
 * signed that way, and TLS 1.3 signs with RSA only in that way: without this,
 * a server with an RSA key can't do TLS 1.3 at all. (the only certificate
 * barid ever reads is its own) */
#define MBEDTLS_X509_RSASSA_PSS_SUPPORT
