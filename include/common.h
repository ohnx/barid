#ifndef __COMMON_H_INC
#define __COMMON_H_INC

/* FILE */
#include <stdio.h>
/* time_t */
#include <time.h>
/* struct sockaddr_in6 */
#include <netinet/in.h>
/* mbedtls_ssl_context */
#include "mbedtls/ssl.h"

/* (the limits below can be overridden at compile time, e.g. by the fuzzers) */

/* max length of an email's recipients (in bytes)
 * 512 recipients @ 256 bytes per email = 131072 B (128 KiB) */
#ifndef MAIL_MAX_TO_C
#define MAIL_MAX_TO_C           131072
#endif

/* max number of distinct mailboxes a mail can be delivered to (RFC 5321
 * requires accepting at least 100) */
#ifndef MAIL_MAX_RCPT
#define MAIL_MAX_RCPT           100
#endif

/* max length of an email (in bytes) - default is 37748736 B (36 MiB), which is
 * enough for 25 MB of attachments: base64 makes about 36 MB of those */
#ifndef MAIL_MAX_DATA_C
#define MAIL_MAX_DATA_C         37748736
#endif

/* buffer for the input from a client, which has to hold a whole line (RFC 5321
 * allows lines of 1000 bytes, but not every mail keeps to that) */
#ifndef LINEBUF
#define LINEBUF                 65536
#endif

/* buffer for a command to the server that mails are forwarded to, or its reply */
#ifndef LARGEBUF
#define LARGEBUF                4096
#endif

/* delivery mode */
enum delivery_mode {
    DELIVER_MBOX = 0,
    DELIVER_MAILDIR,
    DELIVER_FORWARD
};

/* server configuration*/
struct barid_conf {
    /* general */
    char *host;
    char *domains;
    char *accounts;
    /* user to run as once the port is open (NULL: don't switch) */
    char *user;

    /* workers */
    int network, delivery;

    /* network */
    struct sockaddr_in6 bind;
    /* connection limits (0 = no limit) and idle timeout in seconds (0 = none) */
    int max_conn, max_conn_ip, timeout;

    /* ssl */
    char *ssl_key;
    char *ssl_cert;
    char ssl_enabled;

    /* delivery */
    char spf_enabled;
    enum delivery_mode delivery_mode;

    /* the server to pass mails on to (for DELIVER_FORWARD) */
    char *forward_host;
    int forward_port;
};

#define BC_FLG_SSL_ENABLED 0x1

/* states */
enum state {
    /* brand new; waiting for write ready to send greeting */
    S_BRANDNEW,
    /* waiting for HELO */
    S_HELO,
    /* waiting for MAIL */
    S_MAIL,
    /* waiting for RCPT */
    S_RCPT,
    /* waiting for RCPT or DATA*/
    S_DATA,
    /* waiting for end of DATA ('.') */
    S_END_DATA,
    /* waiting for SSL handshake to complete */
    S_SSL_HS
};

/* handle for clients */
struct client {
    /* list of all clients, for the connection limits and idle timeout
     * (owned by networker.c, under its lock) */
    struct client *prev, *next;
    char tracked;
    time_t last_active;
    /* a delivery worker has it, so it is never idle */
    char busy;
    /* the client's address (IPv4 addresses are mapped into IPv6) */
    struct sockaddr_in6 peer;

    /* client file descriptor */
    int cfd;
    /* the state of the client */
    enum state state;

    /* the mail struct assigned to the client */
    struct mail *mail;

    /* last return code */
    int ret;

    /* SSL context */
    mbedtls_ssl_context *ssl;

    /* error to report at the end of DATA (0: none so far) */
    int data_err;
    /* discarding the rest of a line that was too long */
    unsigned char skip_line;

    /* how many bytes of the input buffer have already been used */
    unsigned int bio;
    /* input buffer */
    unsigned char buf[LINEBUF];
};

/* this struct holds internal info for mails */
struct mail_internal_info {
    int to_total_len;
    int data_total_len;
};

/* instead of the connection to the server that a mail is forwarded to */
#define FWD_NONE                (-1) /* there isn't one yet */
#define FWD_FAILED              (-2) /* it failed */

/* mail info that networker fills out and that serworker serializes */
struct mail {
    /* the server that this mail is from */
    int froms_c;
    char *froms_v;
    /* the email address that this mail is from */
    int from_c;
    char *from_v;
    /* the client said that there is 8-bit data in it (BODY=8BITMIME) */
    char eightbit;
    /* email addresses this email is to */
    int to_c; /* total length of email address string */
    char *to_v; /* null-separated array of to email addresses */
    int to_n; /* number of addresses in to_v */
    /* message data, as the client sent it: lines that end in CRLF, with the
     * '.' that SMTP adds to those that start with one */
    int data_c;
    char *data_v;
    /* connection to the server that it is forwarded to */
    int fwd;
    /* extra information (a null `extra` indicates this email is READONLY) */
    struct mail_internal_info extra;
};

/* version string */
#define MAILVER "barid v2.0.0a"

#endif /* __COMMON_H_INC */
