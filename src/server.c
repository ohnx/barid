/* this file reads in the configuration and initializes sockets and stuff */
/* malloc() */
#include <stdlib.h>
/* mallopt() */
#include <malloc.h>
/* strcmp(), memcpy() */
#include <string.h>
/* socket(), setsockopt(), bind(), listen() */
#include <sys/socket.h>
/* struct sockaddr_in6 */
#include <netinet/in.h>
/* inet_pton() */
#include <arpa/inet.h>
/* write(), usleep(), setuid() */
#include <unistd.h>
/* fcntl() */
#include <fcntl.h>
/* errno */
#include <errno.h>
/* signal() */
#include <signal.h>
/* epoll-family functions */
#include <sys/epoll.h>
/* poll() */
#include <poll.h>
/* getpwnam() */
#include <pwd.h>
/* setgroups() */
#include <grp.h>
/* ini_parse */
#include "ini.h"
/* spfcheck_new(), spfcheck_free() */
#include "spfcheck.h"

/* MAIL_VER, struct barid_conf */
#include "common.h"
/* net_init_ssl() */
#include "net.h"
/* logger_log() */
#include "logger.h"
/* struct networker */
#include "networker.h"
/* struct serworker */
#include "serworker.h"
/* smtp_gendynamic(), smtp_freedynamic() */
#include "smtp.h"
/* mail_set_allowed() */
#include "mail.h"

/* set by server_conf() for settings we must not start with */
static int conf_fatal = 0;

/* configuration parser */
static int server_conf(void *c, const char *s, const char *k, const char *v) {
    struct barid_conf *sconf = (struct barid_conf *)c;
    int z;

    if (!strcmp(s, "general")) {
        if (!strcmp(k, "host") && !sconf->host) sconf->host = strdup(v);
        else if (!strcmp(k, "domains") && !sconf->domains) sconf->domains = strdup(v);
        else if (!strcmp(k, "accounts") && !sconf->accounts) sconf->accounts = strdup(v);
        else if (!strcmp(k, "user") && !sconf->user) sconf->user = strdup(v);
        else goto unknown;
    } else if (!strcmp(s, "workers")) {
        if (!strcmp(k, "network")) {
            sconf->network = atoi(v);
            if (sconf->network <= 0 || sconf->network > 128) {
                sconf->network = 2;
                logger_log(WARN, "Invalid number of network workers, using default %d", sconf->network);
            }
        } else if (!strcmp(k, "delivery")) {
            sconf->delivery = atoi(v);
            if (sconf->delivery <= 0 || sconf->delivery > 1024) {
                sconf->delivery = 0;
                logger_log(WARN, "Invalid number of delivery workers, using the default");
            }
        } else goto unknown;
    } else if (!strcmp(s, "network")) {
        if (!strcmp(k, "bind")) {
            struct in_addr v4;

            if (inet_pton(AF_INET, v, &v4) == 1) {
                /* ipv4: listen on the v4-mapped address ::ffff:a.b.c.d */
                memset(&(sconf->bind.sin6_addr), 0, sizeof(sconf->bind.sin6_addr));
                sconf->bind.sin6_addr.s6_addr[10] = 0xff;
                sconf->bind.sin6_addr.s6_addr[11] = 0xff;
                memcpy(&(sconf->bind.sin6_addr.s6_addr[12]), &v4, sizeof(v4));
            } else if (inet_pton(AF_INET6, v, &(sconf->bind.sin6_addr)) != 1) {
                /* don't quietly listen on every interface instead */
                logger_log(ERR, "Invalid bind address %s", v);
                conf_fatal = 1;
            }
        } else if (!strcmp(k, "port")) {
            z = atoi(v);
            if (z < 1 || z > 65535) {
                z = 2525;
                logger_log(WARN, "Invalid port, using default %d", z);
            }
            sconf->bind.sin6_port = htons((short)z);
        } else if (!strcmp(k, "max_connections") || !strcmp(k, "max_connections_per_ip") ||
                   !strcmp(k, "timeout")) {
            char *end;
            long n = strtol(v, &end, 10);

            if (end == v || *end || n < 0 || n > 1000000) {
                logger_log(ERR, "Invalid value %s for %s", v, k);
                conf_fatal = 1;
            } else if (!strcmp(k, "max_connections")) {
                sconf->max_conn = (int)n;
            } else if (!strcmp(k, "max_connections_per_ip")) {
                sconf->max_conn_ip = (int)n;
            } else {
                sconf->timeout = (int)n;
            }
        } else goto unknown;
    } else if (!strcmp(s, "ssl")) {
        if (!strcmp(k, "key") && !sconf->ssl_key) {
            sconf->ssl_key = strdup(v);
        } else if (!strcmp(k, "cert") && !sconf->ssl_cert) {
            sconf->ssl_cert = strdup(v);
        } else goto unknown;

        /* configure SSL if both key and cert specified */
        if (sconf->ssl_key && sconf->ssl_cert) {
            if (net_init_ssl(sconf->ssl_cert, sconf->ssl_key)) {
                logger_log(WARN, "SSL disabled due to configuration error");
            } else {
                sconf->ssl_enabled = 1;
            }
            free(sconf->ssl_key);
            free(sconf->ssl_cert);
            sconf->ssl_key = NULL;
            sconf->ssl_cert = NULL;
        }
    } else if (!strcmp(s, "delivery")) {
        if (!strcmp(k, "enable_spf")) {
            if (!strcmp(v, "true") || !strcmp(v, "1")) {
                sconf->spf_enabled = 1;
            } else if (!strcmp(v, "false") || !strcmp(v, "0")) {
                sconf->spf_enabled = 0;
            } else {
                logger_log(WARN, "Invalid option for enable_spf in delivery, using default true");
                sconf->spf_enabled = 1;
            }
        } else if (!strcmp(k, "mode")) {
            if (!strcmp(v, "mbox")) {
                sconf->delivery_mode = DELIVER_MBOX;
            } else if (!strcmp(v, "maildir")) {
                /* not implemented yet: every mail would be thrown away */
                logger_log(ERR, "Delivery mode maildir is not implemented yet, use mbox");
                conf_fatal = 1;
            } else if (!strcmp(v, "forward")) {
                sconf->delivery_mode = DELIVER_FORWARD;
            } else {
                /* a misspelt "forward" must not store any mail here */
                logger_log(ERR, "Unknown delivery mode %s", v);
                conf_fatal = 1;
            }
        } else goto unknown;
    } else if (!strcmp(s, "forward")) {
        if (!strcmp(k, "host") && !sconf->forward_host) sconf->forward_host = strdup(v);
        else if (!strcmp(k, "port") && !sconf->forward_port) sconf->forward_port = atoi(v);
        else goto unknown;
    } else goto unknown;

    return 1;

unknown:
    /* not just a warning: it could be a misspelt "enable_spf" */
    logger_log(ERR, "Unknown or repeated setting %s in [%s]", k, s);
    conf_fatal = 1;
    return 1;
}

/* switch to the configured user, for good */
static int drop_privileges(const char *user) {
    struct passwd *pw;

    pw = getpwnam(user);
    if (!pw) {
        logger_log(ERR, "Unknown user %s", user);
        return -1;
    }

    /* nothing to do if we already are that user */
    if (getuid() == pw->pw_uid && geteuid() == pw->pw_uid &&
        getgid() == pw->pw_gid && getegid() == pw->pw_gid)
        return 0;

    if (setgroups(1, &(pw->pw_gid)) || setgid(pw->pw_gid) || setuid(pw->pw_uid)) {
        logger_log(ERR, "Could not switch to user %s: %s", user, strerror(errno));
        return -1;
    }

    /* make sure there is no way back */
    if (pw->pw_uid != 0 && (setuid(0) == 0 || seteuid(0) == 0)) {
        logger_log(ERR, "Could still regain root after switching to user %s", user);
        return -1;
    }

    logger_log(INFO, "Running as user %s", user);
    return 0;
}

/* turn away a connection over the limits (at most one log line a second) */
static void refuse_client(int cfd) {
    static const char msg[] = "421 TOO MANY CONNECTIONS\r\n";
    static time_t last = 0;
    time_t now = time(NULL);

    if (write(cfd, msg, sizeof(msg) - 1) < 0) { /* we're closing it anyway */ }
    close(cfd);

    if (now != last) {
        last = now;
        logger_log(WARN, "Too many connections, turning clients away");
    }
}

/* main function */
int main(int argc, char **argv) {
    int sfd, efd, pfd[2], cfd, i, flg;
    struct barid_conf *config;
    struct networker *networkers;
    struct serworker *serworkers;
    struct epoll_event epint = {0};
    struct pollfd lfd;
    socklen_t peerlen;
    struct client *client;

#ifdef M_MMAP_THRESHOLD
    /* always give the memory of a big mail back to the system. otherwise malloc
     * starts to keep it, in pieces that often don't fit the next mail */
    mallopt(M_MMAP_THRESHOLD, 128 * 1024);
#endif

    config = calloc(sizeof(struct barid_conf), 1);
    if (!config) return -__LINE__;

    /* hi, world! */
#ifndef DEBUG
    logger_log(INFO, "%s starting!", MAILVER);
#else
    logger_log(WARN, "debugging %s!", MAILVER);
#endif

    /* load configuration */
    config->bind.sin6_family = AF_INET6;
    config->max_conn = 16;
    config->max_conn_ip = 5;
    config->timeout = 300;
    i = ini_parse(argc == 2 ? argv[1] : "barid.ini", server_conf, config);
    if (i < 0) {
        logger_log(ERR, "Could not load configuration file %s", argc == 2 ? argv[1] : "barid.ini");
        return -__LINE__;
    } else if (i > 0) {
        logger_log(ERR, "Syntax error on line %d of the configuration file", i);
        conf_fatal = 1;
    }
    if (config->delivery_mode == DELIVER_FORWARD) {
        if (!config->forward_host || !*config->forward_host ||
            config->forward_port < 1 || config->forward_port > 65535) {
            logger_log(ERR, "Delivery mode forward needs a valid host and port in [forward]");
            conf_fatal = 1;
        }
        if (config->accounts && strcmp(config->accounts, "*"))
            logger_log(WARN, "The other server decides which accounts exist, ignoring the setting accounts");
    }
    if (conf_fatal) {
        logger_log(ERR, "Not starting because of configuration errors");
        return -__LINE__;
    }

    /* config defaults */
    if (config->network <= 0) config->network = 2;
    /* a server that mails are forwarded to may need many times the size of each
     * mail in memory, so it doesn't get many of them at once */
    if (config->delivery <= 0) config->delivery = config->delivery_mode == DELIVER_FORWARD ? 2 : 16;
    if (!config->host) config->host = strdup("localhost");
    if (!config->domains) {
        logger_log(WARN, "No domains configured, accepting mail for all domains");
        config->domains = strdup("*");
    }
    if (!config->accounts) config->accounts = strdup("*");
    if (!config->host || !config->domains || !config->accounts) {
        logger_log(ERR, "System OOM");
        return -__LINE__;
    }

    /* setup the smtp greetings and stuff */
    if (smtp_gendynamic(config)) {
        logger_log(ERR, "System OOM");
        return -__LINE__;
    }

    /* setup the allowed email addresses */
    mail_set_allowed(config);

    /* start by creating a socket */
    if ((sfd = socket(AF_INET6, SOCK_STREAM, 0)) < 0) {
        logger_log(ERR, "Could not create a socket!");
        return -__LINE__;
    }

    /* be nice.. set SO_REUSEADDR */
    flg = 1;
    if (setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (int *)&flg, sizeof(flg)) < 0) {
        logger_log(WARN, "Could not set SO_REUSEADDR on socket!");
    }

    /* bind port */
    if (bind(sfd, (struct sockaddr *)&(config->bind), sizeof(config->bind)) < 0) {
        logger_log(ERR, "Could not bind to the port %d!", ntohs(config->bind.sin6_port));
        return -__LINE__;
    }

    /* listen and check for failures */
    if (listen(sfd, 1024) < 0) {
        logger_log(ERR, "Could not begin listening for network connections!");
        return -__LINE__;
    }

    /* accept() must not block if a client is gone by the time we get to it */
    if ((flg = fcntl(sfd, F_GETFL, 0)) < 0 || fcntl(sfd, F_SETFL, flg | O_NONBLOCK) < 0) {
        logger_log(ERR, "Could not set the listening socket nonblocking!");
        return -__LINE__;
    }

    /* the port is open and the TLS key loaded: no more need for root */
    if (config->user && drop_privileges(config->user)) {
        return -__LINE__;
    }

    /* set up epoll */
    if ((efd = epoll_create(32)) < 0) {
        logger_log(ERR, "Could not set up epoll!");
        return -__LINE__;
    }
    /* initially we only care about when the socket is ready to write to */
    epint.events = EPOLLOUT | EPOLLONESHOT | EPOLLRDHUP;

    /* set up pipe for serialization consumption */
    if (pipe(pfd) < 0) {
        logger_log(ERR, "Could not initialize pipe for workers!");
        return -__LINE__;
    }

    /* set up worker threads' handles */
    networkers = calloc(sizeof(*networkers), config->network);
    if (!networkers) {
        logger_log(ERR, "System OOM");
        return -__LINE__;
    }

    /* set up networkers */
    for (i = 0; i < config->network; i++) {
        /* set relevant variables */
        networkers[i].efd = efd;
        networkers[i].pfd = pfd[1]; /* write end */
        networkers[i].sconf = config;

        if (pthread_create(&(networkers[i].thread), NULL, networker_loop, networkers + i)) {
            logger_log(ERR, "Failed to create worker thread");
            exit(-__LINE__);
        }
    }

    /* set up worker threads' handles */
    serworkers = calloc(sizeof(*serworkers), config->delivery);
    if (!serworkers) {
        logger_log(ERR, "System OOM");
        return -__LINE__;
    }

    /* set up serializing workers */
    for (i = 0; i < config->delivery; i++) {
        /* create swork workers */
        serworkers[i].pfd = pfd[0]; /* read end */
        serworkers[i].efd = efd;
        serworkers[i].sconf = config;
        serworkers[i].spf = NULL;
        if (config->spf_enabled) {
#ifdef DEBUG
            serworkers[i].spf = spfcheck_new(1);
#else
            serworkers[i].spf = spfcheck_new(0);
#endif
            /* don't run without the SPF checks that were asked for */
            if (!serworkers[i].spf) {
                logger_log(ERR, "Failed to set up SPF checks");
                exit(-__LINE__);
            }
        }

        if (pthread_create(&(serworkers[i].thread), NULL, serworker_loop, serworkers + i)) {
            logger_log(ERR, "Failed to create worker thread");
            exit(-__LINE__);
        }
    }

    /*
     * SIGTERM and SIGINT just end the process: a client only gets its 250 once
     * its mail is delivered, so any mail this cuts short will be sent again
     */
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    /* loop forever! */
    lfd.fd = sfd;
    lfd.events = POLLIN;
    for (;;) {
        /* wait for a connection, waking up every second to check for idle
         * clients */
        flg = poll(&lfd, 1, 1000);
        networker_reap(config->timeout, config->max_conn);
        if (flg <= 0) continue;

        /* allocate memory for the client */
        if (!(client = calloc(1, sizeof(struct client)))) {
            logger_log(WARN, "Server out of memory when accepting client!");
            usleep(100000);
            continue;
        }
        client->state = S_BRANDNEW;

        /* accept a connection */
        peerlen = sizeof(client->peer);
        cfd = accept4(sfd, (struct sockaddr *)&client->peer, &peerlen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            /*
             * out of file descriptors or memory: a flood of connections must
             * not make the server exit. back off and try again (the connection
             * waits in the backlog meanwhile). other errors only mean that the
             * client went away before we got to it
             */
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                logger_log(WARN, "Failed to accept a connection: %s", strerror(errno));
                usleep(100000);
            }
            free(client);
            continue;
        }
        client->cfd = cfd;

        /* enforce the connection limits */
        if (networker_track(client, config->max_conn, config->max_conn_ip)) {
            refuse_client(cfd);
            free(client);
            continue;
        }

        /* add it to the epoll interest list */
        epint.data.ptr = client;
        if (epoll_ctl(efd, EPOLL_CTL_ADD, cfd, &epint) < 0) {
            logger_log(WARN, "Failed to initialize incoming connection!");
            networker_drop(client);
            continue;
        }
    }
}
