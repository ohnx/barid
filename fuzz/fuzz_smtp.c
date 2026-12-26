/*
 * libFuzzer harness for barid's SMTP session handling.
 *
 * Each input is what one client sends during a session, e.g.
 *
 *   EHLO x\r\nMAIL FROM:<a@b.c>\r\nRCPT TO:<alice@example.com>\r\nDATA\r\n...
 *
 * It is written into a socketpair and run through networker_process(), the
 * same function the epoll workers call, so line buffering and the SMTP state
 * machine run exactly as they do in the server. Mail handed off for delivery
 * goes through serworker_process(); mailbox writes are redirected to memory
 * (the binary is linked with --wrap=mail_serialize_mbox), so nothing is
 * written to disk.
 *
 * An input may start with '!' and one flags byte:
 *   bit 0     restrict accounts to "alice bob postmaster" (default "*")
 *   bit 1     accept every domain, "*" (default "example.com example.net")
 *   bit 2     advertise STARTTLS (no TLS is set up, so it fails)
 *   bits 3-5  write the input in chunks of 1, 2, 3, 7, 64, 1000 or 4096
 *             bytes to vary read() boundaries (0: all at once)
 *
 * Besides sanitizer reports, the harness aborts when:
 *   names  a mailbox file name used for delivery is not a plain safe name
 *   lists  mail is delivered to an account or domain outside the lists
 *   mbox   a delivered mbox message has a line starting with "From " other
 *          than its own separator line (a forged message)
 *   exit   networker_process() tells the worker thread to exit
 * FUZZ_NO_CHECKS=names,lists,mbox,exit (any subset) turns checks off.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "common.h"
#include "networker.h"
#include "serworker.h"
#include "mail.h"
#include "smtp.h"

/* normally defined in server.c, which has main() and is not linked here */
sig_atomic_t running = 1;

static char host[] = "fuzz.example";
static char domains_list[] = "example.com example.net";
static char domains_any[] = "*";
static char accounts_list[] = "alice bob postmaster";
static char accounts_any[] = "*";

static struct barid_conf conf;
static struct networker nw;
static struct serworker sw;
static int pipefd[2];
static int peer = -1;
static int check_names = 1, check_lists = 1, check_mbox = 1, check_exit = 1;

/* stdout, because the fuzzer is usually run with stderr closed (barid logs) */
#define FAIL(...) do { \
        printf("FUZZ CHECK FAILED: " __VA_ARGS__); \
        printf("\n"); fflush(stdout); abort(); \
    } while (0)

static int is_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/* the file names barid may create or append to */
static int safe_name(const char *s) {
    size_t i, n = strlen(s);
    if (n == 0 || n > 64 || !is_alnum(s[0])) return 0;
    for (i = 1; i < n; i++)
        if (!is_alnum(s[i]) && s[i] != '.' && s[i] != '_' && s[i] != '-') return 0;
    return 1;
}

/* exact match of s[0..len) against a space-separated list */
static int in_list(const char *s, size_t len, const char *list, int icase) {
    const char *p = list;
    while (*p) {
        size_t n = strcspn(p, " ");
        if (n == len && (icase ? !strncasecmp(p, s, n) : !strncmp(p, s, n))) return 1;
        p += n;
        while (*p == ' ') p++;
    }
    return 0;
}

static void check_mbox_output(const char *buf, size_t len) {
    const char *p = buf, *end = buf + len, *nl;

    if (len < 5 || memcmp(buf, "From ", 5))
        FAIL("mbox message does not start with a From line");
    nl = memchr(p, '\n', len);
    if (!nl) FAIL("mbox From line is not terminated");
    for (p = nl + 1; p < end; p = nl + 1) {
        if (end - p >= 5 && !memcmp(p, "From ", 5))
            FAIL("mbox message contains an unescaped \"From \" line (forged message)");
        if (!(nl = memchr(p, '\n', end - p))) break;
    }
}

int __real_mail_serialize_mbox(struct mail *email, const char *account);
int __wrap_mail_serialize_mbox(struct mail *email, const char *account) {
    char *buf = NULL;
    size_t len = 0;
    FILE *fp;
    int r;

    if (check_names && !safe_name(account))
        FAIL("unsafe mailbox file name \"%s\"", account);
    if (check_lists && conf.accounts[0] != '*' &&
        !in_list(account, strlen(account), conf.accounts, 0))
        FAIL("delivered to account \"%s\", not in \"%s\"", account, conf.accounts);

    fp = open_memstream(&buf, &len);
    if (!fp) return -1;
    r = mail_mbox_write(email, fp);
    fclose(fp);
    if (check_mbox && r == 0) check_mbox_output(buf, len);
    free(buf);
    return r;
}

/* recipients are stored as "local@domain\0local@domain\0..." */
static void check_recipients(const struct mail *m) {
    int i;
    const char *addr, *at;

    if (!check_lists || conf.domains[0] == '*') return;
    for (i = 0; i < m->to_c; i += strlen(m->to_v + i) + 1) {
        addr = m->to_v + i;
        at = strrchr(addr, '@');
        if (!at || !in_list(at + 1, strlen(at + 1), conf.domains, 1))
            FAIL("accepted recipient \"%s\" outside domains \"%s\"", addr, conf.domains);
    }
}

static void deliver_pending(void) {
    struct mail *m;
    struct sockaddr_in *sin;

    while (read(pipefd[0], &m, sizeof(m)) == (ssize_t)sizeof(m)) {
        check_recipients(m);
        /* the socketpair's peer address is AF_UNIX; pretend it is TCP */
        memset(&m->extra.origin_ip, 0, sizeof(m->extra.origin_ip));
        sin = (struct sockaddr_in *)&m->extra.origin_ip;
        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        serworker_process(&sw, m);
    }
}

static void drain_replies(void) {
    char b[4096];
    while (read(peer, b, sizeof(b)) > 0) ;
}

static int readable(int fd) {
    int n = 0;
    if (ioctl(fd, FIONREAD, &n) < 0) return 0;
    return n;
}

static enum nw_result step(struct client *c, uint32_t events) {
    enum nw_result r = networker_process(&nw, c, events);
    drain_replies();
    deliver_pending();
    if (r == NW_EXIT && check_exit) FAIL("networker_process() made the worker thread exit");
    return r;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    const char *off = getenv("FUZZ_NO_CHECKS");
    (void)argc; (void)argv;

    if (off) {
        if (strstr(off, "names")) check_names = 0;
        if (strstr(off, "lists")) check_lists = 0;
        if (strstr(off, "mbox")) check_mbox = 0;
        if (strstr(off, "exit")) check_exit = 0;
    }

    conf.host = host;
    conf.domains = domains_list;
    conf.accounts = accounts_any;
    conf.network = conf.delivery = 1;
    conf.delivery_mode = DELIVER_MBOX;
    if (smtp_gendynamic(&conf)) abort();

    if (pipe2(pipefd, O_NONBLOCK | O_CLOEXEC) < 0) abort();
    nw.efd = -1;
    nw.pfd = pipefd[1];
    nw.sconf = &conf;
    sw.pfd = pipefd[0];
    sw.sconf = &conf;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const size_t chunks[8] = {0, 1, 2, 3, 7, 64, 1000, 4096};
    struct client *c;
    enum nw_result r;
    uint8_t flags = 0;
    size_t off = 0, n, chunk;
    ssize_t w;
    int sv[2];

    if (size >= 2 && data[0] == '!') {
        flags = data[1];
        data += 2;
        size -= 2;
    }
    conf.accounts = (flags & 1) ? accounts_list : accounts_any;
    conf.domains = (flags & 2) ? domains_any : domains_list;
    conf.ssl_enabled = (flags & 4) ? 1 : 0;
    chunk = chunks[(flags >> 3) & 7];
    mail_set_allowed(&conf);

    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) < 0) abort();
    peer = sv[1];

    c = calloc(1, sizeof(*c));
    if (!c) abort();
    c->cfd = sv[0];
    c->state = S_BRANDNEW;

    /* the greeting is sent once the socket is writable */
    r = step(c, EPOLLOUT);

    while (r == NW_KEEP && off < size) {
        n = chunk && chunk < size - off ? chunk : size - off;
        w = write(peer, data + off, n);
        if (w < 0 && errno != EAGAIN) break;
        if (w > 0) off += w;
        if (!readable(sv[0])) break;
        while (r == NW_KEEP && readable(sv[0]) > 0)
            r = step(c, EPOLLIN);
    }

    /* client hangs up */
    if (r == NW_KEEP) {
        shutdown(peer, SHUT_WR);
        step(c, EPOLLIN | EPOLLRDHUP);
    }

    networker_drop(c); /* closes sv[0] */
    close(peer);
    peer = -1;
    deliver_pending();
    return 0;
}
