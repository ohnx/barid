/* this file deals with setting up mail information */

/* calloc(), free(), etc. */
#include <stdlib.h>
/* memcpy(), etc. */
#include <string.h>
/* strncasecmp() */
#include <strings.h>
/* getpeername() */
#include <sys/socket.h>
/* time(), etc. */
#include <time.h>

/* struct mail, etc. */
#include "common.h"
/* MAIL_ERROR_OOM, etc. */
#include "mail.h"

char *allowed_hosts;
char *allowed_accounts;

void mail_set_allowed(struct barid_conf *conf) {
    allowed_hosts = conf->domains;
    allowed_accounts = conf->accounts;
}

struct mail *mail_new(const char *froms) {
    struct mail *email;
    int i;

    email = calloc(1, sizeof(struct mail));
    if (email == NULL) return NULL;

    /* initial allocations for expandable buffers */
    email->extra.to_total_len = 128;
    email->to_v = calloc(email->extra.to_total_len, 1);
    if (email->to_v == NULL) {
        free(email);
        return NULL;
    }

    email->extra.data_total_len = 256;
    email->data_v = calloc(email->extra.data_total_len, 1);
    if (email->data_v == NULL) {
        free(email->to_v);
        free(email);
        return NULL;
    }

    /* from server */
    if (froms) {
        i = strlen(froms);
        email->froms_c = i + 1;
        email->froms_v = malloc(i + 1);
        if (email->froms_v == NULL) {
            free(email->to_v);
            free(email->data_v);
            free(email);
            return NULL;
        }

        memcpy(email->froms_v, froms, email->froms_c);
    }

    return email;
}

int mail_reset(struct mail *email) {
    /* clear from */
    free(email->from_v);
    email->from_v = NULL;
    email->from_c = 0;
    /* clear to */
    email->to_v[0] = '\0';
    email->to_c = 0;
    email->to_n = 0;
    /* clear data */
    email->data_v[0] = '\0';
    email->data_c = 0;
    return 0;
}

int mail_setattr(struct mail *email, enum mail_attr attr, const char *data) {
    int data_len, i, t;
    const char *at;
    data_len = data ? strlen(data) : 0;
    t = 0;

    switch(attr) {
    case FROMS:
        /* ensure there is a server (if not, return error) */
        if (data_len == 0) return MAIL_ERROR_PARSE;
        for (i = 0; i < data_len; i++)
            if ((unsigned char)data[i] < 0x20 || data[i] == 0x7f) return MAIL_ERROR_PARSE;

        /* copy the data */
        if (email->froms_v) {
            free(email->froms_v);
        }
        email->froms_c = data_len + 1;
        email->froms_v = malloc(email->froms_c);

        /* successful allocation check */
        if (email->froms_v == NULL) return MAIL_ERROR_OOM;

        /* copy the data */
        memcpy(email->froms_v, data, email->froms_c);

        /* no error */
        return MAIL_ERROR_NONE;
    case FROM:
        /* ensure brackets around email (if not, return error) */
        if (!data || data_len < 2 || !(*data == '<' && data[data_len-1] == '>')) return MAIL_ERROR_PARSE;

        /* ensure at least one @ symbol present */
        at = NULL;
        for (i = 0; i < data_len; i++) {
            if (data[i] == '@') { t++; at = data + i; }
            /* No newlines or other control characters: the address goes
             * into the mbox "From " line and the logs */
            if ((unsigned char)data[i] < 0x20 || data[i] == 0x7f) return MAIL_ERROR_INVALIDEMAIL;
        }
        if (t < 1) return MAIL_ERROR_PARSE;

        /* and a domain after the last one, for SPF */
        if (at == data + data_len - 2) return MAIL_ERROR_PARSE;

        /* for a FROM email, that's all the checking we will do. */
        free(email->from_v);
        email->from_c = data_len - 1; /* subtract the '<' and '>', but add '\0' */
        email->from_v = malloc(email->from_c);

        /* successful allocation check */
        if (email->from_v == NULL) return MAIL_ERROR_OOM;

        /* copy the data, omitting the start '<' and end '\0' */
        memcpy(email->from_v, data + 1, email->from_c);

        /* replace end '>' with '\0' */
        email->from_v[email->from_c - 1] = 0;

        /* no error */
        return MAIL_ERROR_NONE;
    case SSL_USED:
        (email->extra).using_ssl = 1;

        return MAIL_ERROR_NONE;
    case REMOTE_ADDR:
        if (!data) return MAIL_ERROR_PROGRAM;
        /* getpeername() fetches the peer's ip address */
        t = sizeof(email->extra.origin_ip);
        if (getpeername(*((int *)(data)), (struct sockaddr *)&(email->extra.origin_ip), (unsigned int *)&t) < 0)
            return MAIL_ERROR_MISC;
        else
            return MAIL_ERROR_NONE;
    default:
        /* should be calling mail_addattr() */
        return MAIL_ERROR_PROGRAM;
    }
}

/* is s[0..len) exactly one of the space-separated words in list? */
static int mail_inlist(const char *s, size_t len, const char *list, int icase) {
    const char *p = list;
    size_t n;

    while (*p) {
        n = strcspn(p, " \t");
        if (n && n == len && !(icase ? strncasecmp(p, s, n) : strncmp(p, s, n)))
            return 1;
        p += n;
        p += strspn(p, " \t");
    }

    return 0;
}

static int mail_isalnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/*
 * work out the mailbox for a local part: drop a "(comment)" at either end and
 * anything after a '+', then make sure what is left is safe to use as a file
 * name in the delivery directory: 1-64 of [A-Za-z0-9._-], starting with a
 * letter or digit (so no "..", no dotfiles, no '/').
 */
static int mail_mailbox_n(const char *local, size_t len, char *out, size_t outsz) {
    const char *end = local + len, *p;
    size_t i, n;

    /* leading comment */
    if (local < end && *local == '(' && (p = memchr(local, ')', len)) != NULL)
        local = p + 1;

    /* trailing comment */
    if (local < end && end[-1] == ')' && (p = memchr(local, '(', end - local)) != NULL)
        end = p;

    /* +detail */
    if ((p = memchr(local, '+', end - local)) != NULL)
        end = p;

    n = end - local;
    if (n == 0 || n > MAIL_MAILBOX_MAX || n >= outsz || !mail_isalnum(*local))
        return -1;
    for (i = 1; i < n; i++)
        if (!mail_isalnum(local[i]) && local[i] != '.' && local[i] != '_' && local[i] != '-')
            return -1;

    memcpy(out, local, n);
    out[n] = '\0';
    return 0;
}

int mail_mailbox(const char *addr, char *out, size_t outsz) {
    const char *at = strrchr(addr, '@');
    if (!at) return -1;
    return mail_mailbox_n(addr, at - addr, out, outsz);
}

int mail_addattr(struct mail *email, enum mail_attr attr, const char *data) {
    size_t len, i;
    const char *addr, *at;
    char mailbox[MAIL_MAILBOX_MAX + 1], other[MAIL_MAILBOX_MAX + 1];

    if (attr != TO) {
        /* should be calling mail_setattr() */
        return MAIL_ERROR_PROGRAM;
    }

    /* ensure brackets around email (if not, return error) */
    len = strlen(data);
    if (len < 2 || data[0] != '<' || data[len - 1] != '>') return MAIL_ERROR_PARSE;
    addr = data + 1;
    len -= 2;

    /* no control characters: addresses end up in logs and file names */
    at = NULL;
    for (i = 0; i < len; i++) {
        if ((unsigned char)addr[i] < 0x20 || addr[i] == 0x7f) return MAIL_ERROR_PARSE;
        if (addr[i] == '@') at = addr + i;
    }

    /* local@domain, both non-empty (split at the last '@') */
    if (at == NULL || at == addr || at == addr + len - 1) return MAIL_ERROR_PARSE;

    /* ensure valid domain (*allowed_hosts = '*' = wildcard); domains are
     * case-insensitive */
    if (*allowed_hosts != '*' &&
        !mail_inlist(at + 1, addr + len - (at + 1), allowed_hosts, 1)) {
        return MAIL_ERROR_USRNOTLOCAL;
    }

    /* the local part must map to a mailbox we can safely deliver to */
    if (mail_mailbox_n(addr, at - addr, mailbox, sizeof(mailbox)))
        return MAIL_ERROR_USRNOTLOCAL;

    /* ensure valid account (*allowed_accounts = '*' = wildcard) */
    if (*allowed_accounts != '*' &&
        !mail_inlist(mailbox, strlen(mailbox), allowed_accounts, 0)) {
        return MAIL_ERROR_USRNOTLOCAL;
    }

    /* each mailbox gets one copy, however many ways it is addressed */
    for (i = 0; i < (size_t)email->to_c; i += strlen(email->to_v + i) + 1) {
        if (!mail_mailbox(email->to_v + i, other, sizeof(other)) && !strcmp(mailbox, other))
            return MAIL_ERROR_NONE;
    }
    if (email->to_n >= MAIL_MAX_RCPT) return MAIL_ERROR_RCPTMAX;

    /* check there's enough room for this address */
    while ((size_t)((email->extra).to_total_len) < (size_t)email->to_c + len + 1) {
        void *x;
        int new_len = (email->extra).to_total_len * 2;

        /* ensure max bounds for memory allocation */
        if (new_len > MAIL_MAX_TO_C)
            return MAIL_ERROR_RCPTMAX;

        /* reallocation + error checking; only record the new size once
         * the buffer really is that big */
        x = realloc(email->to_v, new_len);
        if (!x) return MAIL_ERROR_OOM;
        email->to_v = (char *)x;
        (email->extra).to_total_len = new_len;
    }

    /* store "local@domain\0" */
    memcpy(email->to_v + email->to_c, addr, len);
    email->to_v[email->to_c + len] = '\0';
    email->to_c += len + 1;
    email->to_n++;

    /* no error */
    return MAIL_ERROR_NONE;
}

int mail_appenddata(struct mail *email, const char *data) {
    const char *p, *nl, *end;
    char *out;
    int data_len, extra;

    /* Replace .. with single . (specs in SMTP) */
    if (*data == '.') data++;

    /* get data length */
    data_len = strlen(data) + 1;
    end = data + data_len - 1;

    /*
     * mbox needs a '>' in front of every line that starts with "From ".
     * a line here is not just the SMTP line: a bare LF inside it is a line
     * break in the mbox too, so check after each of those as well (or a
     * sender could start a forged message in the middle of their own).
     */
    extra = 0;
    for (p = data; p; p = (nl = memchr(p, '\n', end - p)) ? nl + 1 : NULL)
        if (end - p >= 5 && !memcmp(p, "From ", 5)) extra++;
    data_len += extra;

    /* check there's enough room for this line of data (if not, realloc) */
    while (((email->extra).data_total_len) < (email->data_c + data_len)) {
        void *x;
        /* reallocate memory */
        (email->extra).data_total_len *= 2;

        /* ensure max bounds for memory allocation */
        if (((email->extra).data_total_len) > MAIL_MAX_DATA_C) {
            /* restore the old amount of memory available */
            (email->extra).data_total_len /= 2;
            return MAIL_ERROR_DATAMAX;
        }

        /* reallocation + error checking */
        x = realloc(email->data_v, (email->extra).data_total_len);
        if (!x) {
            /* restore the old amount of memory available */
            (email->extra).data_total_len /= 2;
            return MAIL_ERROR_OOM;
        }
        email->data_v = (char *)x;
    }

    /* copy data over, adding the '>'s */
    out = email->data_v + email->data_c;
    for (p = data; p < end; p = nl) {
        if (end - p >= 5 && !memcmp(p, "From ", 5)) *(out++) = '>';
        nl = memchr(p, '\n', end - p);
        nl = nl ? nl + 1 : end;
        memcpy(out, p, nl - p);
        out += nl - p;
    }
    *out = '\0';

    /* update bytes used */
    email->data_c += data_len - 1; /* we want the next copy to overwrite NULL */

    /* no error */
    return MAIL_ERROR_NONE;
}


void mail_destroy(struct mail *email) {
    free(email->froms_v);
    free(email->from_v);
    free(email->to_v);
    free(email->data_v);
    free(email);
}
