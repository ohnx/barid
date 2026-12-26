/* this file deals with setting up mail information */

/* calloc(), free(), etc. */
#include <stdlib.h>
/* __fpurge() */
#include <stdio_ext.h>
/* memcpy(), etc. */
#include <string.h>
/* getpeername() */
#include <sys/socket.h>
/* time(), etc. */
#include <time.h>
/* open(), fcntl() */
#include <fcntl.h>
/* flock() */
#include <sys/file.h>
/* fstat() */
#include <sys/stat.h>
/* pread(), ftruncate(), close() */
#include <unistd.h>
/* errno */
#include <errno.h>

/* struct mail, etc. */
#include "common.h"
/* MAIL_ERROR_OOM, etc. */
#include "mail.h"

/* write one message to fp in mbox format */
int mail_mbox_write(struct mail *email, FILE *fp) {
    const char *p = email->data_v, *end = p + email->data_c, *nl;
    char *from_fix;
    char timebuf[26];
    int i = 0, crlf = 1;
    size_t n;
    time_t timep;

    /* get time as string */
    time(&timep);
    ctime_r(&timep, timebuf);

    /* Replace ' ' with '-' in mbox format. and '"' and '\': unless they come in
     * the right pairs, mail readers don't see this line as the start of a
     * mail, and show the mail as part of the one before it */
    from_fix = strdup(email->from_v);
    if (from_fix == NULL) return -1;
    for (i = 0; from_fix[i]; i++)
        if (strchr(" \"\\", from_fix[i]))
            from_fix[i] = '-';

    /* get time (timebuf has \n already) */
    fprintf(fp, "From %s %s", from_fix, timebuf);
    free(from_fix);

    /* print out data, one line at a time */
    for (; p < end && !ferror(fp); p = nl + 1) {
        nl = memchr(p, '\n', end - p); /* (there always is one) */
        n = nl - p;

        /* drop the '.' that SMTP adds to lines that start with one */
        if (crlf && *p == '.') { p++; n--; }

        /* CRLF becomes LF */
        crlf = n && nl[-1] == '\r';
        if (crlf) n--;

        /*
         * mbox needs a '>' in front of every line that starts with "From ".
         * a line here is not just the SMTP line: a bare LF inside it is a line
         * break in the mbox too, so check after each of those as well (or a
         * sender could start a forged message in the middle of their own).
         */
        if (n >= 5 && !memcmp(p, "From ", 5)) fputc('>', fp);
        fwrite(p, 1, n, fp);
        fputc('\n', fp);
    }

    /* all good (if none of the above failed)! */
    fputc('\n', fp);
    return ferror(fp) ? -1 : 0;
}

int mail_serialize_mbox(struct mail *email, const char *account) {
    struct flock fl;
    struct stat st;
    char magic[5];
    FILE *fp;
    int fd, ret;

    /*
     * open (or create, readable only by us) the mailbox. never follow a
     * symlink, and don't block if someone has put a fifo here.
     */
    fd = open(account, O_RDWR | O_APPEND | O_CREAT | O_NOFOLLOW | O_NOCTTY |
                       O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return -1;

    /*
     * one delivery at a time: flock() keeps our own delivery threads apart,
     * fcntl() keeps out mail readers that lock that way (mutt, dovecot...).
     * without this, two deliveries to the same mailbox could interleave and
     * produce a forged "From " line.
     */
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    while (flock(fd, LOCK_EX) < 0)
        if (errno != EINTR) goto fail;
    while (fcntl(fd, F_SETLKW, &fl) < 0)
        if (errno != EINTR) goto fail;

    /*
     * only ever append to a regular file with no other names, that is either
     * empty or already an mbox, so a mailbox name can't be used to scribble
     * on the config, the binary, keys, etc. in the same directory.
     */
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1)
        goto fail;
    if (st.st_size > 0 && (pread(fd, magic, sizeof(magic), 0) != (ssize_t)sizeof(magic) ||
                           memcmp(magic, "From ", sizeof(magic))))
        goto fail;

    /* if barid was ever stopped halfway through a mail, end that line */
    if (st.st_size > 0 && pread(fd, magic, 1, st.st_size - 1) == 1 && *magic != '\n' &&
        write(fd, "\n", 1) != 1)
        goto fail;

    fp = fdopen(fd, "a");
    if (fp == NULL) goto fail;

    ret = mail_mbox_write(email, fp) || fflush(fp) ? -1 : 0;
    if (ret) {
        /* don't leave half a message behind (e.g. disk full), nor in the
         * buffer, or closing the file would try to write that */
        __fpurge(fp);
        if (ftruncate(fd, st.st_size) < 0) { /* nothing more we can do */ }
    }

    /* closing also releases the locks */
    if (fclose(fp) != 0) ret = -1;

    return ret;

fail:
    close(fd);
    return -1;
}

int mkdirp(const char *dir) {
    (void)dir;
    return 0;
}

int mail_serialize_maildir(struct mail *email, const char *account) {
    (void)email;
    (void)account;
    /* create directories */

    /* come up with unique file name */

    /* write to the file */



    return 0;
}
