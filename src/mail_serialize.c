/* this file deals with setting up mail information */

/* calloc(), free(), etc. */
#include <stdlib.h>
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
    char *from_fix;
    char timebuf[26];
    int i = 0;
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
    if (fprintf(fp, "From %s %s", from_fix, timebuf) < 0) goto error;

    /* print out data */
    if (fprintf(fp, "%s\n", email->data_v) < 0) goto error;

    /* all good! */
    free(from_fix);
    return 0;

error:
    free(from_fix);
    return -1;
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

    /* unbuffered, so a failed write can be cleanly undone below */
    fp = fdopen(fd, "a");
    if (fp == NULL) goto fail;
    setvbuf(fp, NULL, _IONBF, 0);

    ret = mail_mbox_write(email, fp);
    if (ret) {
        /* don't leave half a message behind (e.g. disk full) */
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
