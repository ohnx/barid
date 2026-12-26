/* this file deals with setting up mail information */

/* calloc(), free(), etc. */
#include <stdlib.h>
/* memcpy(), etc. */
#include <string.h>
/* getpeername() */
#include <sys/socket.h>
/* time(), etc. */
#include <time.h>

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

    /* Replace ' ' with '-' in mbox format */
    from_fix = strdup(email->from_v);
    for (i = 0; i < email->from_c; i++)
        if (from_fix[i] == ' ')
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
    FILE *fp;

    /* open the specified file */
    fp = fopen(account, "a");
    if (fp == NULL) return -1;

    if (mail_mbox_write(email, fp)) return -1;

    /* close file + clean up */
    if (fclose(fp) != 0) return -1;

    /* all good! */
    return 0;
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
