/*
 * pam_pinauth.so: prompt for PIN (or reuse authtok) and invoke the verifier helper.
 *
 * Module args:
 *   prompt=PIN:     conversation prompt
 *   debug           syslog debug
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <security/pam_modules.h>
#include <security/pam_ext.h>

#include <stdio.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>

#ifndef PINAUTH_HELPER
#define PINAUTH_HELPER "/usr/lib/pinauth/verify-helper"
#endif

#define MAX_PIN_BYTES 256

static void parse_args(int argc, const char **argv, const char **prompt, int *debug)
{
    *prompt = "PIN: ";
    *debug = 0;
    for (int i = 0; i < argc; i++) {
        if (strncmp(argv[i], "prompt=", 7) == 0) {
            *prompt = argv[i] + 7;
        } else if (strcmp(argv[i], "debug") == 0) {
            *debug = 1;
        }
    }
}

static int run_verify(pam_handle_t *pamh, const char *user, const char *pin,
                      int debug)
{
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        pam_syslog(pamh, LOG_ERR, "pinauth: pipe failed");
        return PAM_AUTHINFO_UNAVAIL;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        pam_syslog(pamh, LOG_ERR, "pinauth: fork failed");
        return PAM_AUTHINFO_UNAVAIL;
    }

    if (pid == 0) {
        /* child */
        close(pipefd[1]);
        if (dup2(pipefd[0], STDIN_FILENO) < 0)
            _exit(2);
        close(pipefd[0]);
        int nullfd = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (nullfd >= 0) {
            (void)dup2(nullfd, STDOUT_FILENO);
            (void)dup2(nullfd, STDERR_FILENO);
            close(nullfd);
        }
        /*
         * The PAM client controls its environment.  Never let test path
         * overrides, Python injection variables, or loader variables cross
         * this privileged authentication boundary.
         */
        clearenv();
        setenv("PAM_USER", user, 1);
        setenv("PATH", "/usr/bin:/bin", 1);
        setenv("LANG", "C.UTF-8", 1);
        execl(PINAUTH_HELPER, PINAUTH_HELPER, (char *)NULL);
        _exit(127);
    }

    /* parent */
    close(pipefd[0]);
    if (pin) {
        size_t n = strnlen(pin, MAX_PIN_BYTES + 1);
        if (n > MAX_PIN_BYTES) {
            close(pipefd[1]);
            (void)waitpid(pid, NULL, 0);
            return PAM_AUTH_ERR;
        }
        size_t sent = 0;
        while (sent < n) {
            ssize_t written = write(pipefd[1], pin + sent, n - sent);
            if (written <= 0)
                break;
            sent += (size_t)written;
        }
        if (sent == n)
            (void)write(pipefd[1], "\n", 1);
    }
    close(pipefd[1]);

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        pam_syslog(pamh, LOG_ERR, "pinauth: waitpid failed");
        return PAM_AUTHINFO_UNAVAIL;
    }

    int code = 1;
    if (WIFEXITED(status))
        code = WEXITSTATUS(status);

    if (debug)
        pam_syslog(pamh, LOG_DEBUG, "pinauth: verify exit=%d user=%s", code, user);

    if (code == 0)
        return PAM_SUCCESS;

    /* not enrolled / fail — let stack continue if sufficient */
    return PAM_AUTH_ERR;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags,
                                   int argc, const char **argv)
{
    (void)flags;
    const char *prompt_text = NULL;
    int debug_flag = 0;
    parse_args(argc, argv, &prompt_text, &debug_flag);

    const char *user = NULL;
    int r = pam_get_user(pamh, &user, NULL);
    if (r != PAM_SUCCESS || user == NULL || user[0] == '\0')
        return PAM_USER_UNKNOWN;

    /* Never allow root PIN via this module (verifier also enforces) */
    if (strcmp(user, "root") == 0)
        return PAM_AUTH_ERR;

    const char *authtok = NULL;
    r = pam_get_authtok(pamh, PAM_AUTHTOK, &authtok, prompt_text);
    if (r != PAM_SUCCESS)
        return r;
    if (authtok == NULL)
        return PAM_AUTH_ERR;

    return run_verify(pamh, user, authtok, debug_flag);
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags,
                              int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags,
                                int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
