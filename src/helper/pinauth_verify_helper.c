/*
 * Privileged launcher for the pinauth Python verifier.
 *
 * Plasma's screen locker invokes PAM as the logged-in user, so a normal PAM
 * child cannot read root-only PIN hashes or lockout state. This small setuid
 * program supplies that narrow privilege boundary while executing only a
 * fixed, root-owned verifier with a clean environment.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PINAUTH_VERIFY
#define PINAUTH_VERIFY "/usr/lib/pinauth/verify"
#endif

#ifndef PINAUTH_PYTHON
#define PINAUTH_PYTHON "/usr/bin/python3"
#endif

#define MAX_USER_BYTES 255

static void close_extra_fds(void)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0)
        return;
    if (errno != ENOSYS && errno != EINVAL)
        return;
#endif

    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 1048576)
        max_fd = 65536;
    for (int fd = 3; fd < max_fd; fd++)
        close(fd);
}

static int copy_target_user(char out[MAX_USER_BYTES + 1])
{
    const char *value = getenv("PAM_USER");
    if (value == NULL)
        return -1;

    size_t length = strnlen(value, MAX_USER_BYTES + 1);
    if (length == 0 || length > MAX_USER_BYTES ||
        strcmp(value, ".") == 0 || strcmp(value, "..") == 0 ||
        strchr(value, '/') != NULL)
        return -1;

    memcpy(out, value, length);
    out[length] = '\0';

    return 0;
}

static int validate_target_user(const char *user, uid_t caller_uid)
{
    struct passwd *account = getpwnam(user);
    if (account == NULL || strcmp(account->pw_name, user) != 0 ||
        account->pw_uid == 0)
        return -1;

    /* A user-run locker may authenticate only its own account. */
    if (caller_uid != 0 && caller_uid != account->pw_uid)
        return -1;

    return 0;
}

static int verify_program_is_safe(void)
{
    struct stat info;
    if (lstat(PINAUTH_VERIFY, &info) != 0 || !S_ISREG(info.st_mode) ||
        S_ISLNK(info.st_mode) || (info.st_mode & 0022) != 0)
        return -1;
#ifndef PINAUTH_TESTING
    if (info.st_uid != 0)
        return -1;
#endif
    return 0;
}

int main(void)
{
    uid_t caller_uid = getuid();
#ifndef PINAUTH_TESTING
    if (geteuid() != 0)
        return 126;
#endif

    char user[MAX_USER_BYTES + 1];
    if (copy_target_user(user) != 0)
        return 126;

    if (clearenv() != 0)
        return 126;
    if (validate_target_user(user, caller_uid) != 0 ||
        verify_program_is_safe() != 0)
        return 126;
    if (setenv("PAM_USER", user, 1) != 0 ||
        setenv("PATH", "/usr/bin:/bin", 1) != 0 ||
        setenv("LANG", "C.UTF-8", 1) != 0 ||
        setenv("PINAUTH_PRIVILEGED_HELPER", "1", 1) != 0)
        return 126;

#ifndef PINAUTH_TESTING
    if (setgroups(0, NULL) != 0 ||
        setresgid(0, 0, 0) != 0 ||
        setresuid(0, 0, 0) != 0)
        return 126;
#endif

    umask(0077);
    if (chdir("/") != 0)
        return 126;
    close_extra_fds();

    execl(PINAUTH_PYTHON, "python3", "-I", "-s", PINAUTH_VERIFY,
          (char *)NULL);
    return 127;
}
