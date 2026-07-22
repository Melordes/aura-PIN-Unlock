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
#include <dirent.h>
#include <grp.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PINAUTH_VERIFY
#define PINAUTH_VERIFY "/usr/lib/pinauth/verify"
#endif

#ifndef PINAUTH_PYTHON
#define PINAUTH_PYTHON "/usr/bin/python3"
#endif

#ifndef PINAUTH_PACKAGE_INIT
#define PINAUTH_PACKAGE_INIT "/usr/lib/pinauth/pinauth/__init__.py"
#endif

#ifndef PINAUTH_PACKAGE_COMMON
#define PINAUTH_PACKAGE_COMMON "/usr/lib/pinauth/pinauth/common.py"
#endif

#define MAX_USER_BYTES 255
#define VERIFIER_FD 3

static void close_extra_fds(void)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, VERIFIER_FD + 1U, ~0U, 0U) == 0)
        return;
#endif

    DIR *fd_dir = opendir("/proc/self/fd");
    if (fd_dir != NULL) {
        int scan_fd = dirfd(fd_dir);
        struct dirent *entry;
        while ((entry = readdir(fd_dir)) != NULL) {
            char *end = NULL;
            errno = 0;
            long fd = strtol(entry->d_name, &end, 10);
            if (errno == 0 && end != entry->d_name && *end == '\0' &&
                fd > VERIFIER_FD && fd != scan_fd && fd <= INT_MAX)
                close((int)fd);
        }
        closedir(fd_dir);
        return;
    }

    struct rlimit limit;
    rlim_t max_fd = 65536;
    if (getrlimit(RLIMIT_NOFILE, &limit) == 0)
        max_fd = limit.rlim_max;
    if (max_fd == RLIM_INFINITY || max_fd > INT_MAX)
        max_fd = INT_MAX;
    for (int fd = VERIFIER_FD + 1; (rlim_t)fd < max_fd; fd++)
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

static int safe_file_info(const struct stat *info)
{
    if (!S_ISREG(info->st_mode) || (info->st_mode & 0022) != 0)
        return -1;
#ifndef PINAUTH_TESTING
    if (info->st_uid != 0)
        return -1;
#endif
    return 0;
}

static int open_root_owned_file(const char *path)
{
#ifdef PINAUTH_TESTING
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    struct stat info;
    if (fstat(fd, &info) != 0 || safe_file_info(&info) != 0) {
        close(fd);
        return -1;
    }
    return fd;
#else
    if (path == NULL || path[0] != '/' || strlen(path) >= PATH_MAX)
        return -1;

    char copy[PATH_MAX];
    memcpy(copy, path + 1, strlen(path));
    copy[strlen(path) - 1] = '\0';

    int parent = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (parent < 0)
        return -1;

    struct stat info;
    if (fstat(parent, &info) != 0 || !S_ISDIR(info.st_mode) ||
        info.st_uid != 0 || (info.st_mode & 0022) != 0) {
        close(parent);
        return -1;
    }

    char *save = NULL;
    char *part = strtok_r(copy, "/", &save);
    while (part != NULL) {
        char *next = strtok_r(NULL, "/", &save);
        if (next == NULL) {
            int fd = openat(parent, part, O_RDONLY | O_NOFOLLOW);
            close(parent);
            if (fd < 0)
                return -1;
            if (fstat(fd, &info) != 0 || safe_file_info(&info) != 0) {
                close(fd);
                return -1;
            }
            return fd;
        }

        int child = openat(parent, part,
                           O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(parent);
        if (child < 0)
            return -1;
        if (fstat(child, &info) != 0 || !S_ISDIR(info.st_mode) ||
            info.st_uid != 0 || (info.st_mode & 0022) != 0) {
            close(child);
            return -1;
        }
        parent = child;
        part = next;
    }

    close(parent);
    return -1;
#endif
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
    if (validate_target_user(user, caller_uid) != 0)
        return 126;

    int verifier_fd = open_root_owned_file(PINAUTH_VERIFY);
    int init_fd = open_root_owned_file(PINAUTH_PACKAGE_INIT);
    int common_fd = open_root_owned_file(PINAUTH_PACKAGE_COMMON);
    if (verifier_fd < 0 || init_fd < 0 || common_fd < 0) {
        if (verifier_fd >= 0)
            close(verifier_fd);
        if (init_fd >= 0)
            close(init_fd);
        if (common_fd >= 0)
            close(common_fd);
        return 126;
    }
    close(init_fd);
    close(common_fd);

    if (verifier_fd != VERIFIER_FD) {
        if (dup2(verifier_fd, VERIFIER_FD) < 0) {
            close(verifier_fd);
            return 126;
        }
        close(verifier_fd);
    }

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

    execl(PINAUTH_PYTHON, "python3", "-I", "-s", "/proc/self/fd/3",
          (char *)NULL);
    return 127;
}
