#define _GNU_SOURCE

#include "mount_identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/*
 * /proc/self/mountinfo escapes whitespace and backslashes in the mountpoint
 * field as octal sequences (e.g. "\040" for a space). Decode them so the
 * result can be compared against the canonical mountpoint path.
 */
static int unescape_mountinfo_path(const char *src, char *dst, size_t dst_size) {
    size_t out = 0;

    for (size_t i = 0; src[i] != '\0';) {
        unsigned char c = (unsigned char)src[i];

        if (c == '\\' && src[i + 1] >= '0' && src[i + 1] <= '7') {
            unsigned int value = 0;
            size_t digits = 0;

            while (digits < 3 &&
                   src[i + 1 + digits] >= '0' && src[i + 1 + digits] <= '7') {
                value = value * 8 + (unsigned int)(src[i + 1 + digits] - '0');
                digits++;
            }

            c = (unsigned char)value;
            i += 1 + digits;
        } else {
            i++;
        }

        if (out + 1 >= dst_size) {
            return -1;
        }
        dst[out++] = (char)c;
    }

    dst[out] = '\0';
    return 0;
}

static int lookup_mount_device(const char *mountpoint,
                               unsigned int *major, unsigned int *minor) {
    FILE *f;
    char *line = NULL;
    size_t line_size = 0;
    int found = -1;

    f = fopen("/proc/self/mountinfo", "r");
    if (!f) {
        return -1;
    }

    while (getline(&line, &line_size, f) >= 0) {
        char *save = NULL;
        char *id = strtok_r(line, " ", &save);
        char *parent = strtok_r(NULL, " ", &save);
        char *dev = strtok_r(NULL, " ", &save);
        char *root = strtok_r(NULL, " ", &save);
        char *mp = strtok_r(NULL, " ", &save);
        char decoded[PATH_MAX];
        unsigned int maj, min;

        (void)id;
        (void)parent;
        (void)root;

        if (!dev || !mp) {
            continue;
        }

        if (unescape_mountinfo_path(mp, decoded, sizeof(decoded)) != 0) {
            continue;
        }

        if (strcmp(decoded, mountpoint) != 0) {
            continue;
        }

        if (sscanf(dev, "%u:%u", &maj, &min) == 2) {
            *major = maj;
            *minor = min;
            found = 0;
            break;
        }
    }

    free(line);
    fclose(f);
    return found;
}

int mount_identity_capture(const char *mountpoint, struct mount_identity *id) {
    unsigned int major, minor;

    if (!mountpoint || !id) {
        return -1;
    }

    id->valid = 0;

    if (lookup_mount_device(mountpoint, &major, &minor) != 0) {
        return -1;
    }

    id->major = major;
    id->minor = minor;
    id->valid = 1;
    return 0;
}

int mount_identity_matches(const char *mountpoint,
                           const struct mount_identity *id) {
    unsigned int major, minor;

    if (!mountpoint) {
        return 0;
    }

    if (!id || !id->valid) {
        /* Identity was not captured; preserve legacy unmount behaviour. */
        return 1;
    }

    if (lookup_mount_device(mountpoint, &major, &minor) != 0) {
        return 0;
    }

    return major == id->major && minor == id->minor;
}
