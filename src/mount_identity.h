#ifndef CRED_FUSE_MOUNT_IDENTITY_H
#define CRED_FUSE_MOUNT_IDENTITY_H

/*
 * Identity of a currently mounted filesystem, recorded as the mount's
 * (major, minor) device pair from /proc/self/mountinfo.
 *
 * Used by the supervisor to avoid unmounting a path that has since been
 * detached or replaced by a newer mount (for example after a lazy unmount
 * while an old FUSE instance is still pinned by a consumer bind mount).
 */
struct mount_identity {
    unsigned int major;
    unsigned int minor;
    int valid;
};

/*
 * Record the device backing the mount at mountpoint.
 * Returns 0 on success, -1 if mountpoint is not currently a mount or
 * /proc/self/mountinfo cannot be parsed.
 */
int mount_identity_capture(const char *mountpoint, struct mount_identity *id);

/*
 * Returns 1 if mountpoint still resolves to the same mount recorded in id.
 * If id is not valid, returns 1 to preserve the legacy unmount behaviour.
 */
int mount_identity_matches(const char *mountpoint, const struct mount_identity *id);

#endif /* CRED_FUSE_MOUNT_IDENTITY_H */
