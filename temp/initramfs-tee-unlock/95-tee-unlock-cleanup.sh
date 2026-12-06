#!/bin/sh
# Remove the plaintext keyfile before switch_root. (The initramfs is discarded
# anyway, but don't leave it lying around a moment longer than needed.)
rm -f /km-root.key 2>/dev/null || true
# pmOS init only kills udevd/syslogd/unudhcpd before switch_root: stop our
# supplicant too, or it keeps /dev/teepriv0 (one receiver only) and serves the
# TEE's storage from the initramfs, blocking the system's qseecom-supplicant.
killall qseecom-supplicant 2>/dev/null || true
