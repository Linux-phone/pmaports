#!/bin/sh
# Remove the plaintext keyfile before switch_root. (The initramfs is discarded
# anyway, but don't leave it lying around a moment longer than needed.)
rm -f /km-root.key 2>/dev/null || true
