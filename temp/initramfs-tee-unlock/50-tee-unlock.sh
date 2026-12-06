#!/bin/sh
# postmarketOS initramfs hook: pre-unlock the LUKS root with a key that only
# this device's TEE (keymaster64) can produce. Runs from /hooks, i.e. BEFORE
# unlock_root_partition (see init_2nd.sh). It writes the unwrapped key to the
# path named by the kernel cmdline `cryptkey=`; unlock_root_partition then does
#   cryptsetup luksOpen "$PMOS_ROOT" root --key-file="$cryptkey"
#
# FAIL-SAFE: on ANY problem we leave no keyfile, so init falls through to the
# interactive prompt (fde-unlock). This hook can never lock you out -- AS LONG
# AS you keep a passphrase keyslot on the LUKS volume. Keep one.
#
# run_hooks runs us as `sh 50-tee-unlock.sh` (a subprocess), so we cannot export
# vars to init; we communicate only through the keyfile. Backgrounded daemons
# reparent to init and keep running after we exit -- that's fine.

LOG() { echo "tee-unlock: $*" > /dev/kmsg; }

WRAP=/usr/share/kmluks/kmluks.bin   # wrapped key, baked into the initramfs (not secret: opaque TEE blob)
KEYOUT=/km-root.key                 # MUST match cryptkey= on the kernel cmdline
FW=/lib/firmware
QSEE_STATE=/var/lib/qseecom

# The qseecom TEE driver is a module; load it (bundled via 50-tee-unlock.modules)
# and wait for the device node, which appears a moment after probe.
[ -e /dev/tee0 ] || modprobe qseecomtee 2>/dev/kmsg
i=0; while [ ! -e /dev/tee0 ] && [ "$i" -lt 30 ]; do sleep 0.1; i=$((i+1)); done

[ -e /dev/tee0 ] || { LOG "no /dev/tee0 (qseecomtee module missing from initramfs?)"; exit 0; }
[ -f "$WRAP" ]   || { LOG "no wrapfile at $WRAP"; exit 0; }
command -v km-wrap >/dev/null || { LOG "km-wrap missing"; exit 0; }

mkdir -p "$QSEE_STATE"

# --- Bring up the keymaster stack --------------------------------------------
# Validate this exact sequence in the debug-shell first (tee-unlock-selftest).
# keymaster64 is loaded on demand by km-configure / km-wrap themselves (standard
# QSEECOM load_app); no extra TEE service load is needed for symmetric AES
# wrap/unwrap, so this hook does not depend on kernel patch 0008 (load_service).
printf '%s' "$FW" > /sys/module/firmware_class/parameters/path 2>/dev/null

# listeners only (incl. the time listener 11, built into our supplicant)
qseecom-supplicant "$QSEE_STATE" "$FW" > /dev/kmsg 2>&1 &
i=0; while [ ! -e /dev/teepriv0 ] && [ "$i" -lt 30 ]; do sleep 0.1; i=$((i+1)); done
sleep 1

# keymaster needs CONFIGURE (os version / patchlevel) once per boot.
if command -v km-configure >/dev/null; then
	km-configure > /dev/kmsg 2>&1 || { LOG "configure failed"; exit 0; }
else
	LOG "km-configure missing"; exit 0
fi

# --- Unwrap the key. Only publish the keyfile on success. --------------------
if km-wrap unwrap "$WRAP" > "$KEYOUT.tmp" 2> /dev/kmsg; then
	# a real key is 32 bytes; refuse an empty/short result
	sz=$(wc -c < "$KEYOUT.tmp" 2>/dev/null || echo 0)
	if [ "$sz" -ge 16 ]; then
		mv "$KEYOUT.tmp" "$KEYOUT"
		LOG "key unwrapped ($sz bytes) -> $KEYOUT"
	else
		LOG "unwrap produced $sz bytes, ignoring"
		rm -f "$KEYOUT.tmp"
	fi
else
	LOG "unwrap failed; falling back to passphrase prompt"
	rm -f "$KEYOUT.tmp"
fi
exit 0
