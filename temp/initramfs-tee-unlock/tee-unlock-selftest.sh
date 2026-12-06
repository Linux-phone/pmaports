#!/bin/sh
# Validate the keymaster bring-up sequence (for the initramfs TEE-unlock hook).
#
# Usage:  tee-unlock-selftest [BINDIR]
#   BINDIR = directory holding your compiled km-wrap / km-load-app /
#   km-configure(-test) binaries (defaults to the current dir + PATH). Example,
#   from your build tree:   sudo ./tee-unlock-selftest .
#
# Run it either:
#   A) on the booted system, after freeing the supplicant's receiver (this
#      script starts its own supplicant; /dev/teepriv0 takes only one):
#        sudo systemctl stop qseecom-supplicant
#        sudo tee-unlock-selftest
#        sudo systemctl start qseecom-supplicant
#   B) in the initramfs debug-shell (pmos.debug-shell), the real target.
#
# It brings up the stack the way the hook will and does a full wrap->unwrap
# round-trip. Changes NO persistent state (no provisioning, no LUKS write).

set -u
BINDIR="${1:-}"
[ -n "$BINDIR" ] && PATH="$BINDIR:$PATH"
PATH=".:$PWD:$PATH"; export PATH

# logs/temp dans un dossier writable (certains /tmp ne sont pas 1777)
LOGDIR="$(mktemp -d "${PWD}/.selftest.XXXXXX" 2>/dev/null || echo "$PWD")"

FW=/lib/firmware
DEV=/sys/bus/platform/devices/qcom_qseecom_tee
FWPARAM=/sys/module/firmware_class/parameters/path
WRAP=/usr/share/kmluks/kmluks.bin
WRAPTMP="$LOGDIR"/selftest.wrap

say()  { printf '\n== %s ==\n' "$*"; }
ok()   { printf '  OK: %s\n' "$*"; }
bad()  { printf '  FAIL: %s\n' "$*"; }
qlog() { for p in "$DEV/../qsee_log" /sys/kernel/debug/qcom_qseecom_tee/qsee_log; do
             [ -r "$p" ] && { cat "$p" 2>/dev/null | strings | tail -25; return; }; done; }

# resolve the configure tool (installed name vs the dev name)
KM_CFG=""; for c in km-configure km-configure-test; do command -v "$c" >/dev/null && { KM_CFG="$c"; break; }; done

say "0. environment"
[ -e /dev/tee0 ] && ok "/dev/tee0 present" || { bad "/dev/tee0 missing"; exit 1; }
for b in qseecom-supplicant km-load-app km-wrap; do
	command -v "$b" >/dev/null && ok "have $b ($(command -v $b))" || bad "missing $b (pass BINDIR as arg 1)"
done
[ -n "$KM_CFG" ] && ok "have configure tool ($KM_CFG)" || bad "missing km-configure / km-configure-test"
# TA images: only .mbn is required (load works with it; .mdt is optional)
for n in keymaster64; do
	[ -f "$FW/$n.mbn" ] && ok "have $FW/$n.mbn" || bad "missing $FW/$n.mbn"
done

say "1. firmware path"
mkdir -p /var/lib/qseecom
printf '%s' "$FW" > "$FWPARAM" 2>/dev/null && ok "set firmware_class path = $FW" || bad "could not set $FWPARAM"

say "2. qseecom-supplicant (listeners incl. time 11), no apps"
qseecom-supplicant /var/lib/qseecom "$FW" > "$LOGDIR"/supp.log 2>&1 &
SUPP=$!
i=0; while [ ! -e /dev/teepriv0 ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done
sleep 1
kill -0 "$SUPP" 2>/dev/null && ok "supplicant running (pid $SUPP)" || { bad "supplicant died"; cat "$LOGDIR"/supp.log; }

say "3. keymaster64 load (optional: tools self-load it on demand)"
if command -v km-load-app >/dev/null; then
	if km-load-app keymaster64 > "$LOGDIR"/km-load.log 2>&1 & KML=$!; sleep 1; kill -0 "$KML" 2>/dev/null; then
		ok "km-load-app holding keymaster64 resident (pid $KML)"
	else
		KML=""; ok "km-load-app did not hold it -- harmless, km-configure/km-wrap load keymaster themselves"
	fi
else
	KML=""; ok "no km-load-app -- not needed; the tools self-load keymaster"
fi

say "4. configure"
if "$KM_CFG" > "$LOGDIR"/cfg.log 2>&1; then ok "configured"; else bad "configure failed"; cat "$LOGDIR"/cfg.log; fi

say "5. full wrap -> unwrap round-trip"
rc=1
if km-wrap wrap "$WRAPTMP" > "$LOGDIR"/k_wrap.bin 2>"$LOGDIR"/w.err; then
	ok "wrap ok ($(wc -c < "$LOGDIR"/k_wrap.bin) bytes, wrapfile $(wc -c < "$WRAPTMP") bytes)"
	if km-wrap unwrap "$WRAPTMP" > "$LOGDIR"/k_unwrap.bin 2>"$LOGDIR"/uw.err; then
		if cmp -s "$LOGDIR"/k_wrap.bin "$LOGDIR"/k_unwrap.bin; then
			ok "unwrap matches wrap -> STACK WORKS IN THIS ENV"; rc=0
		else bad "unwrap != wrap"; fi
	else bad "unwrap failed: $(cat "$LOGDIR"/uw.err)"; fi
else
	bad "wrap failed: $(cat "$LOGDIR"/w.err)"
fi
[ $rc -ne 0 ] && { say "qsee_log tail"; qlog; }

say "cleanup"
kill $KML "$SUPP" 2>/dev/null
rm -f "$LOGDIR"/k_wrap.bin "$LOGDIR"/k_unwrap.bin "$WRAPTMP"
[ $rc -eq 0 ] && echo "RESULT: PASS — hook sequence validated." \
             || echo "RESULT: FAIL — see qsee_log above and the km-configure/km-wrap output."
exit $rc
