# initramfs-tee-unlock

Unlock the LUKS root at boot with a key that **only this device's TEE can
produce** (keymaster64, via `km-wrap`). No passphrase typed at boot; the raw key
never touches persistent storage.

## How it plugs into the pmOS initramfs

`init_2nd.sh` runs, in order: `run_hooks /hooks` → `run_hooks /hooks-extra` →
**`unlock_root_partition`** → `run_hooks /hooks-cleanup` → `switch_root`.

`unlock_root_partition()` (init_functions_2nd.sh):

```sh
if cryptsetup isLuks "$PMOS_ROOT"; then
    [ -f "$cryptkey" ] && cryptsetup luksOpen "$PMOS_ROOT" root --key-file="$cryptkey"
    until cryptsetup status root | grep -qwi active; do
        fde-unlock "$PMOS_ROOT" "$tried"   # interactive prompt = fallback
    done
```

So our `/hooks/50-tee-unlock.sh` (runs *before* this) brings up the keymaster
stack, unwraps the key, and writes it to the file named by the kernel cmdline
`cryptkey=`. `unlock_root_partition` then opens root with it.

### Fail-safe

If the hook fails for any reason (TEE not up, wrong key, missing blob), it
writes **no** keyfile. `[ -f "$cryptkey" ]` is then false and init falls through
to `fde-unlock` (the normal passphrase prompt). `run_hooks` ignores hook exit
codes, so a failing hook never stops boot.

**This is only fail-safe if you keep a passphrase keyslot on the LUKS volume.
Keep one.** (`cryptsetup luksAddKey` leaves the existing passphrase slot in
place; don't remove it.)

## Pieces that must be in place

1. **Kernel cmdline**: add `cryptkey=/km-root.key`
   (device-oneplus-fajita: `kernel-cmdline.conf` / `deviceinfo_kernel_cmdline`).
2. **Binaries in the rootfs** (so mkinitfs can bake them in, per
   `50-tee-unlock.files`): `km-wrap`, `km-configure` (rename of
   `km-configure-test`), and the time-listener `qseecom-supplicant`.
3. **TA blob in the rootfs** `/lib/firmware`: `keymaster64.mbn` (proprietary;
   from the vendor image). The `.mdt` split is not needed (the `.mbn` alone
   loads). No other TA is required: symmetric AES wrap/unwrap needs only
   keymaster64, so this hook does not depend on kernel patch 0008 (`load_service`).
4. **The TEE driver in the initramfs**: `CONFIG_QCOM_QSEECOM=y` is built-in, so
   `/dev/tee0` is there early. If your kernel builds the qcom-qseecom-*TEE*
   driver as a module instead, add it to `modules-initfs`.
5. **The wrapped key** at `/usr/share/kmluks/kmluks.bin` (step below).

## Setup (once, on the booted device)

```sh
# 1. make the wrapped key and add its raw key as a LUKS keyslot
sudo mkdir -p /usr/share/kmluks
sudo sh -c 'km-wrap wrap /usr/share/kmluks/kmluks.bin | cryptsetup luksAddKey /dev/disk/by-partlabel/... -'
#    ^ keep your existing passphrase slot!

# 2. install this hook package (or copy the files to the paths in package())
# 3. set cryptkey=/km-root.key on the kernel cmdline
# 4. rebuild the initramfs
sudo mkinitfs
```

## Test plan — do NOT skip (bricking risk is real)

The hook brings up the whole keymaster stack in a minimal environment; several
steps are device/firmware-specific and need validation.

1. **Validate the unwrap path from the running system first**:
   `km-configure && km-wrap unwrap /usr/share/kmluks/kmluks.bin | xxd` must print
   32 bytes. Confirm those bytes open the volume:
   `km-wrap unwrap ... | cryptsetup open --test-passphrase --key-file=- /dev/...`.

2. **Validate the stack bring-up in the initramfs debug-shell** before relying on
   it at boot: boot with `pmos.debug-shell` (install
   `postmarketos-mkinitfs-hook-debug-shell`), then run the hook's commands by
   hand and watch `dmesg`/`/dev/kmsg`. The bring-up is just:
   `qseecom-supplicant` (time listener) -> `km-configure` -> `km-wrap unwrap`
   (km-configure/km-wrap load keymaster64 themselves). Use `tee-unlock-selftest`
   to replay it; adjust `50-tee-unlock.sh` until `km-wrap unwrap` succeeds there.

3. Only then enable it for unattended boot. Because you kept a passphrase slot,
   a failed hook just shows the normal prompt.

## Open points / TODO

- **TA load sequence** in `50-tee-unlock.sh` is validated on-device via
  `tee-unlock-selftest` (supplicant -> km-configure -> km-wrap, keymaster64
  self-loaded, no cmnlib). Re-run the selftest after any kernel/firmware change.
- **Device binding strength** (criterion 3) is unproven: the wrap only truly
  binds to this device if the TEE's key-wrapping KEK is SoC-unique and secret —
  not verified on this "broken TEE" 6T.
- **No PIN / anti-brute-force**: this is device-binding only. Gatekeeper-bound
  (auth-required) keys would add throttling, at much more work.
- **Integrity**: the wrapfile is not authenticated; tampering yields a wrong key
  → `cryptsetup` fails → passphrase prompt (no data loss).
