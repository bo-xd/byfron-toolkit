#!/usr/bin/env bash
# EIDOLON VM launcher — Windows 10 guest for the live-half milestone.
#
# Prerequisite (the one manual step): place the Windows 10 22H2 ISO at
#   vm/Win10.iso
# (download from microsoft.com/software-download/windows10 in a browser —
#  the API rejects scripted downloads by design).
#
# Then: ./launch-vm.sh install   # first boot: unattended install (~30-60 min)
#       ./launch-vm.sh           # subsequent boots
# In the guest (autologon as eidolon): install Roblox from the Desktop
# launcher, start a game, then run (elevated cmd):
#   memdump.exe RobloxPlayerBeta.exe C:\Users\eidolon\Desktop\live.dmp
# Copy live.dmp back (shared folder / scp / USB) and run on the host:
#   bin/instance_finder live.dmp <client_base_hex> data/vm_map.json
set -e
cd "$(dirname "$0")"

ISO=vm/Win10.iso
DISK=vm/win10.qcow2
MEM=${MEM:-8192}
CPUS=${CPUS:-6}

[ -f "$ISO" ] || { echo "[!] $ISO missing — download Windows 10 22H2 ISO (browser)"; exit 1; }
[ -f "$DISK" ] || qemu-img create -f qcow2 "$DISK" 80G

# eidolon tools copied onto the ISO (make_iso.py injects autounattend too)
mkdir -p vm/iso-extras
cp bin/memdump.exe bin/SpoofLayer.dll bin/injector.exe bin/hwid_spoof.exe vm/iso-extras/ 2>/dev/null || true
../bypass-lab/.venv/bin/python vm/make_iso.py "$ISO" vm/Win10-eidolon.iso

EXTRA=""
if [ "$1" = "install" ]; then
  ISO=vm/Win10-eidolon.iso
  EXTRA="-boot d"
else
  ISO=vm/Win10-eidolon.iso
  EXTRA="-boot c"
fi

exec qemu-system-x86_64 -enable-kvm \
  -m "$MEM" -smp "$CPUS" -cpu host \
  -drive file="$DISK",if=virtio \
  -cdrom "$ISO" \
  -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
  -usb -device usb-tablet \
  -display gtk,gl=off \
  $EXTRA
