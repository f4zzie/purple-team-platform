#!/bin/sh
# Packs the packages and the agent's files into a seed disk and starts the virtual machine.
set -eu
cd /var/lib/vm
rm -rf seed seed.iso
cp -r /opt/lab/seed seed
cp -r /lab/agent seed/agent
xorriso -as mkisofs -quiet -V CIDATA -J -r -o seed.iso seed
rm -rf seed
[ -e disk.qcow2 ] || qemu-img create -q -f qcow2 -b /opt/lab/debian.qcow2 -F qcow2 disk.qcow2 6G
exec qemu-system-x86_64 -name ptp-lab-host -enable-kvm -cpu host -smp 2 -m 640 -display none -no-reboot \
  -drive file=disk.qcow2,if=virtio,cache=unsafe -drive file=seed.iso,media=cdrom,readonly=on \
  -netdev user,id=lab -device virtio-net-pci,netdev=lab -device virtio-rng-pci -serial stdio -monitor none
