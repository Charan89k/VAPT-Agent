#!/usr/bin/env bash
# Windows 11 assessment VM for the VAPT agent, on a Linux (KVM) host.
#
# Why a VM: broker/tool_broker.py runs every tools.yaml command as a LOCAL
# subprocess, and every tool is Windows-native. So the whole agent runs INSIDE
# this guest; this script only builds, feeds, and snapshots it.
#
# User-mode libvirt (qemu:///session): no sudo, no system libvirtd, and the
# guest's NIC is user-mode NAT, so nothing on your LAN can reach the guest.
#
#   vm/vm.sh create <win11.iso>   build payload CD + create VM, boot installer
#   vm/vm.sh payload              rebuild payload CD (after agent code changes) + swap it in
#   vm/vm.sh snapshot [name]      take a clean snapshot (VM must be shut off; default "clean")
#   vm/vm.sh revert   [name]      roll disk + UEFI vars back to it (VM must be shut off)
#   vm/vm.sh list                 list snapshots
#   vm/vm.sh start | console | status
set -euo pipefail

VM_NAME="${VM_NAME:-modernpaint-testbed}"
VM_DIR="${VM_DIR:-$HOME/VMs/$VM_NAME}"
EXE_SRC="${EXE_SRC:-$HOME/Downloads/ModernPaint.exe}"
MEMORY_MB="${MEMORY_MB:-8192}"
VCPUS="${VCPUS:-4}"
DISK_GB="${DISK_GB:-64}"
URI="qemu:///session"

AGENT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DISK="$VM_DIR/$VM_NAME.qcow2"
PAYLOAD_ISO="$VM_DIR/payload.iso"
SNAP_DIR="$VM_DIR/snapshots"

# virt-install's shebang is `env python3`; a mise/pyenv python3 on PATH lacks
# PyGObject (gi), so always use the system interpreter.
VIRT_INSTALL=(/usr/bin/python3 /usr/bin/virt-install)

die() { echo "error: $*" >&2; exit 1; }
virsh_() { virsh -c "$URI" "$@"; }
# virsh prints a blank line to stdout even when the domain is missing, so test its exit code.
state() { local s; if s="$(virsh_ domstate "$VM_NAME" 2>/dev/null)"; then echo "$s" | head -n1; else echo "absent"; fi; }
require_off() { [[ "$(state)" == "shut off" ]] || die "VM must be shut off (state: $(state)). Shut Windows down first."; }
nvram_path() { virsh_ dumpxml "$VM_NAME" | sed -n 's:.*<nvram[^>]*>\(.*\)</nvram>.*:\1:p'; }

# Host:2222 -> guest:22. slirp (user net) can't persist this in XML, so re-add it
# via the QEMU monitor each boot. Idempotent: a duplicate add just errors, ignored.
SSH_PORT="${SSH_PORT:-2222}"
add_ssh_forward() {
  local net; net="$(virsh_ qemu-monitor-command "$VM_NAME" --hmp "info network" 2>/dev/null \
    | sed -n 's/.*\\\? *\(hostnet[0-9]*\):.*type=user.*/\1/p' | head -n1)"
  [[ -n "$net" ]] || return 0
  virsh_ qemu-monitor-command "$VM_NAME" --hmp \
    "hostfwd_add $net tcp:127.0.0.1:$SSH_PORT-:22" >/dev/null 2>&1 || true
}

build_payload() {
  [[ -f "$EXE_SRC" ]] || die "ModernPaint.exe not found at $EXE_SRC (set EXE_SRC=...)"
  mkdir -p "$VM_DIR"
  local stage; stage="$(mktemp -d)"
  trap 'rm -rf "$stage"; trap - RETURN' RETURN  # disarm so it doesn't fire on later returns

  # Read-only copy: the original exe on this host is never modified.
  cp "$EXE_SRC" "$stage/ModernPaint.exe"
  sha256sum "$EXE_SRC" | awk '{print toupper($1)}' > "$stage/MODERNPAINT.SHA256"

  mkdir -p "$stage/agent"
  tar -C "$AGENT_DIR" \
      --exclude='.env' --exclude='__pycache__' --exclude='*.pyc' --exclude='*.db' \
      --exclude='.venv' --exclude='venv' -cf - . | tar -C "$stage/agent" -xf -
  cp "$AGENT_DIR/vm/guest_setup.ps1" "$stage/guest_setup.ps1"
  [[ -f "$VM_DIR/id_ed25519.pub" ]] && cp "$VM_DIR/id_ed25519.pub" "$stage/host_key.pub"  # for vm/ssh_setup.ps1

  xorriso -as mkisofs -quiet -J -joliet-long -R -V MPPAYLOAD -o "$PAYLOAD_ISO" "$stage"
  echo "payload CD: $PAYLOAD_ISO (exe sha256 $(cat "$stage/MODERNPAINT.SHA256"))"
}

cmd_create() {
  local iso="${1:-}"
  [[ -f "$iso" ]] || die "usage: vm/vm.sh create <path/to/Win11.iso>"
  [[ "$(state)" == "absent" ]] || die "VM '$VM_NAME' already exists (state: $(state))."
  build_payload

  "${VIRT_INSTALL[@]}" --connect "$URI" \
    --name "$VM_NAME" \
    --osinfo win11 \
    --memory "$MEMORY_MB" --vcpus "$VCPUS" --cpu host-passthrough \
    --boot uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=yes \
    --tpm emulator,model=tpm-crb,version=2.0 \
    --disk "path=$DISK,size=$DISK_GB,format=qcow2,bus=sata" \
    --cdrom "$iso" \
    --disk "path=$PAYLOAD_ISO,device=cdrom,bus=sata,readonly=on" \
    --network user,model=e1000e \
    --graphics spice --video qxl \
    --noautoconsole \
    --check disk_size=off \
    ${VIRT_DRY_RUN:+--dry-run}
  # disk_size=off: qcow2 is thin (~25-30 GB real use) but Win11 setup demands a 64 GB disk.
  # SATA disk + e1000e NIC: inbox Windows drivers, no virtio-win ISO needed.
  # Arch's edk2-ovmf has no pre-enrolled-keys VARS, so firmware is Secure Boot
  # capable (enough for Win11 setup) but keys are not enrolled: record that in the baseline.

  [[ -n "${VIRT_DRY_RUN:-}" ]] && return
  # Win ISOs show a ~5s "Press any key to boot from CD" prompt; answer it for the user.
  # Don't `virsh reset` here: the install-phase domain powers off on reboot.
  for _ in $(seq 1 30); do virsh_ send-key "$VM_NAME" KEY_SPACE >/dev/null 2>&1 || true; sleep 0.4; done
  echo
  echo "VM created and booting the Windows installer. Open it with:"
  echo "  vm/vm.sh console"
  echo "After Windows is installed, run guest_setup.ps1 from the MPPAYLOAD CD (see README.md, 'Windows testbed VM')."
}

cmd_payload() {
  build_payload
  local target
  target="$(virsh_ domblklist "$VM_NAME" --details | awk -v iso="$PAYLOAD_ISO" '$2=="cdrom" && $4==iso {print $3}')"
  [[ -n "$target" ]] || die "payload CD not attached to $VM_NAME"
  if [[ "$(state)" == "running" ]]; then
    # --update alone leaves Windows reading cached old media; a real eject+insert refreshes it.
    virsh_ change-media "$VM_NAME" "$target" --eject --live
    sleep 3
    virsh_ change-media "$VM_NAME" "$target" "$PAYLOAD_ISO" --insert --live
  else
    virsh_ change-media "$VM_NAME" "$target" "$PAYLOAD_ISO" --update --config
  fi
}

# shortcut: offline qcow2 internal snapshot + UEFI vars copy (TPM state not
# rolled back); upgrade to `virsh snapshot-*` if you need live snapshots.
cmd_snapshot() {
  local name="${1:-clean}"
  require_off
  mkdir -p "$SNAP_DIR"
  qemu-img snapshot -c "$name" "$DISK"
  cp "$(nvram_path)" "$SNAP_DIR/$name.VARS.fd"
  echo "snapshot '$name' taken"
}

cmd_revert() {
  local name="${1:-clean}"
  require_off
  [[ -f "$SNAP_DIR/$name.VARS.fd" ]] || die "no snapshot '$name' (see: vm/vm.sh list)"
  qemu-img snapshot -a "$name" "$DISK"
  cp "$SNAP_DIR/$name.VARS.fd" "$(nvram_path)"
  echo "reverted to '$name'"
}

case "${1:-}" in
  create)   shift; cmd_create "$@" ;;
  payload)  cmd_payload ;;
  snapshot) shift; cmd_snapshot "$@" ;;
  revert)   shift; cmd_revert "$@" ;;
  list)     qemu-img snapshot -l "$DISK" ;;
  start)    virsh_ start "$VM_NAME"; sleep 2; add_ssh_forward; echo "ssh: port $SSH_PORT -> guest:22" ;;
  ssh-forward) add_ssh_forward; echo "ssh forward re-added on port $SSH_PORT" ;;
  console)
    if command -v virt-viewer >/dev/null; then virt-viewer -c "$URI" "$VM_NAME" >/dev/null 2>&1 &
    else /usr/bin/python3 /usr/bin/virt-manager -c "$URI" --show-domain-console "$VM_NAME" >/dev/null 2>&1 &
    fi
    disown ;;
  status)   echo "$VM_NAME: $(state)  dir: $VM_DIR" ;;
  *)        sed -n '2,17p' "$0"; exit 1 ;;
esac
