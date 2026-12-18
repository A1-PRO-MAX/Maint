#!/usr/bin/env bash
set -euo pipefail

# GateOS Dual-Mode QEMU + OVMF Launcher (Real CPL3 Fullscreen Catppuccin Mocha Console)
# Usage:
#   bash os/scripts/run-qemu-console.sh gui   # Opens live WSLg GTK/SDL QEMU window with real keyboard
#   bash os/scripts/run-qemu-console.sh ci    # Headless Mode 1 (selfcheck) + Mode 2 (interactive + GOP pixel check)

MODE="${1:-ci}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
OVMF_CODE="/usr/share/OVMF/OVMF_CODE_4M.fd"

if [[ ! -f "${OVMF_CODE}" ]]; then
    echo "ERROR: Missing OVMF firmware at ${OVMF_CODE}" >&2
    exit 1
fi

BOOT_EFI="${OS_DIR}/target/x86_64-unknown-uefi/release/os-boot-uefi.efi"
KERNEL_ELF="${OS_DIR}/target/x86_64-unknown-none/release/os-kernel"
CONSOLE_ELF="${OS_DIR}/target/x86_64-unknown-none/release/os-console-bin"

if [[ ! -f "${BOOT_EFI}" || ! -f "${KERNEL_ELF}" || ! -f "${CONSOLE_ELF}" ]]; then
    echo "ERROR: Build release artifacts first (os-boot-uefi.efi, os-kernel, os-console-bin)." >&2
    exit 1
fi

stage_esp() {
    local esp_dir="$1"
    local boot_mode="$2"
    rm -rf "${esp_dir}"
    mkdir -p "${esp_dir}/EFI/BOOT" "${esp_dir}/EFI/OS"
    cp "${BOOT_EFI}" "${esp_dir}/EFI/BOOT/BOOTX64.EFI"
    cp "${KERNEL_ELF}" "${esp_dir}/EFI/OS/KERNEL.ELF"
    cp "${CONSOLE_ELF}" "${esp_dir}/EFI/OS/CONSOLE.ELF"
    if [[ "${boot_mode}" == "INTERACTIVE" ]]; then
        printf "INTERACTIVE\n" > "${esp_dir}/EFI/OS/BOOTMODE.CFG"
    fi
}

if [[ "${MODE}" == "gui" ]]; then
    ESP_DIR="/tmp/gateos-esp-gui"
    stage_esp "${ESP_DIR}" "INTERACTIVE"
    DISPLAY_OPT="gtk"
    if ! qemu-system-x86_64 -display help 2>/dev/null | grep -q "^gtk"; then
        DISPLAY_OPT="sdl"
    fi
    echo "[GateOS] Launching real CPL3 Catppuccin Mocha Fullscreen Console in QEMU (${DISPLAY_OPT})..."
    echo "[GateOS] Click inside the window to type commands: console.help, sys.status, dev.list, disk.list, sched.stats, power.halt"
    exec qemu-system-x86_64 \
        -machine q35 \
        -cpu max \
        -m 256M \
        -vga std \
        -display "${DISPLAY_OPT}" \
        -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
        -drive format=raw,file="fat:rw:${ESP_DIR}" \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -serial stdio \
        -no-reboot
fi

# Mode 1: Headless CI Self-Check (Real CPL3 CONSOLE.ELF self-check -> exit 33)
ESP_M1="/tmp/gateos-esp-ci-m1"
LOG_M1="/tmp/gateos-ci-m1.log"
stage_esp "${ESP_M1}" "SELFCHECK"
set +e
timeout 25 qemu-system-x86_64 \
    -machine q35 -cpu max -m 256M -vga std -display none \
    -drive if=pflash,format=raw,readonly=on,file="${OVMF_CODE}" \
    -drive format=raw,file="fat:rw:${ESP_M1}" \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -serial file:"${LOG_M1}" \
    -no-reboot
RC1=$?
set -e
echo "=== MODE 1 SERIAL LOG (rc=${RC1}) ==="
cat "${LOG_M1}"
if [[ "${RC1}" -ne 33 ]]; then
    echo "FAIL: Mode 1 expected exit 33, got ${RC1}" >&2
    exit 1
fi
for marker in \
    "OS_BOOT_UEFI_H0_OK" \
    "OS_BOOT_UEFI_ELF_LOADED" \
    "OS_BOOT_UEFI_CONSOLE_LOADED" \
    "OS_BOOT_UEFI_PT_AUDITED" \
    "OS_KERNEL_CPL3_SYSCALL_OK" \
    "OS_KERNEL_USER_CONSOLE_LAUNCH" \
    "OS_USER_CONSOLE_SELFCHECK_OK" \
    "OS_KERNEL_LOOP_OK"; do
    if ! grep -q "${marker}" "${LOG_M1}"; then
        echo "FAIL: Mode 1 missing marker ${marker}" >&2
        exit 1
    fi
done
echo "[PASS] Mode 1 (CPL3 CONSOLE.ELF selfcheck exit=33)"

# Mode 2: Interactive CPL3 Console + Live Commands + GOP Screendump Pixel Verification
ESP_M2="/tmp/gateos-esp-ci-m2"
LOG_M2="/tmp/gateos-ci-m2.log"
PPM_M2="/tmp/gateos-ci-m2.ppm"
MON_SOCK="/tmp/gateos-ci-m2-mon.sock"
SER_SOCK="/tmp/gateos-ci-m2-ser.sock"
stage_esp "${ESP_M2}" "INTERACTIVE"
rm -f "${PPM_M2}" "${MON_SOCK}" "${SER_SOCK}" "${LOG_M2}"

python3 - "${OVMF_CODE}" "${ESP_M2}" "${LOG_M2}" "${PPM_M2}" "${MON_SOCK}" "${SER_SOCK}" <<'PY'
import os, socket, subprocess, sys, time

ovmf, esp, log_p, ppm_p, mon_sock, ser_sock = sys.argv[1:7]
cmd = [
    "qemu-system-x86_64",
    "-machine", "q35", "-cpu", "max", "-m", "256M", "-vga", "std", "-display", "none",
    "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf}",
    "-drive", f"format=raw,file=fat:rw:{esp}",
    "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    "-serial", f"unix:{ser_sock},server=on,wait=off",
    "-monitor", f"unix:{mon_sock},server=on,wait=off",
    "-no-reboot",
]
proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(80):
        if os.path.exists(ser_sock) and os.path.exists(mon_sock):
            break
        time.sleep(0.05)
    ser = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ser.connect(ser_sock)
    ser.setblocking(False)
    mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    mon.connect(mon_sock)
    mon.setblocking(False)

    buf = b""
    deadline = time.time() + 15.0
    while time.time() < deadline:
        try:
            chunk = ser.recv(4096)
            if chunk:
                buf += chunk
                if b"OS_KERNEL_INTERACTIVE_READY" in buf:
                    break
        except BlockingIOError:
            time.sleep(0.05)
    assert b"OS_KERNEL_INTERACTIVE_READY" in buf, f"Never reached interactive ready: {buf!r}"

    # Wait briefly for CPL3 CONSOLE.ELF initial Catppuccin Mocha paint, then send real typed commands & Plan 9 pipelines!
    time.sleep(0.8)
    for line in [
        b"sys.status\n",
        b"dev.list |> where metric == devices_online |> select metric value\n",
        b"jobs.list\n",
        b"sched.stats\n",
    ]:
        for ch in line:
            ser.sendall(bytes([ch]))
            time.sleep(0.015)
        time.sleep(0.25)

    # Capture live UEFI GOP framebuffer via QEMU monitor screendump.
    mon.sendall(f"screendump {ppm_p}\n".encode("ascii"))
    time.sleep(0.6)
    assert os.path.exists(ppm_p) and os.path.getsize(ppm_p) > 100_000, "GOP screendump missing"

    # Trigger T2 `power.halt` -> opens Layer 2 approval card -> press 'a' to approve & halt cleanly!
    for ch in b"power.halt\n":
        ser.sendall(bytes([ch]))
        time.sleep(0.015)
    time.sleep(0.25)
    ser.sendall(b"a")

    rc = proc.wait(timeout=10)
    try:
        while True:
            chunk = ser.recv(4096)
            if not chunk:
                break
            buf += chunk
    except BlockingIOError:
        pass
    with open(log_p, "wb") as f:
        f.write(buf)
    print(f"=== MODE 2 SERIAL LOG (rc={rc}) ===")
    print(buf.decode("utf-8", errors="replace"))
    assert rc == 33, f"Expected Mode 2 exit 33, got {rc}"
    assert b"OS_USER_CONSOLE_HALT_REQ" in buf, "Missing OS_USER_CONSOLE_HALT_REQ"

    # Pixel-level verification of Catppuccin Mocha fullscreen frameless terminal (NO top tab bar!).
    with open(ppm_p, "rb") as f:
        magic = f.readline().strip()
        assert magic == b"P6", f"Unexpected PPM magic {magic!r}"
        dims = f.readline().strip().split()
        w, h = int(dims[0]), int(dims[1])
        maxv = int(f.readline().strip())
        raw = f.read()
    assert maxv == 255 and len(raw) >= w * h * 3
    bg = (0x1E, 0x1E, 0x2E)
    header_fg = (0xCD, 0xD6, 0xF4)
    path_pink = (0xF5, 0xC2, 0xE7)
    blue_cmd = (0x89, 0xB4, 0xFA)
    old_top_bar = (0x16, 0x24, 0x36)

    bg_count = fg_count = pink_count = blue_count = old_bar_count = 0
    for i in range(0, w * h * 3, 3):
        px = (raw[i], raw[i+1], raw[i+2])
        if px == bg:
            bg_count += 1
        elif px == header_fg:
            fg_count += 1
        elif px == path_pink:
            pink_count += 1
        elif px == blue_cmd:
            blue_count += 1
        elif px == old_top_bar:
            old_bar_count += 1
    print(f"GOP_PIXELS {w}x{h}: bg(#1E1E2E)={bg_count} fg(#CDD6F4)={fg_count} pink(#F5C2E7)={pink_count} blue(#89B4FA)={blue_count} old_bar={old_bar_count}")
    assert old_bar_count == 0, "Old top status bar pixels detected; must be pure fullscreen!"
    assert bg_count > (w * h) * 0.85, f"Expected Catppuccin Mocha #1E1E2E backdrop dominance, got {bg_count}/{w*h}"
    assert fg_count > 50, f"Expected rendered header/text pixels (#CDD6F4), got {fg_count}"
    assert pink_count > 20, f"Expected rendered agnoster_short path pixels (#F5C2E7), got {pink_count}"
    assert blue_count > 50, f"Expected rendered Catppuccin blue chevron/table title pixels (#89B4FA), got {blue_count}"
    print("[PASS] Mode 2 (Interactive CPL3 CONSOLE.ELF + Catppuccin Mocha GOP pixel check + T2 power.halt exit=33)")
finally:
    if proc.poll() is None:
        proc.kill()
PY
