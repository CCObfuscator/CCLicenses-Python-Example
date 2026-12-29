"""CC-HWID: identifies this computer by several independent parts instead of a single value.

Each part is hashed together with the application name, so serial numbers never leave the computer.
The server recognises the computer while most of its parts are the same: a new disk, more memory or a
reinstalled system do not need a reset. Nothing is stored on the computer, so there is nothing to
delete to look like a new one. It does not need administrator rights.
"""

import hashlib
import platform
import re
import subprocess
import sys
import uuid
from pathlib import Path

# code => how many values are kept. The codes and these limits are fixed by the server.
LIMITS = {"sm": 1, "bb": 1, "dk": 3, "rm": 4, "cp": 1, "gp": 2, "mc": 3, "os": 1}

# Many boards leave texts such as "Default string": they would be equal on thousands of computers.
PLACEHOLDERS = re.compile(
    r"^(TOBEFILLED.*|DEFAULTSTRING|SYSTEMSERIALNUMBER|(BASE|MOTHER)?BOARDSERIAL.*|SERIALNUMBER|NONE|NOTSPECIFIED|NOTAPPLICABLE"
    r"|NOTAVAILABLE|NOTPROVIDED|UNKNOWN|INVALID|EMPTY|OEM|0?123456789.*|03000200040005000006000700080009)$"
)
VIRTUAL_MAKERS = ("005056", "000C29", "000569", "080027", "00155D", "001C42")


def hardware_id(app_name):
    reader = {"win32": _read_windows, "darwin": _read_mac}.get(sys.platform, _read_linux)
    parts = {}
    for code, value in [*reader(), *_read_network_card()]:
        clean = " ".join((value or "").split()).upper()
        if _is_real(clean):
            digest = hashlib.sha256(f"cchwid1\n{app_name}\n{code}\n{clean}".encode()).hexdigest()[:20]
            parts.setdefault(code, set()).add(digest)
    return ".".join(["cch1", *(code + digest for code in sorted(parts) for digest in sorted(parts[code])[: LIMITS[code]])])


def _is_real(value):
    serial = re.sub("[^A-Z0-9]", "", value.rsplit("|", 1)[-1])
    return len(serial) >= 4 and len(set(serial)) > 1 and not PLACEHOLDERS.match(serial)


def _read_network_card():
    # Random addresses (second bit of the first byte) and virtual machine adapters change too often.
    address = f"{uuid.getnode():012X}"
    if int(address[:2], 16) & 3 == 0 and not address.startswith(VIRTUAL_MAKERS):
        yield "mc", address


# ---- Windows ----------------------------------------------------------------------------------


def _read_windows():
    import ctypes
    import winreg

    # The firmware table (SMBIOS), asked to Windows directly. The copy in the registry has the serial numbers removed.
    provider = int.from_bytes(b"RSMB", "big")
    size = ctypes.windll.kernel32.GetSystemFirmwareTable(provider, 0, None, 0)
    table = ctypes.create_string_buffer(size)
    ctypes.windll.kernel32.GetSystemFirmwareTable(provider, 0, table, size)
    yield from _read_smbios(table.raw)

    def value(key, name):
        try:
            return str(winreg.QueryValueEx(key, name)[0])
        except OSError:
            return ""

    def walk(path):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                yield key
                names = [winreg.EnumKey(key, index) for index in range(winreg.QueryInfoKey(key)[0])]
        except OSError:
            return
        for name in names:
            yield from walk(f"{path}\\{name}")

    for key in walk(r"HARDWARE\DEVICEMAP\Scsi"):
        if "DiskPeripheral" in (value(key, "DeviceType"), value(key, "Type")) and not value(key, "Identifier").upper().startswith("USB"):
            yield "dk", value(key, "SerialNumber")
    for key in walk(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"):
        if value(key, "MatchingDeviceId").upper().startswith("PCI"):
            yield "gp", value(key, "MatchingDeviceId")
    for key in walk(r"SOFTWARE\Microsoft\Cryptography"):
        yield "os", value(key, "MachineGuid")
        break


def _read_smbios(data):
    """Goes through the SMBIOS structures: 1 = system, 2 = motherboard, 4 = processor, 17 = memory module."""
    start = 8
    while start + 4 <= len(data):
        kind, length = data[start], data[start + 1]
        if length < 4:
            return
        end = data.find(b"\0\0", start + length)
        if end < 0:
            return
        texts = data[start + length : end].split(b"\0")

        def text(offset):
            index = data[start + offset] if offset < length else 0
            return texts[index - 1].decode("latin-1") if 0 < index <= len(texts) else ""

        if kind == 1 and length >= 24:
            yield "sm", data[start + 8 : start + 24].hex()
        elif kind == 2:
            yield "bb", f"{text(5)}|{text(7)}"
        elif kind == 4 and length >= 17:
            yield "cp", f"{data[start + 8 : start + 16].hex()}|{text(16)}"
        elif kind == 17:
            yield "rm", f"{text(0x1A)}|{text(0x18)}"
        elif kind == 127:
            return
        start = end + 2


# ---- Linux and macOS --------------------------------------------------------------------------


def _read(path):
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return ""


def _list(path):
    try:
        return sorted(Path(path).iterdir())
    except OSError:
        return []


def _read_linux():
    # These two can only be read by root; without them the other parts are enough.
    yield "sm", _read("/sys/class/dmi/id/product_uuid").replace("-", "")
    yield "bb", _read("/sys/class/dmi/id/board_name") + "|" + _read("/sys/class/dmi/id/board_serial")
    for disk in _list("/dev/disk/by-id"):
        if re.match(r"(nvme|ata|scsi|virtio)-(?!eui|nvme|.*-part[0-9]+$)", disk.name):
            yield "dk", disk.name
    model = re.search(r"^model name\s*:\s*(.+)$", _read("/proc/cpuinfo"), re.MULTILINE)
    yield "cp", model.group(1) if model else ""
    for device in _list("/sys/bus/pci/devices"):
        if _read(device / "class").startswith("0x03"):
            yield "gp", _read(device / "vendor") + _read(device / "device") + _read(device / "subsystem_device")
    # In a container, share the file of the host: docker run -v /etc/machine-id:/etc/machine-id:ro
    yield "os", _read("/etc/machine-id") or platform.node()


def _read_mac():
    def run(*command):
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout

    board = run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
    for code, name in (("sm", "IOPlatformUUID"), ("bb", "IOPlatformSerialNumber")):
        found = re.search(f'"{name}" = "([^"]+)"', board)
        yield code, found.group(1) if found else ""
    yield "cp", run("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string")
