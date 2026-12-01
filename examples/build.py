"""Rebuild benign fixtures using the optional package ziglang==0.13.0."""
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import ziglang


def main():
    base = Path(__file__).resolve().parent
    headers = Path(ziglang.__file__).parent / "lib/libc/include/any-windows-any"
    with tempfile.TemporaryDirectory() as directory:
        fixtures = [(name, "x86_64") for name in ("pid", "file", "empty", "r77-markers")]
        fixtures.append(("pid-x86", "x86"))
        for name, arch in fixtures:
            binary = Path(directory) / (name + ".exe")
            subprocess.run([
                sys.executable, "-m", "ziglang", "cc", "-target", arch + "-windows-gnu",
                "-isystem", str(headers), "-Os", "-nostdlib", "-fno-stack-protector",
                "-Wl,--entry,entry", "-Wl,--subsystem,console", "-s",
                str(base / "src" / (name + ".c")), str(base / "src/startup.c"),
                "-lkernel32", "-o", str(binary),
            ], check=True)
            # Remove the linker wall-clock timestamp from these unsigned fixtures.
            data = bytearray(binary.read_bytes())
            nt_offset = struct.unpack_from("<I", data, 0x3c)[0]
            struct.pack_into("<I", data, nt_offset + 8, 0)
            (base / binary.name).write_bytes(data)


if __name__ == "__main__":
    main()
