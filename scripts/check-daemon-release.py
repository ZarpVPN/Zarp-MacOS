#!/usr/bin/env python3
"""Read-only release preflight. Optional observation never starts or controls a service."""
import argparse
import json
from pathlib import Path
import plistlib
import re
import socket
import subprocess
import time

LABEL = "io.github.zarp.mac.zarpd"
INSTALLED = Path("/Applications/Zarp.app")


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def verify(bundle):
    contents = bundle / "Contents"
    daemon = contents / "MacOS/zarpd"
    manifest = contents / "Library/LaunchDaemons" / (LABEL + ".plist")
    require(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_mode & 0o777 == 0o644,
            "Invalid LaunchDaemon plist or permissions")
    require(daemon.is_file() and not daemon.is_symlink() and daemon.stat().st_mode & 0o777 == 0o755,
            "Invalid zarpd or permissions")
    job = plistlib.loads(manifest.read_bytes())
    program = str(INSTALLED / "Contents/MacOS/zarpd")
    require(job.get("Label") == LABEL and job.get("Program") == program and job.get("ProgramArguments") == [program]
            and job.get("AssociatedBundleIdentifiers") == ["io.github.zarp.mac"] and job.get("RunAtLoad") is True
            and job.get("KeepAlive") == {"SuccessfulExit": False}
            and not {"BundleProgram", "UserName", "Disabled"}.intersection(job), "Invalid launch configuration")
    teams = set()
    for path, identifier in [(bundle, "io.github.zarp.mac"), (daemon, LABEL)]:
        subprocess.run(["/usr/bin/codesign", "--verify", "--strict", "--deep", str(path)], check=True, timeout=20)
        info = subprocess.run(["/usr/bin/codesign", "-dv", str(path)], capture_output=True, text=True,
                              check=True, timeout=5).stderr.splitlines()
        require("Identifier=" + identifier in info, "Unexpected signing identifier")
        team = [line for line in info if re.fullmatch(r"TeamIdentifier=[A-Z0-9]{10}", line)]
        require(len(team) == 1, "Missing signing team")
        teams.add(team[0])
    require(len(teams) == 1, "Signing teams differ")
    print("PASS signed bundle and LaunchDaemon manifest", flush=True)
    return plistlib.loads((contents / "Info.plist").read_bytes())["CFBundleShortVersionString"]


def observe(version):
    print("Open the installed app on the clean test Mac and approve it if prompted. Waiting up to 60 seconds.", flush=True)
    deadline = time.monotonic() + 60
    reason = "launchd job absent"
    while time.monotonic() < deadline:
        job = subprocess.run(["/bin/launchctl", "print", "system/" + LABEL], capture_output=True, timeout=2)
        pid = re.search(rb"(?m)^\s*pid = (\d+)$", job.stdout)
        if pid:
            reason = "launchd job present but no matching daemon ping"
            try:
                with socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(1)
                    client.connect("/var/run/zarpd.sock")
                    client.sendall(b'{"id":1,"method":"ping"}\n')
                    data = bytearray()
                    while b"\n" not in data and len(data) < 16384 and time.monotonic() < deadline:
                        block = client.recv(4096)
                        if not block:
                            break
                        data.extend(block)
                    result = json.loads(data)["result"]
                    if result["pid"] == int(pid[1]) and result["version"] == version and result["protocol"] == 3:
                        print("PASS launchd PID, daemon version and IPC protocol")
                        return
            except (OSError, ValueError, TypeError, KeyError):
                pass
        elif job.returncode == 0:
            reason = "launchd job present without a running PID"
        time.sleep(1)
    raise SystemExit(reason)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, default=INSTALLED)
    parser.add_argument("--observe", action="store_true")
    args = parser.parse_args()
    require(not args.observe or args.bundle == INSTALLED, "Observation requires the installed copy")
    version = verify(args.bundle)
    if args.observe:
        observe(version)
