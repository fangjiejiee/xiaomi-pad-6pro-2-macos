#!/usr/bin/env python3
"""Host ASan/UBSan tests for package/ShengFingerprint.h and FingerprintRpmb.h."""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / 'kits/sheng' if (ROOT / 'kits/sheng').is_dir() else ROOT / 'package'

for name in ('fingerprint_host', 'fingerprint_rpmb_host'):
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / name
        build = subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-O1', '-g', '-fsanitize=address,undefined',
                                '-I', str(PACKAGE), str(PACKAGE / f'tests/{name}.c'), '-o', str(exe)],
                               capture_output=True, text=True)
        if build.returncode != 0:
            sys.stderr.write(build.stderr)
            raise SystemExit(f'FAIL: {name} (build)')
        result = subprocess.run([str(exe)], capture_output=True, text=True)
    sys.stderr.write(result.stderr)
    if result.returncode != 0:
        raise SystemExit(f'FAIL: {name}')
    print(result.stdout.strip())

# The RPMB listener as it stands in FingerprintProbe.cpp, over a store in memory.
probe = (PACKAGE / 'FingerprintProbe.cpp').read_text()
start, end = probe.index('int fpHandleRpmbDispatch() {'), probe.index('bool qseecomRegisterRpmbListener() {')
limits = ''.join(line + '\n' for line in probe.splitlines() if line.startswith('constexpr uint32_t kFpRpmb') and 'Id =' not in line)
with tempfile.TemporaryDirectory() as tmp:
    exe = Path(tmp) / 'listener'
    (Path(tmp) / 'listener.inc').write_text(limits)
    (Path(tmp) / 'dispatch.inc').write_text(probe[start:end])
    subprocess.run(['c++', '-std=c++20', '-Wall', '-Wextra', '-Werror', '-O1', '-g', '-fsanitize=address,undefined', '-I', tmp,
                    '-I', str(PACKAGE), str(PACKAGE / 'tests/fingerprint_listener_host.cpp'), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print('PASS: fingerprint host tests')
