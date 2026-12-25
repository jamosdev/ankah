#!/bin/sh
# Build and test the checked out commit natively on Windows. Run from an MSYS2
# UCRT64 shell; docs/windows.md describes the prerequisites and the result.
# Exit status: 0 passed, 1 the build or a test failed, 2 the setup is unsuitable.
set -eu

refuse() {
  printf '%s: %s\n' "$0" "$1" >&2
  exit 2
}

if [ "$#" -ne 0 ]; then
  refuse "this script takes no arguments"
fi
if [ "${MSYSTEM:-}" != UCRT64 ]; then
  refuse "run this from an MSYS2 UCRT64 shell (MSYSTEM is '${MSYSTEM:-unset}')"
fi
for tool in cygpath git cmake ctest ninja cc c++ node openssl sha256sum; do
  command -v "$tool" >/dev/null 2>&1 || refuse "$tool is not on PATH"
done
for name in ANKAH_NATIVE_PYTHON ANKAH_WASM_CLANG ANKAH_WASM_LLD; do
  eval "value=\${$name:-}"
  [ -n "$value" ] || refuse "set $name; see docs/windows.md"
  [ -f "$value" ] || refuse "$name names no file: $value"
done

root=$(cygpath -am "$(dirname -- "$0")/..")
cd "$root"
commit=$(git rev-parse HEAD) || refuse "$root is not a Git checkout"
changes=$(git status --porcelain --untracked-files=no) || refuse "git status failed"
[ -z "$changes" ] || refuse "tracked files differ from $commit:
$changes"

# Native programs end their lines with CRLF.
python_platform=$("$ANKAH_NATIVE_PYTHON" -c \
  'import sysconfig; print(sysconfig.get_platform())' | tr -d '\r')
[ "$python_platform" = win-amd64 ] || refuse \
  "ANKAH_NATIVE_PYTHON must be a native Windows Python (win-amd64), not '$python_platform'"

# The tests start the first curl that this Python finds, which may be the one
# in System32. That one has no HTTP/2.
curl_version=$("$ANKAH_NATIVE_PYTHON" -c '
import shutil, subprocess
curl = shutil.which("curl")
if curl:
    print(curl)
    print(subprocess.run([curl, "--version"], capture_output=True, text=True).stdout)
' | tr -d '\r')
[ -n "$curl_version" ] || refuse "Python finds no curl on PATH"
case "$curl_version" in
  *HTTP2*) ;;
  *) refuse "the first curl on PATH has no HTTP/2: $(printf '%s\n' "$curl_version" | head -n 1)" ;;
esac

evidence=$root/build/native-evidence/$(date -u +%Y%m%dT%H%M%SZ)-$(git rev-parse --short HEAD)
mkdir -p "$evidence"
echo "Evidence: $evidence"

# Record a command, run it and keep its output. Print the end of the log when
# it fails.
run() {
  log=$1
  shift
  for argument in "$@"; do
    printf "'%s' " "$argument"
  done >> "$evidence/commands.txt"
  echo >> "$evidence/commands.txt"
  echo "Running ${log%.log}"
  status=0
  "$@" > "$evidence/$log" 2>&1 || status=$?
  if [ "$status" -ne 0 ]; then
    echo "${log%.log} exited $status; the end of $evidence/$log:" >&2
    tail -n 40 "$evidence/$log" >&2
  fi
  return "$status"
}

{
  echo "commit $commit"
  uname -a
  echo "python $python_platform"
  "$ANKAH_NATIVE_PYTHON" --version
  printf '%s\n' "$curl_version"
  for tool in cmake ninja cc c++ node openssl "$ANKAH_WASM_CLANG" "$ANKAH_WASM_LLD"; do
    echo "== $tool"
    case "$tool" in
      openssl) openssl version ;;
      *) "$tool" --version ;;
    esac 2>&1 | head -n 2
  done
} > "$evidence/tools.txt"

venv_python=$root/build/venv/Scripts/python.exe
cmake -E rm -rf "$root/build/venv" "$root/build/native"
# Installing pip there inspects every directory on PATH and fails if one of them
# may not be opened, so this step gets a PATH without unrelated programs.
run venv.log env PATH=/usr/bin "$ANKAH_NATIVE_PYTHON" -m venv "$root/build/venv" || exit 1
run pip.log "$venv_python" -m pip install --disable-pip-version-check \
  Brotli==1.2.0 hpack==4.2.0 || exit 1
run configure.log cmake -S . -B build/native -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DANKAH_STRICT_WARNINGS=ON -DANKAH_BUNDLED_RUNTIME_DEPS=ON \
  -DPython3_EXECUTABLE="$venv_python" \
  -DANKAH_WASM_CLANG="$(cygpath -am "$ANKAH_WASM_CLANG")" \
  -DANKAH_WASM_LLD="$(cygpath -am "$ANKAH_WASM_LLD")" || exit 1
run build.log cmake --build build/native || exit 1
sha256sum build/native/ankah.exe build/native/ankah-windows-process.exe \
  > "$evidence/binaries.sha256"

# Serial, as in CI: tests that pick automatic ports can collide in parallel.
full=0
run ctest-full.log ctest --test-dir build/native --no-tests=error --timeout 180 \
  --output-on-failure --output-junit "$evidence/ctest-full.xml" || full=$?
# Refusals depend most on how Windows reports a closed socket, so repeat them.
repeat=0
run ctest-repeat.log ctest --test-dir build/native --no-tests=error --timeout 180 \
  --output-on-failure -R '^(upload|refusal_linger)$' --repeat until-fail:3 || repeat=$?

# Written last and moved into place, so a run that stopped early has no result.
"$venv_python" - "$evidence" "$commit" "$full" "$repeat" <<'EOF'
import json
import os
import pathlib
import sys
import xml.etree.ElementTree as ElementTree

evidence = pathlib.Path(sys.argv[1])
full, repeat = int(sys.argv[3]), int(sys.argv[4])
suite = ElementTree.parse(evidence / "ctest-full.xml").getroot()
tests = {name: int(suite.get(name, 0)) for name in ("tests", "failures", "disabled", "skipped")}
ran_all = tests["tests"] > 0 and not (tests["failures"] or tests["disabled"] or tests["skipped"])
passed = full == 0 and repeat == 0 and ran_all
hashes = [line.split(maxsplit=1) for line in
          (evidence / "binaries.sha256").read_text(encoding="utf-8").splitlines()]
result = {
    "commit": sys.argv[2],
    "verdict": "pass" if passed else "fail",
    "tests": tests,
    "full_exit": full,
    "repeat_exit": repeat,
    "sha256": {pathlib.PurePath(name.lstrip("*")).name: digest for digest, name in hashes},
}
partial = evidence / "result.json.partial"
partial.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
os.replace(partial, evidence / "result.json")
print(json.dumps(result, indent=2))
sys.exit(0 if passed else 1)
EOF
