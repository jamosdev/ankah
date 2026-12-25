# Windows x64 builds

Ankah can be cross compiled for 64 bit Windows with MinGW. The Windows build
uses pinned static copies of libuv, Mbed TLS, and nghttp2, so the executable
does not need compiler runtime DLLs. Windows system DLLs are still used.

From a Linux checkout with MinGW, CMake, Clang, LLD, Python, Node, curl, and
OpenSSL installed:

```sh
cmake -S . -B build-windows -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mingw-w64-x86_64.cmake
cmake --build build-windows
```

The Python test runner also needs `Brotli==1.2.0` and `hpack==4.2.0`, or
the distribution's `python3-brotli` and `python3-hpack` packages.

Clang and LLD build the browser WebAssembly solver on the build host. Set
`-DANKAH_WASM_SOLVER=OFF` when those tools are unavailable.

## Test with Wine

Set a 64 bit Wine prefix and tell CMake which runner should execute target
programs:

```sh
export WINEARCH=win64
export WINEPREFIX="$PWD/.wine-ankah"
export WINEDEBUG=-all
wineboot --init
cmake -S . -B build-windows -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mingw-w64-x86_64.cmake \
  -DCMAKE_CROSSCOMPILING_EMULATOR="$(command -v wine)" \
  -DANKAH_TEST_RUNNER="$(command -v wine)"
cmake --build build-windows
ctest --test-dir build-windows --output-on-failure --timeout 180
```

The test launcher translates asset, secret, statistics, static bundle,
certificate, and key paths into the default Wine `Z:` drive. Native Windows
use accepts normal Windows paths.

Wine is a convenience for checking a cross build. Its sockets, processes, and
console signals differ from those of Windows, so a pass under Wine does not
replace the native check below.

## Test natively

`scripts/test-windows-native.sh` builds the checked out commit on Windows and
runs every test against that executable. It needs 64 bit Windows and MSYS2,
and it runs from the MSYS2 UCRT64 shell.

Install these first:

- The UCRT64 packages for GCC, CMake, Ninja, NASM, Node, OpenSSL, and curl,
  and Git. The first `curl` on `PATH` must support HTTP/2. The one in
  `C:\Windows\System32` does not.
- A Windows build of Python 3, such as the one from python.org. The MSYS2
  Python does not work here. The script creates its own virtual environment
  and installs `Brotli` and `hpack` in it.
- Clang with a WebAssembly target, and `wasm-ld`. The Emscripten SDK has both
  in `upstream/bin`.

The script needs network access for the Python packages and the pinned CMake
sources. Commit your changes first, because it refuses to test a checkout with
modified files. Then name the three tools and run it:

```sh
export ANKAH_NATIVE_PYTHON=C:/path/to/python.exe
export ANKAH_WASM_CLANG=C:/path/to/emsdk/upstream/bin/clang.exe
export ANKAH_WASM_LLD=C:/path/to/emsdk/upstream/bin/wasm-ld.exe
sh scripts/test-windows-native.sh
```

It replaces `build/venv` and `build/native`, builds in Release mode, runs all
tests one at a time, and then runs `upload` and `refusal_linger` three more
times. The exit status is 0 when everything passed, 1 when the build or a test
failed, and 2 when the setup is unsuitable. In the last case nothing was built
and the message names the problem.

Each run keeps its logs, the exact commands, and the tool versions in
`build/native-evidence/<time>-<commit>/`. Read `result.json` there first:

- `verdict` is `pass` or `fail` for the commit in `commit`.
- `tests` counts the tests that ran, failed, or were skipped. A skipped test
  counts as a failure.
- `sha256` identifies the two executables that were tested.

The script writes `result.json` last. If the file is missing, the run stopped
before the end and shows nothing about the commit.

This check covers a native build. The published ZIP is a separate cross build
with a different compiler.

## Runtime package

Stage the executable and its browser assets with:

```sh
cmake --install build-windows --component ankah_runtime \
  --prefix package/ankah-windows-x64
```

Keep the `assets` directory beside the executable and pass it explicitly:

```bat
ankah.exe --listen 127.0.0.1:8000 --upstream 127.0.0.1:8001 ^
  --public-origin http://localhost:8000 --secret-file ankah.secret ^
  --assets-dir assets -- python -m uvicorn app:app --port 8001
```

The secret format and all other command line options are the same as on Linux.
`--config path` reads the same `key=value` format described in the main README.
Relative paths in that file are resolved from the configuration file's
directory and normalized to absolute Windows paths.
The latest versioned package is available from the
[GitHub releases page](https://github.com/jamosdev/ankah/releases/latest).
The release pipeline also retains a temporary job artifact for 30 days.
