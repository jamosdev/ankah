cmake_minimum_required(VERSION 3.20)
project(ankah LANGUAGES C CXX)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(ANKAH_WASM_SOLVER "Build the browser WebAssembly solver" ON)
option(ANKAH_STRICT_WARNINGS "Treat project compiler warnings as errors" OFF)
option(ANKAH_STATIC_LINUX "Link the Linux executable statically" OFF)
if(WIN32)
  set(ANKAH_BUNDLED_DEFAULT ON)
else()
  set(ANKAH_BUNDLED_DEFAULT OFF)
endif()
option(ANKAH_BUNDLED_RUNTIME_DEPS "Build libuv and Mbed TLS from pinned sources"
  ${ANKAH_BUNDLED_DEFAULT})
set(ANKAH_TEST_RUNNER "" CACHE STRING "Runner used for cross compiled integration tests")
if(ANKAH_WASM_SOLVER)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  find_program(ANKAH_WASM_CLANG NAMES clang REQUIRED)
  find_program(ANKAH_WASM_LLD NAMES wasm-ld REQUIRED)
  set(ANKAH_WASM_FILE "${CMAKE_CURRENT_BINARY_DIR}/browser_pow.wasm")
  set(ANKAH_WASM_HEADER "${CMAKE_CURRENT_BINARY_DIR}/browser_pow_data.h")
  add_custom_command(OUTPUT "${ANKAH_WASM_FILE}"
    COMMAND "${ANKAH_WASM_CLANG}" --target=wasm32-unknown-unknown -O3
      -ffreestanding -fno-builtin -nostdlib -Wl,--no-entry
      -Wl,--export=nonce_buffer -Wl,--export=search_batch
      -Wl,--export-memory -Wl,--strip-all
      -o "${ANKAH_WASM_FILE}" "${CMAKE_CURRENT_SOURCE_DIR}/src/browser_pow.c"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/browser_pow.c"
    VERBATIM)
  add_custom_command(OUTPUT "${ANKAH_WASM_HEADER}"
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/build_wasm_asset.py"
      "${ANKAH_WASM_FILE}" "${ANKAH_WASM_HEADER}"
    DEPENDS "${ANKAH_WASM_FILE}" "${CMAKE_CURRENT_SOURCE_DIR}/build_wasm_asset.py"
    VERBATIM)
  add_custom_target(ankah-browser-pow DEPENDS "${ANKAH_WASM_HEADER}")
endif()
include(FetchContent)
include(ExternalProject)
set(LLHTTP_BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(LLHTTP_BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
FetchContent_Declare(llhttp
  URL https://github.com/nodejs/llhttp/archive/refs/tags/release/v9.4.3.tar.gz
  URL_HASH SHA256=1eb813c7437b31a87496a1cd3ed79f00746720f5e7e29c79b42c02cb69f36c39
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(llhttp)
if(ANKAH_BUNDLED_RUNTIME_DEPS)
  set(ENABLE_LIB_ONLY ON CACHE BOOL "" FORCE)
  set(ENABLE_FAILMALLOC OFF CACHE BOOL "" FORCE)
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
  set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
  FetchContent_Declare(nghttp2
    URL https://github.com/nghttp2/nghttp2/releases/download/v1.70.0/nghttp2-1.70.0.tar.xz
    URL_HASH SHA256=e05cb1388eaca3830aded4ccf20044b6e1ac1a61411dcca11b0437c4285c8bc2
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(nghttp2)
  set(ANKAH_NGHTTP2 nghttp2_static)
else()
  find_path(NGHTTP2_INCLUDE_DIR nghttp2/nghttp2.h REQUIRED)
  find_library(NGHTTP2_LIBRARY nghttp2 REQUIRED)
  set(ANKAH_NGHTTP2 ${NGHTTP2_LIBRARY})
endif()
FetchContent_Declare(qrcodegen
  URL https://github.com/nayuki/QR-Code-generator/archive/3c6d0b3cefb4e049dc337e82237c9644399716a8.tar.gz
  URL_HASH SHA256=ea6326674b89e3af6d055dac722d5d03ffd3a1d3edb5acd8d691a8b89236907b
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(qrcodegen)
FetchContent_Declare(stb
  URL https://github.com/nothings/stb/archive/2c980bb59875b0d32144a71867fbdebb2f77cd20.tar.gz
  URL_HASH SHA256=9a955b1b49a4410088a2e0ee2a9c057c3c907d0c1d75454144cb980aca0ba515
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(stb)
add_library(ankah_qr STATIC ${qrcodegen_SOURCE_DIR}/c/qrcodegen.c src/qr.c)
target_include_directories(ankah_qr PRIVATE ${qrcodegen_SOURCE_DIR}/c ${stb_SOURCE_DIR})
target_include_directories(ankah_qr PUBLIC include)
add_library(ankah_png_vendor STATIC
  third_party/exoquant/exoquant.c third_party/lodepng/lodepng.c)
target_include_directories(ankah_png_vendor PRIVATE src)
target_include_directories(ankah_png_vendor SYSTEM PUBLIC
  third_party/exoquant third_party/lodepng)
target_compile_definitions(ankah_png_vendor PUBLIC
  LODEPNG_NO_COMPILE_ALLOCATORS LODEPNG_NO_COMPILE_DISK)
add_library(ankah_png STATIC src/png_optimizer.c src/png_memory.c)
target_include_directories(ankah_png PUBLIC src)
target_link_libraries(ankah_png PRIVATE ankah_png_vendor)
if(UNIX)
  target_link_libraries(ankah_png_vendor PUBLIC m)
endif()
add_library(ankah_pow STATIC src/pow.c)
target_include_directories(ankah_pow PUBLIC include)
if(ANKAH_BUNDLED_RUNTIME_DEPS)
  set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
  set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
  set(USE_SHARED_MBEDTLS_LIBRARY OFF CACHE BOOL "" FORCE)
  set(USE_STATIC_MBEDTLS_LIBRARY ON CACHE BOOL "" FORCE)
  FetchContent_Declare(mbedtls
    URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.7/mbedtls-3.6.7.tar.bz2
    URL_HASH SHA256=a7e8bcbec0e6f761b4af24f25677626b35f762f68eef79c08677a363212d11f6
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(mbedtls)
  set(ANKAH_MBEDCRYPTO mbedcrypto)
  set(ANKAH_MBEDTLS_TLS mbedtls mbedx509)
else()
  find_path(MBEDTLS_INCLUDE_DIR mbedtls/ssl.h REQUIRED)
  find_library(MBEDCRYPTO_LIBRARY mbedcrypto REQUIRED)
  find_library(MBEDTLS_LIBRARY mbedtls REQUIRED)
  find_library(MBEDX509_LIBRARY mbedx509 REQUIRED)
  target_include_directories(ankah_pow PRIVATE ${MBEDTLS_INCLUDE_DIR})
  set(ANKAH_MBEDCRYPTO ${MBEDCRYPTO_LIBRARY})
  set(ANKAH_MBEDTLS_TLS ${MBEDTLS_LIBRARY} ${MBEDX509_LIBRARY})
endif()
target_link_libraries(ankah_pow PUBLIC ${ANKAH_MBEDCRYPTO})

set(ANKAH_H3_SOURCE_DIR "${CMAKE_CURRENT_BINARY_DIR}/h3_sources")
set(ANKAH_H3_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/h3_build")
foreach(name aws_lc ngtcp2 nghttp3)
  file(MAKE_DIRECTORY "${ANKAH_H3_SOURCE_DIR}/${name}")
endforeach()
set(ANKAH_H3_CMAKE_ARGS
  -DCMAKE_BUILD_TYPE=Release
  -DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}
  -DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}
  -DCMAKE_SYSTEM_NAME=${CMAKE_SYSTEM_NAME}
  -DCMAKE_SYSTEM_PROCESSOR=${CMAKE_SYSTEM_PROCESSOR}
  -DCMAKE_OSX_ARCHITECTURES=${CMAKE_OSX_ARCHITECTURES}
  -DCMAKE_OSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET})
if(CMAKE_TOOLCHAIN_FILE)
  get_filename_component(ANKAH_H3_TOOLCHAIN_FILE "${CMAKE_TOOLCHAIN_FILE}"
    ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
  list(APPEND ANKAH_H3_CMAKE_ARGS
    -DCMAKE_TOOLCHAIN_FILE=${ANKAH_H3_TOOLCHAIN_FILE})
endif()
if(MINGW)
  find_program(ANKAH_NASM nasm REQUIRED)
  list(APPEND ANKAH_H3_CMAKE_ARGS
    -DCMAKE_ASM_NASM_COMPILER=${ANKAH_NASM})
endif()
set(ANKAH_AWS_SSL "${ANKAH_H3_BUILD_DIR}/aws_lc/ssl/libssl.a")
set(ANKAH_AWS_CRYPTO "${ANKAH_H3_BUILD_DIR}/aws_lc/crypto/libcrypto.a")
set(ANKAH_NGTCP2 "${ANKAH_H3_BUILD_DIR}/ngtcp2/lib/libngtcp2.a")
set(ANKAH_NGTCP2_CRYPTO
  "${ANKAH_H3_BUILD_DIR}/ngtcp2/crypto/boringssl/libngtcp2_crypto_boringssl.a")
set(ANKAH_NGHTTP3 "${ANKAH_H3_BUILD_DIR}/nghttp3/lib/libnghttp3.a")
ExternalProject_Add(ankah_aws_lc
  URL https://github.com/aws/aws-lc/archive/refs/tags/v5.4.0.tar.gz
  URL_HASH SHA256=ef310fdb20a4172a357ab60a1adb217b21aceb34f02e29758edec5a02b1bcc0f
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  SOURCE_DIR "${ANKAH_H3_SOURCE_DIR}/aws_lc"
  BINARY_DIR "${ANKAH_H3_BUILD_DIR}/aws_lc"
  CMAKE_ARGS ${ANKAH_H3_CMAKE_ARGS} -DBUILD_SHARED_LIBS=OFF
    -DBUILD_TESTING=OFF -DDISABLE_GO=ON -DDISABLE_PERL=ON
  BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --target ssl crypto
  BUILD_BYPRODUCTS "${ANKAH_AWS_SSL}" "${ANKAH_AWS_CRYPTO}"
  INSTALL_COMMAND "")
ExternalProject_Add(ankah_ngtcp2
  DEPENDS ankah_aws_lc
  URL https://github.com/ngtcp2/ngtcp2/releases/download/v1.25.0/ngtcp2-1.25.0.tar.xz
  URL_HASH SHA256=2a34d2484ba17847a5d11965704e9dd0fac4c6d8efc75ffe1ec7de66d8c6b6fb
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  SOURCE_DIR "${ANKAH_H3_SOURCE_DIR}/ngtcp2"
  BINARY_DIR "${ANKAH_H3_BUILD_DIR}/ngtcp2"
  CMAKE_ARGS ${ANKAH_H3_CMAKE_ARGS} -DENABLE_LIB_ONLY=ON
    -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF -DENABLE_OPENSSL=OFF
    -DENABLE_BORINGSSL=ON -DBUILD_TESTING=OFF
    -DBORINGSSL_INCLUDE_DIR=${ANKAH_H3_SOURCE_DIR}/aws_lc/include
    -DBORINGSSL_LIBRARIES=${ANKAH_AWS_SSL}
  BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR>
    --target ngtcp2_static ngtcp2_crypto_boringssl_static
  BUILD_BYPRODUCTS "${ANKAH_NGTCP2}" "${ANKAH_NGTCP2_CRYPTO}"
  INSTALL_COMMAND "")
ExternalProject_Add(ankah_nghttp3
  URL https://github.com/ngtcp2/nghttp3/releases/download/v1.18.0/nghttp3-1.18.0.tar.xz
  URL_HASH SHA256=aad782c23d3f01bd4bb52c8bac7a553b631ef8115fd1612703df6183449fef19
  DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  SOURCE_DIR "${ANKAH_H3_SOURCE_DIR}/nghttp3"
  BINARY_DIR "${ANKAH_H3_BUILD_DIR}/nghttp3"
  CMAKE_ARGS ${ANKAH_H3_CMAKE_ARGS} -DENABLE_LIB_ONLY=ON
    -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF -DBUILD_TESTING=OFF
  BUILD_COMMAND ${CMAKE_COMMAND} --build <BINARY_DIR> --target nghttp3_static
  BUILD_BYPRODUCTS "${ANKAH_NGHTTP3}"
  INSTALL_COMMAND "")
find_program(ANKAH_GPERF NAMES gperf)
set(ANKAH_HEADER_INPUT "src/header_names.gperf")
set(ANKAH_HEADER_OUTPUT "${CMAKE_CURRENT_SOURCE_DIR}/src/header_names_gperf.c")
add_custom_target(regenerate-header-names
  COMMAND "${CMAKE_COMMAND}"
    "-DANKAH_GPERF=${ANKAH_GPERF}"
    "-DANKAH_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
    "-DANKAH_HEADER_INPUT=${ANKAH_HEADER_INPUT}"
    "-DANKAH_HEADER_OUTPUT=${ANKAH_HEADER_OUTPUT}"
    "-DANKAH_HEADER_TEMP=${CMAKE_CURRENT_BINARY_DIR}/header_names_gperf.regenerate.tmp"
    -DANKAH_HEADER_MODE=regenerate
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_header_names.cmake"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${ANKAH_HEADER_INPUT}"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_header_names.cmake"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Regenerating HTTP header classifier"
  VERBATIM)
add_custom_target(verify-header-names
  COMMAND "${CMAKE_COMMAND}"
    "-DANKAH_GPERF=${ANKAH_GPERF}"
    "-DANKAH_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
    "-DANKAH_HEADER_INPUT=${ANKAH_HEADER_INPUT}"
    "-DANKAH_HEADER_OUTPUT=${ANKAH_HEADER_OUTPUT}"
    "-DANKAH_HEADER_TEMP=${CMAKE_CURRENT_BINARY_DIR}/header_names_gperf.verify.tmp"
    -DANKAH_HEADER_MODE=verify
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_header_names.cmake"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${ANKAH_HEADER_INPUT}"
    "${ANKAH_HEADER_OUTPUT}"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_header_names.cmake"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Verifying HTTP header classifier"
  VERBATIM)
set(ANKAH_LANGUAGE_INPUT "src/language_names.gperf")
set(ANKAH_LANGUAGE_OUTPUT "${CMAKE_CURRENT_SOURCE_DIR}/src/language_names_gperf.c")
add_custom_target(regenerate-language-names
  COMMAND "${CMAKE_COMMAND}"
    "-DANKAH_GPERF=${ANKAH_GPERF}"
    "-DANKAH_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
    "-DANKAH_LANGUAGE_INPUT=${ANKAH_LANGUAGE_INPUT}"
    "-DANKAH_LANGUAGE_OUTPUT=${ANKAH_LANGUAGE_OUTPUT}"
    "-DANKAH_LANGUAGE_TEMP=${CMAKE_CURRENT_BINARY_DIR}/language_names_gperf.regenerate.tmp"
    -DANKAH_LANGUAGE_MODE=regenerate
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_language_names.cmake"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${ANKAH_LANGUAGE_INPUT}"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_language_names.cmake"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Regenerating language registry"
  VERBATIM)
add_custom_target(verify-language-names
  COMMAND "${CMAKE_COMMAND}"
    "-DANKAH_GPERF=${ANKAH_GPERF}"
    "-DANKAH_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
    "-DANKAH_LANGUAGE_INPUT=${ANKAH_LANGUAGE_INPUT}"
    "-DANKAH_LANGUAGE_OUTPUT=${ANKAH_LANGUAGE_OUTPUT}"
    "-DANKAH_LANGUAGE_TEMP=${CMAKE_CURRENT_BINARY_DIR}/language_names_gperf.verify.tmp"
    -DANKAH_LANGUAGE_MODE=verify
    -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_language_names.cmake"
  DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${ANKAH_LANGUAGE_INPUT}"
    "${ANKAH_LANGUAGE_OUTPUT}"
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/regenerate_language_names.cmake"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Verifying language registry"
  VERBATIM)
add_library(ankah_header_names STATIC src/header_names.c src/header_names_gperf.c)
target_include_directories(ankah_header_names PUBLIC include)
target_include_directories(ankah_header_names PRIVATE src)
add_library(ankah_language STATIC src/language.c src/language_names_gperf.c)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  set_source_files_properties(src/language_names_gperf.c PROPERTIES
    COMPILE_OPTIONS -Wno-unused-parameter)
endif()
target_include_directories(ankah_language PUBLIC include)
target_include_directories(ankah_language PRIVATE src)
target_link_libraries(ankah_language PUBLIC ankah_header_names)
add_library(ankah_http STATIC src/http.c)
target_include_directories(ankah_http PUBLIC include)
target_link_libraries(ankah_http PUBLIC llhttp_static ankah_header_names)
if(ANKAH_BUNDLED_RUNTIME_DEPS)
  set(LIBUV_BUILD_SHARED OFF CACHE BOOL "" FORCE)
  set(LIBUV_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(LIBUV_BUILD_BENCH OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(libuv
    URL https://dist.libuv.org/dist/v1.52.1/libuv-v1.52.1.tar.gz
    URL_HASH SHA256=66d511b9e6e334c0e62279eb234fbfb2b3110b1479c09b95b44c7afca8cff9e7
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(libuv)
  set(ANKAH_LIBUV uv_a)
  if(MINGW AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
    target_compile_options(uv_a PRIVATE -Wno-error=incompatible-pointer-types)
  endif()
else()
  find_path(LIBUV_INCLUDE_DIR uv.h REQUIRED)
  find_library(LIBUV_LIBRARY uv REQUIRED)
  set(ANKAH_LIBUV ${LIBUV_LIBRARY})
endif()
add_executable(ankah src/main.c src/admission.c src/rate.c src/crawler.c src/static.c src/session.c src/files.c
  src/disk_writer.c
  src/link.c
  src/proxy.c src/host.c src/frontend.c src/h3_frontend.cpp src/stats.c src/abuse_policy.c
  src/dots.c src/dots_policy.c)
add_dependencies(ankah ankah_ngtcp2 ankah_nghttp3)
target_include_directories(ankah PRIVATE
  "${ANKAH_H3_SOURCE_DIR}/ngtcp2/lib/includes"
  "${ANKAH_H3_SOURCE_DIR}/ngtcp2/crypto/includes"
  "${ANKAH_H3_SOURCE_DIR}/nghttp3/lib/includes"
  "${ANKAH_H3_SOURCE_DIR}/aws_lc/include")
target_compile_definitions(ankah PRIVATE NGTCP2_STATICLIB NGHTTP3_STATICLIB)
if(ANKAH_WASM_SOLVER)
  add_dependencies(ankah ankah-browser-pow)
  target_include_directories(ankah PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
  target_compile_definitions(ankah PRIVATE ANKAH_HAS_WASM=1)
else()
  target_compile_definitions(ankah PRIVATE ANKAH_HAS_WASM=0)
endif()
if(NOT ANKAH_BUNDLED_RUNTIME_DEPS)
  target_include_directories(ankah PRIVATE ${LIBUV_INCLUDE_DIR} ${MBEDTLS_INCLUDE_DIR}
    ${NGHTTP2_INCLUDE_DIR})
endif()
if(UNIX)
  target_compile_definitions(ankah PRIVATE _POSIX_C_SOURCE=200809L)
endif()
target_link_libraries(ankah PRIVATE ankah_http ankah_pow ankah_qr ankah_png ${ANKAH_LIBUV}
  ${ANKAH_MBEDTLS_TLS} ${ANKAH_NGHTTP2} ankah_language
  ${ANKAH_NGTCP2_CRYPTO} ${ANKAH_NGTCP2} ${ANKAH_NGHTTP3}
  ${ANKAH_AWS_SSL} ${ANKAH_AWS_CRYPTO})
if(WIN32)
  target_link_libraries(ankah PRIVATE ws2_32 bcrypt crypt32 winpthread)
  if(MINGW)
    # Select C99 printf semantics even when the target defaults to MSVCRT.
    target_compile_definitions(ankah PRIVATE __USE_MINGW_ANSI_STDIO=1)
    # Use the MinGW header's GNU format annotations, not GCC's MSVCRT builtins.
    # Format/type warnings remain enabled on the annotated declarations.
    target_compile_options(ankah PRIVATE -fno-builtin-printf -fno-builtin-fprintf
      -fno-builtin-snprintf -fno-builtin-vsnprintf)
  endif()
  target_link_options(ankah PRIVATE -static -static-libgcc -static-libstdc++)
endif()
if(ANKAH_STATIC_LINUX)
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "ANKAH_STATIC_LINUX requires Linux")
  endif()
  target_link_options(ankah PRIVATE -static)
endif()
add_executable(ankah-pow tests/pow_test.c)
target_link_libraries(ankah-pow PRIVATE ankah_pow)
add_executable(ankah-http tests/http_test.c)
target_link_libraries(ankah-http PRIVATE ankah_http)
add_executable(ankah-header-names tests/header_names_test.c)
target_include_directories(ankah-header-names PRIVATE src)
target_link_libraries(ankah-header-names PRIVATE ankah_header_names)
add_executable(ankah-language tests/language_test.c)
target_include_directories(ankah-language PRIVATE src)
target_link_libraries(ankah-language PRIVATE ankah_language)
add_executable(ankah-session tests/session_test.c src/session.c src/files.c)
target_link_libraries(ankah-session PRIVATE ankah_pow)
if(UNIX)
  add_executable(ankah-storage tests/storage_test.c src/disk_writer.c
    src/session.c src/files.c)
  target_include_directories(ankah-storage PRIVATE src)
  target_compile_definitions(ankah-storage PRIVATE _POSIX_C_SOURCE=200809L
    ANKAH_STORAGE_TEST)
  target_link_libraries(ankah-storage PRIVATE ankah_pow ${ANKAH_LIBUV})
  if(NOT ANKAH_BUNDLED_RUNTIME_DEPS)
    target_include_directories(ankah-storage PRIVATE ${LIBUV_INCLUDE_DIR})
  endif()
endif()
if(UNIX)
  target_compile_definitions(ankah-session PRIVATE _POSIX_C_SOURCE=200809L)
endif()
add_executable(ankah-admission-collection tests/admission_collection_test.c src/admission.c)
target_include_directories(ankah-admission-collection PRIVATE include)
add_executable(ankah-rate tests/rate_test.c src/rate.c)
add_executable(ankah-png tests/png_optimizer_test.c)
target_link_libraries(ankah-png PRIVATE ankah_png ankah_png_vendor)
target_include_directories(ankah-rate PRIVATE src)
add_executable(ankah-stats tests/stats_test.c src/stats.c src/files.c)
target_include_directories(ankah-stats PRIVATE include)
target_link_libraries(ankah-stats PRIVATE ankah_pow)
add_executable(ankah-proxy tests/proxy_test.c src/proxy.c)
target_include_directories(ankah-proxy PRIVATE include)
add_executable(ankah-abuse-policy tests/abuse_policy_test.c src/abuse_policy.c)
target_include_directories(ankah-abuse-policy PRIVATE src)
add_executable(ankah-dots-policy tests/dots_policy_test.c src/dots_policy.c)
target_include_directories(ankah-dots-policy PRIVATE src)
add_executable(ankah-upload-policy tests/upload_policy_test.c)
target_include_directories(ankah-upload-policy PRIVATE src)
if(UNIX)
  target_compile_definitions(ankah-proxy PRIVATE _POSIX_C_SOURCE=200809L)
  target_compile_definitions(ankah-stats PRIVATE _POSIX_C_SOURCE=200809L)
endif()
if(NOT ANKAH_BUNDLED_RUNTIME_DEPS)
  target_include_directories(ankah-proxy PRIVATE ${LIBUV_INCLUDE_DIR})
endif()
target_link_libraries(ankah-proxy PRIVATE ${ANKAH_LIBUV} ankah_header_names)
set(ANKAH_PROJECT_TARGETS ankah ankah-admission-collection ankah-pow ankah-http ankah-session ankah-rate ankah-proxy
  ankah-upload-policy ankah-dots-policy
  ankah-stats ankah-header-names ankah-language ankah_qr ankah_pow ankah_http
  ankah_header_names ankah_language ankah_png ankah-png)
if(UNIX)
  list(APPEND ANKAH_PROJECT_TARGETS ankah-storage)
endif()
if(ANKAH_STRICT_WARNINGS AND CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  foreach(target IN LISTS ANKAH_PROJECT_TARGETS)
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endforeach()
endif()
if(MINGW)
  target_compile_definitions(ankah PRIVATE _WIN32_WINNT=0x0A00)
  foreach(target ankah ankah-pow ankah-http ankah-session ankah-proxy ankah-stats ankah-png)
    target_link_options(${target} PRIVATE -static -static-libgcc)
  endforeach()
endif()
enable_testing()
add_test(NAME png_optimizer COMMAND ankah-png)
add_test(NAME pow COMMAND ankah-pow)
add_test(NAME http COMMAND ankah-http)
add_test(NAME header_names COMMAND ankah-header-names)
add_test(NAME language COMMAND ankah-language)
add_test(NAME session COMMAND ankah-session)
if(UNIX)
  foreach(case building queued pending priority snapshot-sync journal-sync repair oversized cap unknown-slot append-poison)
    add_test(NAME storage_${case} COMMAND ankah-storage ${case})
  endforeach()
endif()
add_test(NAME admission_collection COMMAND ankah-admission-collection)
add_test(NAME rate COMMAND ankah-rate)
add_test(NAME proxy COMMAND ankah-proxy)
add_test(NAME upload_policy COMMAND ankah-upload-policy)
add_test(NAME abuse_policy COMMAND ankah-abuse-policy)
add_test(NAME dots_policy COMMAND ankah-dots-policy)
add_test(NAME stats COMMAND ankah-stats)
if(NOT Python3_Interpreter_FOUND)
  find_package(Python3 COMPONENTS Interpreter)
endif()
if(Python3_Interpreter_FOUND)
  set(ANKAH_PYTHON_TEST_COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/process_support.py)
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(ankah-crawler-dns-fixture SHARED tests/crawler_dns_fixture.c)
    target_link_libraries(ankah-crawler-dns-fixture PRIVATE ${CMAKE_DL_LIBS})
    set(ANKAH_CRAWLER_DNS_FIXTURE $<TARGET_FILE:ankah-crawler-dns-fixture>)
  else()
    set(ANKAH_CRAWLER_DNS_FIXTURE "")
  endif()
  set(ANKAH_MASCOT_WORKER_FIXTURE "")
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANKAH_STATIC_LINUX AND
      NOT ANKAH_BUNDLED_RUNTIME_DEPS)
    add_library(ankah-mascot-worker-fixture SHARED tests/mascot_worker_fixture.c)
    target_include_directories(ankah-mascot-worker-fixture PRIVATE ${LIBUV_INCLUDE_DIR})
    target_link_libraries(ankah-mascot-worker-fixture PRIVATE ${CMAKE_DL_LIBS})
    set(ANKAH_MASCOT_WORKER_FIXTURE $<TARGET_FILE:ankah-mascot-worker-fixture>)
  endif()
  add_test(NAME mascot COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/mascot_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR} ${ANKAH_MASCOT_WORKER_FIXTURE})
  add_test(NAME admission COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/admission_test.py
    $<TARGET_FILE:ankah> ${ANKAH_CRAWLER_DNS_FIXTURE})
  add_test(NAME cache COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/cache_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME static COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/static_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR}/build_static_bundle.py
    ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME host_browser COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/host_browser_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR}/build_static_bundle.py
    ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME route_policy COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/route_policy_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR}/build_static_bundle.py
    ${CMAKE_CURRENT_SOURCE_DIR} --exclude case_policy_deadlines_and_backend_recovery)
  add_test(NAME route_policy_deadlines COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/route_policy_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR}/build_static_bundle.py
    ${CMAKE_CURRENT_SOURCE_DIR} case_policy_deadlines_and_backend_recovery)
  set_tests_properties(route_policy_deadlines PROPERTIES LABELS timing)
  add_test(NAME continuation COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/continuation_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME links COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/link_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME platform COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/platform_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME tls_http2 COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/tls_http2_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME dashboard COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/dashboard_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME health COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/health_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR}/build_static_bundle.py
    ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME language_integration COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/language_integration_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME upload COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/upload_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME refusal_linger COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/refusal_linger_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  set_tests_properties(refusal_linger PROPERTIES LABELS timing)
  add_test(NAME tus COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/tus_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME shutdown COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/shutdown_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME abuse_integration COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/abuse_integration_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME dots_integration COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/dots_integration_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME admission_diagnostics COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/admission_diagnostics_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME configuration COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/configuration_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  add_test(NAME port_harness COMMAND ${ANKAH_PYTHON_TEST_COMMAND}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/port_harness_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR})
  if(CMAKE_CROSSCOMPILING)
    set_tests_properties(admission cache static host_browser route_policy route_policy_deadlines continuation links platform tls_http2 dashboard mascot health
      language_integration upload refusal_linger tus shutdown abuse_integration dots_integration configuration admission_diagnostics port_harness PROPERTIES
      ENVIRONMENT "ANKAH_TEST_RUNNER=${ANKAH_TEST_RUNNER};ANKAH_TEST_WINDOWS_PATHS=1")
  endif()
endif()
if(ANKAH_WASM_SOLVER)
  find_program(ANKAH_NODE NAMES node nodejs)
  if(ANKAH_NODE)
    add_test(NAME browser_pow COMMAND "${ANKAH_NODE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/tests/browser_pow_test.js" "${ANKAH_WASM_FILE}"
      "${CMAKE_CURRENT_SOURCE_DIR}/pow-worker.js")
  endif()
endif()

install(TARGETS ankah RUNTIME DESTINATION . COMPONENT ankah_runtime)
install(FILES LICENSE docs/release-packages.md DESTINATION . COMPONENT ankah_runtime)
install(FILES
  ankah.png
  particles.min.js
  particlejs.json
  challenge.js
  solver.py
  challenge-polyglot.txt
  phone-scan.png
  pow-worker.js
  DESTINATION assets COMPONENT ankah_runtime)
install(FILES dashboard/index.html dashboard/dashboard.css dashboard/dashboard.js
  dashboard/d3-subset.min.js DESTINATION assets/dashboard COMPONENT ankah_runtime)
if(WIN32)
  install(FILES docs/windows.md DESTINATION . RENAME README-WINDOWS.md
    COMPONENT ankah_runtime)
endif()
install(FILES docs/admission.md DESTINATION . COMPONENT ankah_runtime)
install(FILES docs/dashboard.md DESTINATION . RENAME DASHBOARD.md
  COMPONENT ankah_runtime)
install(FILES docs/tls-and-proxies.md DESTINATION . RENAME TLS-AND-PROXIES.md
  COMPONENT ankah_runtime)
install(FILES docs/monitoring.md DESTINATION . RENAME MONITORING.md
  COMPONENT ankah_runtime)
install(FILES PARTICLES_LICENSE.md DESTINATION notices COMPONENT ankah_runtime)
install(FILES D3_LICENSE.md DESTINATION notices COMPONENT ankah_runtime)
install(FILES third_party/exoquant/LICENSE
  DESTINATION notices/exoquant COMPONENT ankah_runtime)
install(FILES third_party/lodepng/LICENSE
  DESTINATION notices/lodepng COMPONENT ankah_runtime)
install(FILES
  ${llhttp_SOURCE_DIR}/LICENSE-MIT
  DESTINATION notices RENAME llhttp-LICENSE.txt COMPONENT ankah_runtime)
install(FILES
  ${qrcodegen_SOURCE_DIR}/Readme.markdown
  DESTINATION notices RENAME qrcodegen-NOTICE.md COMPONENT ankah_runtime)
install(FILES
  ${stb_SOURCE_DIR}/LICENSE
  DESTINATION notices RENAME stb-LICENSE.txt COMPONENT ankah_runtime)
install(FILES
  "${ANKAH_H3_SOURCE_DIR}/aws_lc/LICENSE"
  DESTINATION notices RENAME aws-lc-LICENSE.txt COMPONENT ankah_runtime)
install(FILES
  "${ANKAH_H3_SOURCE_DIR}/ngtcp2/COPYING"
  DESTINATION notices RENAME ngtcp2-LICENSE.txt COMPONENT ankah_runtime)
install(FILES
  "${ANKAH_H3_SOURCE_DIR}/nghttp3/COPYING"
  DESTINATION notices RENAME nghttp3-LICENSE.txt COMPONENT ankah_runtime)
if(ANKAH_BUNDLED_RUNTIME_DEPS)
  install(FILES
    ${mbedtls_SOURCE_DIR}/LICENSE
    DESTINATION notices RENAME mbedtls-LICENSE.txt COMPONENT ankah_runtime)
  install(FILES
    ${nghttp2_SOURCE_DIR}/COPYING
    DESTINATION notices RENAME nghttp2-LICENSE.txt COMPONENT ankah_runtime)
  install(FILES
    ${libuv_SOURCE_DIR}/LICENSE
    DESTINATION notices RENAME libuv-LICENSE.txt COMPONENT ankah_runtime)
  install(FILES
    ${libuv_SOURCE_DIR}/LICENSE-extra
    DESTINATION notices RENAME libuv-LICENSE-extra.txt COMPONENT ankah_runtime)
endif()

if(NOT WIN32)
  set(virtual_host_deadline_cases
    Gateway.test_absolute_upload_deadline
    Gateway.test_interim_responses_do_not_extend_deadline
    Gateway.test_h2_partial_second_header_deadline
    Gateway.test_tls_and_header_absolute_deadlines)
  set(virtual_host_exclusions)
  foreach(case IN LISTS virtual_host_deadline_cases)
    list(APPEND virtual_host_exclusions --exclude ${case})
  endforeach()
  add_test(NAME virtual_hosts COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/virtual_host_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR} ${virtual_host_exclusions})
  add_test(NAME virtual_hosts_deadlines COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/virtual_host_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR} ${virtual_host_deadline_cases})
  set_tests_properties(virtual_hosts virtual_hosts_deadlines PROPERTIES TIMEOUT 180)
  set_tests_properties(virtual_hosts_deadlines PROPERTIES LABELS timing)
endif()

if(WIN32)
  add_executable(ankah-windows-process tests/windows_process.c)
  target_link_options(ankah-windows-process PRIVATE -static)
  add_executable(ankah-private-file tests/private_file_test.c src/files.c)
  target_include_directories(ankah-private-file PRIVATE include)
  target_link_libraries(ankah-private-file PRIVATE advapi32)
  foreach(target ankah ankah-session ankah-stats)
    target_link_libraries(${target} PRIVATE advapi32)
  endforeach()
endif()

add_executable(ankah-host-policy tests/host_policy_test.c src/host.c src/static.c src/files.c)
target_include_directories(ankah-host-policy PRIVATE include)
target_link_libraries(ankah-host-policy PRIVATE ankah_pow)
if(WIN32)
  target_link_libraries(ankah-host-policy PRIVATE advapi32)
else()
  target_compile_definitions(ankah-host-policy PRIVATE _POSIX_C_SOURCE=200809L)
endif()
add_test(NAME host_policy COMMAND ankah-host-policy)

if(NOT WIN32)
  add_test(NAME gateway_real_deadlines COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/virtual_host_test.py
    $<TARGET_FILE:ankah> ${CMAKE_CURRENT_SOURCE_DIR} Gateway.real_upload_processing)
  set_tests_properties(gateway_real_deadlines PROPERTIES TIMEOUT 140 LABELS timing)
endif()
