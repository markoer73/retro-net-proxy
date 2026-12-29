cmake_minimum_required(VERSION 3.20)
project(retro_net_proxy VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)
include(CTest)

find_package(Threads REQUIRED)

# Optional static vendored libcurl (auto-enabled on Windows cross-builds and
# portable Linux release builds so binaries ship with zero third-party DLL/SO
# dependencies; macOS Universal builds default to Apple's system /usr/lib/libcurl).
if(WIN32)
  option(RETRO_PROXY_VENDOR_CURL "Build and statically link vendored libcurl" ON)
else()
  option(RETRO_PROXY_VENDOR_CURL "Build and statically link vendored libcurl" OFF)
endif()
option(RETRO_PROXY_STATIC_RUNTIME "Statically link libgcc/libstdc++ for portable Linux releases" OFF)

# Optional image decoders pinned to the exact same versions & SHA-256 hashes as c64ermu
# (reusing local _deps cache when built inside a c64ermu checkout).
option(RETRO_PROXY_ENABLE_IMAGE_DECODERS "Enable libwebp, stb_image, and NanoSVG decoders" ON)

set(BS_CURL_TARGET "")
set(BS_CURL_EXTRA_DEFS "")
set(BS_CURL_EXTRA_LIBS "")

if(RETRO_PROXY_VENDOR_CURL)
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
  set(BUILD_CURL_EXE OFF CACHE BOOL "" FORCE)
  set(BUILD_LIBCURL_DOCS OFF CACHE BOOL "" FORCE)
  set(BUILD_MISC_DOCS OFF CACHE BOOL "" FORCE)
  set(ENABLE_CURL_MANUAL OFF CACHE BOOL "" FORCE)
  set(BUILD_TESTING_SAVED "${BUILD_TESTING}")
  set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
  set(CURL_USE_PKGCONFIG OFF CACHE BOOL "" FORCE)
  set(CURL_DISABLE_INSTALL ON CACHE BOOL "" FORCE)
  set(CURL_ENABLE_EXPORT_TARGET OFF CACHE BOOL "" FORCE)
  set(CURL_ENABLE_SSL ON CACHE BOOL "" FORCE)
  set(HTTP_ONLY ON CACHE BOOL "" FORCE)
  set(ENABLE_ARES OFF CACHE BOOL "" FORCE)
  set(CURL_ZLIB OFF CACHE BOOL "" FORCE)
  set(CURL_BROTLI OFF CACHE BOOL "" FORCE)
  set(CURL_ZSTD OFF CACHE BOOL "" FORCE)
  set(USE_NGHTTP2 OFF CACHE BOOL "" FORCE)
  set(USE_NGTCP2 OFF CACHE BOOL "" FORCE)
  set(CURL_USE_LIBPSL OFF CACHE BOOL "" FORCE)
  set(CURL_USE_LIBIDN2 OFF CACHE BOOL "" FORCE)
  set(CURL_USE_LIBSSH2 OFF CACHE BOOL "" FORCE)
  set(CURL_USE_LIBSSH OFF CACHE BOOL "" FORCE)
  set(CURL_USE_GSSAPI OFF CACHE BOOL "" FORCE)
  set(USE_LIBPSL OFF CACHE BOOL "" FORCE)
  set(USE_LIBIDN2 OFF CACHE BOOL "" FORCE)
  set(HAVE_PIPE2 OFF CACHE BOOL "" FORCE)
  set(HAVE_EVENTFD OFF CACHE BOOL "" FORCE)
  set(CURL_USE_OPENSSL OFF CACHE BOOL "" FORCE)
  set(CURL_USE_SECTRANSP OFF CACHE BOOL "" FORCE)

  if(WIN32)
    # Windows built-in TLS 1.2/1.3 + Windows Root CA Store (zero extra DLLs or CA files).
    set(CURL_USE_SCHANNEL ON CACHE BOOL "" FORCE)
    set(CURL_USE_MBEDTLS OFF CACHE BOOL "" FORCE)
    list(APPEND BS_CURL_EXTRA_LIBS crypt32 secur32 bcrypt advapi32 iphlpapi)
  else()
    set(CURL_USE_SCHANNEL OFF CACHE BOOL "" FORCE)
    set(CURL_USE_MBEDTLS ON CACHE BOOL "" FORCE)
    set(ENABLE_TESTING OFF CACHE BOOL "" FORCE)
    set(ENABLE_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(MBEDTLS_FATAL_WARNINGS OFF CACHE BOOL "" FORCE)

    set(BS_MBEDTLS_FOUND_SRC "")
    foreach(cand
      "${CMAKE_BINARY_DIR}/_deps/mbedtls-src"
      "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/tests-release/_deps/mbedtls-src"
      "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/sdl-release/_deps/mbedtls-src"
      "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/build/_deps/mbedtls-src"
      "${CMAKE_CURRENT_SOURCE_DIR}/../builds/tests-release/_deps/mbedtls-src"
      "${CMAKE_CURRENT_SOURCE_DIR}/../builds/sdl-release/_deps/mbedtls-src"
      "${CMAKE_CURRENT_SOURCE_DIR}/../build/_deps/mbedtls-src"
    )
      if(EXISTS "${cand}/include/mbedtls/ssl.h")
        set(BS_MBEDTLS_FOUND_SRC "${cand}")
        break()
      endif()
    endforeach()
    if(BS_MBEDTLS_FOUND_SRC)
      FetchContent_Declare(mbedtls SOURCE_DIR "${BS_MBEDTLS_FOUND_SRC}")
    else()
      FetchContent_Declare(
        mbedtls
        URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2
        URL_HASH SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
      )
    endif()
    FetchContent_MakeAvailable(mbedtls)
    foreach(_mt mbedcrypto mbedx509 mbedtls everest p256m)
      if(TARGET ${_mt})
        get_target_property(_malias ${_mt} ALIASED_TARGET)
        if(NOT _malias)
          target_compile_options(${_mt} PRIVATE $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-w>)
        endif()
      endif()
    endforeach()
    set(MBEDTLS_INCLUDE_DIR "${mbedtls_SOURCE_DIR}/include" CACHE STRING "" FORCE)
    set(MBEDTLS_LIBRARY mbedtls CACHE STRING "" FORCE)
    set(MBEDX509_LIBRARY mbedx509 CACHE STRING "" FORCE)
    set(MBEDCRYPTO_LIBRARY mbedcrypto CACHE STRING "" FORCE)
  endif()

  set(BS_CURL_FOUND_SRC "")
  foreach(cand
    "${CMAKE_BINARY_DIR}/_deps/curl-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/tests-release/_deps/curl-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/sdl-release/_deps/curl-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/build/_deps/curl-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/tests-release/_deps/curl-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/sdl-release/_deps/curl-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../build/_deps/curl-src"
  )
    if(EXISTS "${cand}/include/curl/curl.h")
      set(BS_CURL_FOUND_SRC "${cand}")
      break()
    endif()
  endforeach()
  if(BS_CURL_FOUND_SRC)
    FetchContent_Declare(curl SOURCE_DIR "${BS_CURL_FOUND_SRC}")
  else()
    FetchContent_Declare(
      curl
      URL https://github.com/curl/curl/releases/download/curl-8_19_0/curl-8.19.0.tar.gz
      URL_HASH SHA256=2a2c11db4c122691aa23b4363befda1bfd801770bfebf41e1d21cee4f2ab0f71
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
  endif()
  FetchContent_MakeAvailable(curl)
  foreach(_ct libcurl_static libcurl)
    if(TARGET ${_ct})
      get_target_property(_calias ${_ct} ALIASED_TARGET)
      if(NOT _calias)
        target_compile_options(${_ct} PRIVATE $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-w>)
      endif()
    endif()
  endforeach()
  set(BUILD_TESTING "${BUILD_TESTING_SAVED}" CACHE BOOL "" FORCE)
  if(TARGET CURL::libcurl)
    set(BS_CURL_TARGET CURL::libcurl)
  elseif(TARGET libcurl_static)
    set(BS_CURL_TARGET libcurl_static)
  else()
    set(BS_CURL_TARGET libcurl)
  endif()
  list(APPEND BS_CURL_EXTRA_DEFS CURL_STATICLIB)
else()
  find_package(CURL REQUIRED)
  set(BS_CURL_TARGET CURL::libcurl)
endif()

# miniz (MIT) for clean-room PNG fallback inside png_loader.cpp
set(BS_MINIZ_FOUND_SRC "")
foreach(cand
  "${CMAKE_BINARY_DIR}/_deps/miniz-src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/build/_deps/miniz-src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/tests-release/_deps/miniz-src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/sdl-release/_deps/miniz-src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../build/_deps/miniz-src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../builds/tests-release/_deps/miniz-src"
  "${CMAKE_CURRENT_SOURCE_DIR}/../builds/sdl-release/_deps/miniz-src"
)
  if(EXISTS "${cand}/miniz.h")
    set(BS_MINIZ_FOUND_SRC "${cand}")
    break()
  endif()
endforeach()

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
if(BS_MINIZ_FOUND_SRC)
  FetchContent_Declare(miniz SOURCE_DIR "${BS_MINIZ_FOUND_SRC}")
else()
  FetchContent_Declare(
    miniz
    GIT_REPOSITORY https://github.com/richgel999/miniz.git
    GIT_TAG 4b9fcf1df525114484be49f3216169b061c07ac6
  )
endif()
set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(AMALGAMATE_SOURCES OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(miniz)
if(TARGET miniz)
  target_compile_options(miniz PRIVATE $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-w>)
endif()

set(BS_PROXY_EXTRA_DEFS "")
set(BS_PROXY_EXTRA_INCS "")
set(BS_PROXY_EXTRA_LIBS "")

if(RETRO_PROXY_ENABLE_IMAGE_DECODERS)
  # 1. libwebp v1.6.0 (BSD 3-Clause, decode-only)
  set(WEBP_BUILD_ANIM_UTILS OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_CWEBP OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_DWEBP OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_GIF2WEBP OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_IMG2WEBP OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_VWEBP OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_WEBPINFO OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_WEBPMUX OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_EXTRAS OFF CACHE BOOL "" FORCE)
  set(WEBP_BUILD_LIBWEBPMUX OFF CACHE BOOL "" FORCE)
  set(WEBP_LINK_STATIC ON CACHE BOOL "" FORCE)
  set(WEBP_USE_THREAD OFF CACHE BOOL "" FORCE)

  set(BS_WEBP_FOUND_SRC "")
  foreach(cand
    "${CMAKE_BINARY_DIR}/_deps/libwebp-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/tests-release/_deps/libwebp-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/sdl-release/_deps/libwebp-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/build/_deps/libwebp-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/tests-release/_deps/libwebp-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/sdl-release/_deps/libwebp-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../build/_deps/libwebp-src"
  )
    if(EXISTS "${cand}/src/webp/decode.h")
      set(BS_WEBP_FOUND_SRC "${cand}")
      break()
    endif()
  endforeach()
  if(BS_WEBP_FOUND_SRC)
    FetchContent_Declare(libwebp SOURCE_DIR "${BS_WEBP_FOUND_SRC}")
  else()
    FetchContent_Declare(
      libwebp
      URL https://github.com/webmproject/libwebp/archive/refs/tags/v1.6.0.tar.gz
      URL_HASH SHA256=93a852c2b3efafee3723efd4636de855b46f9fe1efddd607e1f42f60fc8f2136
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
  endif()
  FetchContent_MakeAvailable(libwebp)
  foreach(_t webpdecoder webp webpdecode webpdspdecode webputilsdecode sharpyuv)
    if(TARGET ${_t})
      get_target_property(_alias ${_t} ALIASED_TARGET)
      if(NOT _alias)
        target_compile_options(${_t} PRIVATE $<$<NOT:$<CXX_COMPILER_ID:MSVC>>:-w>)
      endif()
    endif()
  endforeach()
  list(APPEND BS_PROXY_EXTRA_DEFS C64ERMU_HAS_LIBWEBP=1)
  list(APPEND BS_PROXY_EXTRA_INCS "${libwebp_SOURCE_DIR}/src")
  list(APPEND BS_PROXY_EXTRA_LIBS webpdecoder)

  # 2. stb_image.h (MIT / Public Domain)
  set(BS_STB_FOUND_SRC "")
  foreach(cand
    "${CMAKE_BINARY_DIR}/_deps/stb-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/tests-release/_deps/stb-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/sdl-release/_deps/stb-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/build/_deps/stb-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/tests-release/_deps/stb-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/sdl-release/_deps/stb-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../build/_deps/stb-src"
  )
    if(EXISTS "${cand}/stb_image.h")
      set(BS_STB_FOUND_SRC "${cand}")
      break()
    endif()
  endforeach()
  if(BS_STB_FOUND_SRC)
    FetchContent_Declare(stb SOURCE_DIR "${BS_STB_FOUND_SRC}")
  else()
    FetchContent_Declare(
      stb
      URL https://github.com/nothings/stb/archive/1da9ade1e66195252114f5da497f244704a6c58d.tar.gz
      URL_HASH SHA256=a7a4ea23658cf7ea7b2e7f7f499cb01bbd39d36b17eb4c08f988131405e5032a
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
  endif()
  FetchContent_MakeAvailable(stb)
  list(APPEND BS_PROXY_EXTRA_DEFS C64ERMU_HAS_STB_IMAGE=1)
  list(APPEND BS_PROXY_EXTRA_INCS "${stb_SOURCE_DIR}")

  # 3. NanoSVG (zlib License)
  set(BS_NANOSVG_FOUND_SRC "")
  foreach(cand
    "${CMAKE_BINARY_DIR}/_deps/nanosvg-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/tests-release/_deps/nanosvg-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/builds/sdl-release/_deps/nanosvg-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../c64ermu/build/_deps/nanosvg-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/tests-release/_deps/nanosvg-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../builds/sdl-release/_deps/nanosvg-src"
    "${CMAKE_CURRENT_SOURCE_DIR}/../build/_deps/nanosvg-src"
  )
    if(EXISTS "${cand}/src/nanosvg.h")
      set(BS_NANOSVG_FOUND_SRC "${cand}")
      break()
    endif()
  endforeach()
  if(BS_NANOSVG_FOUND_SRC)
    FetchContent_Declare(nanosvg SOURCE_DIR "${BS_NANOSVG_FOUND_SRC}")
  else()
    FetchContent_Declare(
      nanosvg
      URL https://github.com/memononen/nanosvg/archive/239e102ec2c691f2902e20ace2ed36ee4a35cfe6.tar.gz
      URL_HASH SHA256=2bc68bdb518d7800252042e5cad50a0ab321596f0cbf49ef2a752926329063d2
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
  endif()
  FetchContent_MakeAvailable(nanosvg)
  list(APPEND BS_PROXY_EXTRA_DEFS C64ERMU_HAS_NANOSVG=1)
  list(APPEND BS_PROXY_EXTRA_INCS "${nanosvg_SOURCE_DIR}/src")
endif()

add_library(retro_net_proxy_lib STATIC
  src/umnet/ip_address.cpp
  src/umnet/retro_net_proxy.cpp
  src/umnet/retro_js_engine.cpp
  src/umnet/cnp_server.cpp
  src/umnet/proxy_discovery.cpp
  src/utils_helpers/png_loader.cpp
  src/standalone/tls_shim.cpp
  src/standalone/proxy_server.cpp
  src/standalone/c_api.cpp
)

target_include_directories(retro_net_proxy_lib PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  ${BS_PROXY_EXTRA_INCS}
)
target_compile_definitions(retro_net_proxy_lib PUBLIC
  ${BS_PROXY_EXTRA_DEFS}
  ${BS_CURL_EXTRA_DEFS}
)
target_link_libraries(retro_net_proxy_lib PUBLIC
  ${BS_CURL_TARGET}
  miniz
  Threads::Threads
  ${BS_PROXY_EXTRA_LIBS}
  ${BS_CURL_EXTRA_LIBS}
)
if(WIN32)
  target_compile_definitions(retro_net_proxy_lib PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX)
  target_link_libraries(retro_net_proxy_lib PUBLIC ws2_32)
endif()

add_executable(retro-net-proxy
  src/standalone/main.cpp
)
target_link_libraries(retro-net-proxy PRIVATE retro_net_proxy_lib)
if(RETRO_PROXY_STATIC_RUNTIME AND NOT APPLE AND NOT MSVC)
  target_link_options(retro-net-proxy PRIVATE -static-libgcc -static-libstdc++)
endif()

if(BUILD_TESTING)
  foreach(_test_target
    test_retro_net_proxy
    test_proxy_engine
    test_retro_js_engine
    test_cnp_and_discovery
  )
    add_executable(${_test_target}
      tests/${_test_target}.cpp
    )
    target_link_libraries(${_test_target} PRIVATE retro_net_proxy_lib)
    if(RETRO_PROXY_STATIC_RUNTIME AND NOT APPLE AND NOT MSVC)
      target_link_options(${_test_target} PRIVATE -static-libgcc -static-libstdc++)
    endif()
    add_test(NAME ${_test_target} COMMAND ${_test_target})
  endforeach()
endif()
