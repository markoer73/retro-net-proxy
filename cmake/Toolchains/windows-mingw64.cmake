# Cross-compilation toolchain for Windows x86_64 from macOS using MinGW-w64
# Requires: brew install mingw-w64
# Or use Docker-based cross-compilation

set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

# Cross-compiler prefix for MinGW-w64
set(CROSS_COMPILE_PREFIX "x86_64-w64-mingw32" CACHE STRING "MinGW-w64 cross-compiler prefix")

# Try to find the cross-compiler
find_program(CMAKE_C_COMPILER
  NAMES ${CROSS_COMPILE_PREFIX}-gcc
  PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
  DOC "C cross-compiler for Windows"
)

find_program(CMAKE_CXX_COMPILER
  NAMES ${CROSS_COMPILE_PREFIX}-g++
  PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
  DOC "C++ cross-compiler for Windows"
)

find_program(CMAKE_RC_COMPILER
  NAMES ${CROSS_COMPILE_PREFIX}-windres
  PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
  DOC "Resource compiler for Windows"
)

# Prefer GCC's LTO-aware binutils wrappers (gcc-ar / gcc-ranlib / gcc-nm) over
# plain ar / ranlib / nm so CMake's Windows-GNU link archive (`objects.a`) can
# package slim LTO objects (`-flto=auto -fno-fat-lto-objects`) without failing
# with "plugin needed to handle lto object". Also auto-upgrade stale cache
# entries pointing to the non-LTO wrapper in pre-existing build directories.
find_program(_MINGW_GCC_AR
  NAMES ${CROSS_COMPILE_PREFIX}-gcc-ar
  PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
  DOC "LTO-aware AR wrapper for Windows"
)
mark_as_advanced(_MINGW_GCC_AR)
if(_MINGW_GCC_AR AND (NOT CMAKE_AR OR CMAKE_AR MATCHES "/${CROSS_COMPILE_PREFIX}-ar(\\.exe)?$"))
  set(CMAKE_AR "${_MINGW_GCC_AR}" CACHE FILEPATH "AR tool for Windows" FORCE)
else()
  find_program(CMAKE_AR
    NAMES ${CROSS_COMPILE_PREFIX}-gcc-ar ${CROSS_COMPILE_PREFIX}-ar
    PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
    DOC "AR tool for Windows"
  )
endif()

find_program(_MINGW_GCC_RANLIB
  NAMES ${CROSS_COMPILE_PREFIX}-gcc-ranlib
  PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
  DOC "LTO-aware Ranlib wrapper for Windows"
)
mark_as_advanced(_MINGW_GCC_RANLIB)
if(_MINGW_GCC_RANLIB AND (NOT CMAKE_RANLIB OR CMAKE_RANLIB MATCHES "/${CROSS_COMPILE_PREFIX}-ranlib(\\.exe)?$"))
  set(CMAKE_RANLIB "${_MINGW_GCC_RANLIB}" CACHE FILEPATH "Ranlib tool for Windows" FORCE)
else()
  find_program(CMAKE_RANLIB
    NAMES ${CROSS_COMPILE_PREFIX}-gcc-ranlib ${CROSS_COMPILE_PREFIX}-ranlib
    PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
    DOC "Ranlib tool for Windows"
  )
endif()

find_program(_MINGW_GCC_NM
  NAMES ${CROSS_COMPILE_PREFIX}-gcc-nm
  PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
  DOC "LTO-aware NM wrapper for Windows"
)
mark_as_advanced(_MINGW_GCC_NM)
if(_MINGW_GCC_NM AND (NOT CMAKE_NM OR CMAKE_NM MATCHES "/${CROSS_COMPILE_PREFIX}-nm(\\.exe)?$"))
  set(CMAKE_NM "${_MINGW_GCC_NM}" CACHE FILEPATH "NM tool for Windows" FORCE)
else()
  find_program(CMAKE_NM
    NAMES ${CROSS_COMPILE_PREFIX}-gcc-nm ${CROSS_COMPILE_PREFIX}-nm
    PATHS /usr/bin /usr/local/bin /opt/homebrew/bin
    DOC "NM tool for Windows"
  )
endif()

# If compilers not found, provide helpful error
if(NOT CMAKE_C_COMPILER)
  message(FATAL_ERROR 
    "MinGW-w64 cross-compiler not found. Install with:\n"
    "  brew install mingw-w64\n"
    "Or use Docker-based build (see scripts/build_windows.sh)")
endif()

# Search paths for cross-compiled libraries
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

# Static linking for standalone Windows executable
set(CMAKE_EXE_LINKER_FLAGS "-static -static-libgcc -static-libstdc++" CACHE STRING "" FORCE)

# Windows-specific settings
set(WIN32 TRUE)
set(CMAKE_EXECUTABLE_SUFFIX ".exe")
set(CMAKE_SHARED_LIBRARY_SUFFIX ".dll")
set(CMAKE_STATIC_LIBRARY_SUFFIX ".a")

# Compiler flags
set(CMAKE_C_FLAGS_INIT "-DWIN32 -D_WIN32 -DWINDOWS")
set(CMAKE_CXX_FLAGS_INIT "-DWIN32 -D_WIN32 -DWINDOWS")

# For console applications (change to WIN32 for GUI-only)
set(CMAKE_WIN32_EXECUTABLE OFF)

message(STATUS "Cross-compiling for Windows x86_64 (MinGW-w64)")
message(STATUS "  C compiler: ${CMAKE_C_COMPILER}")
message(STATUS "  C++ compiler: ${CMAKE_CXX_COMPILER}")
message(STATUS "  RC compiler: ${CMAKE_RC_COMPILER}")