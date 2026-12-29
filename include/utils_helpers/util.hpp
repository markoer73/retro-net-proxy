/*
 * BreadSurf Standalone RetroNetProxy
 *
 * Copyright (c) 2026, Marco Ermini <marco.ermini.dr@ieee.org>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/**
 * @file util.hpp
 * @brief Minimal standalone logging and offline-flag shim allowing c64ermu's
 *        canonical umnet::RetroNetProxy source to compile byte-for-byte
 *        without emulator dependencies.
 */

#ifndef C64ERMU_UTILS_HELPERS_UTIL_HPP
#define C64ERMU_UTILS_HELPERS_UTIL_HPP

#include <atomic>
#include <cstdio>

extern std::atomic<bool> g_offline;
extern std::atomic<bool> g_retro_proxy_verbose;

#define INFO_MAIN_LOG(fmt, ...)                                     \
  do {                                                              \
    if (g_retro_proxy_verbose.load(std::memory_order_relaxed)) {    \
      std::fprintf(stderr, "[retro-proxy] " fmt, ##__VA_ARGS__);    \
    }                                                               \
  } while (0)

#endif // C64ERMU_UTILS_HELPERS_UTIL_HPP
