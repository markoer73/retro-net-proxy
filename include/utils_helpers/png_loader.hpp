/*
 * c64ermu, a Commodore 64™ emulator
 *
 * Copyright (c) 2026, Marco Ermini <marco.ermini.dr@ieee.org>
 *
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

#ifndef C64ERMU_PNG_LOADER_H
#define C64ERMU_PNG_LOADER_H

#include <cstdint>
#include <string>
#include <vector>

namespace png {

/** @brief Decoded PNG image data in RGBA format. */
struct Image {
  int width = 0;                ///< Image width in pixels.
  int height = 0;               ///< Image height in pixels.
  std::vector<uint8_t> rgba;    ///< Pixel data in row-major RGBA order.
};

/**
 * @brief Decode a PNG byte buffer in memory into RGBA pixel data.
 *
 * Supports 8-bit grayscale (0), RGB (2), indexed-palette (3 with PLTE/tRNS),
 * grayscale+alpha (4), and RGBA (6) non-interlaced PNG images.
 *
 * @param data Pointer to the raw PNG bytes.
 * @param size Size of @p data in bytes.
 * @param out Output Image struct to fill with decoded pixel data.
 * @param error Optional output for a human-readable error description on failure.
 *
 * @return true on successful decode, false on error.
 */
bool decode_rgba(const uint8_t* data, size_t size, Image* out,
                 std::string* error);

/**
 * @brief Load a PNG file and decode it into RGBA pixel data.
 *
 * Supports 8-bit grayscale (0), RGB (2), indexed-palette (3), grayscale+alpha
 * (4), and RGBA (6) non-interlaced PNG images.
 *
 * @param path Filesystem path to the PNG file.
 * @param out Output Image struct to fill with decoded pixel data.
 * @param error Optional output for a human-readable error description on failure.
 *
 * @return true on successful decode, false on error.
 */
bool load_rgba(const std::string& path, Image* out, std::string* error);

} // namespace png

#endif // C64ERMU_PNG_LOADER_H
