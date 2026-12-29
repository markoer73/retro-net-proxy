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

#include "utils_helpers/png_loader.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>

// Suppress unused function warnings from miniz.h (third-party zlib compatibility layer)
#ifdef __clang__
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#endif

#include "miniz.h"

#ifdef __clang__
#pragma clang diagnostic pop
#endif

namespace {

constexpr std::array<uint8_t, 8> kPngSignature = {0x89, 'P', 'N', 'G',
                                                  0x0D, 0x0A, 0x1A, 0x0A};
constexpr uint64_t kMaxPngFileBytes = 32ull * 1024ull * 1024ull;
constexpr size_t kMaxPngIdatBytes = 32u * 1024u * 1024u;
constexpr uint32_t kMaxPngDimension = 8192u;
constexpr uint64_t kMaxPngPixels = 64000000ull;

/**
 * @brief Read a 32-bit big-endian unsigned integer from a byte buffer.
 *
 * @param data Pointer to at least 4 bytes of input data.
 *
 * @return Decoded 32-bit value in host byte order.
 */
uint32_t read_be32(const uint8_t* data) {
  return (static_cast<uint32_t>(data[0]) << 24) |
         (static_cast<uint32_t>(data[1]) << 16) |
         (static_cast<uint32_t>(data[2]) << 8) |
         static_cast<uint32_t>(data[3]);
}

/**
 * @brief Compute the Paeth predictor for PNG row filtering.
 *
 * Returns the value among @p a, @p b, @p c that is closest to
 * (a + b - c), as defined by the PNG specification.
 *
 * @param a Left neighbor byte.
 * @param b Upper neighbor byte.
 * @param c Upper-left neighbor byte.
 *
 * @return Predicted byte value.
 */
uint8_t paeth_predictor(uint8_t a, uint8_t b, uint8_t c) {
  const int p = static_cast<int>(a) + static_cast<int>(b) - static_cast<int>(c);
  const int pa = std::abs(p - static_cast<int>(a));
  const int pb = std::abs(p - static_cast<int>(b));
  const int pc = std::abs(p - static_cast<int>(c));
  if (pa <= pb && pa <= pc) {
    return a;
  }
  if (pb <= pc) {
    return b;
  }
  return c;
}

/**
 * @brief Read an entire file into a byte vector.
 *
 * @param path Filesystem path to the file.
 * @param out Output vector to receive the file bytes.
 * @param error Optional output for a human-readable error description.
 *
 * @return true on success, false if the file cannot be opened or read.
 */
bool read_file(const std::string& path,
               std::vector<uint8_t>* out,
               std::string* error) {
  std::ifstream file(path, std::ios::binary);
  if (!file) {
    if (error) {
      *error = "Failed to open file: " + path;
    }
    return false;
  }
  file.seekg(0, std::ios::end);
  std::streamoff size = file.tellg();
  if (size <= 0) {
    if (error) {
      *error = "PNG file is empty: " + path;
    }
    return false;
  }
  if (static_cast<uint64_t>(size) > kMaxPngFileBytes) {
    if (error) {
      *error = "PNG file exceeds 32 MiB size cap: " + path;
    }
    return false;
  }
  file.seekg(0, std::ios::beg);
  out->resize(static_cast<size_t>(size));
  file.read(reinterpret_cast<char*>(out->data()), size);
  if (!file) {
    if (error) {
      *error = "Failed to read file: " + path;
    }
    return false;
  }
  return true;
}

} // namespace

namespace png {

/** @brief Decode a PNG byte buffer in memory into RGBA pixel data. */
bool decode_rgba(const uint8_t* data, size_t size, Image* out,
                 std::string* error) {
  if (!out) {
    if (error) {
      *error = "PNG output pointer is null";
    }
    return false;
  }
  if (!data || size < kPngSignature.size() ||
      !std::equal(kPngSignature.begin(), kPngSignature.end(), data)) {
    if (error) {
      *error = "Invalid PNG signature";
    }
    return false;
  }
  if (size > kMaxPngFileBytes) {
    if (error) {
      *error = "PNG buffer exceeds 32 MiB size cap";
    }
    return false;
  }

  size_t offset = kPngSignature.size();
  std::vector<uint8_t> idat;
  std::vector<uint8_t> plte;
  std::vector<uint8_t> trns;
  int width = 0;
  int height = 0;
  int bit_depth = 0;
  int color_type = 0;
  bool saw_header = false;

  while (size - offset >= 8u) {
    const uint32_t length = read_be32(&data[offset]);
    const std::string type(reinterpret_cast<const char*>(&data[offset + 4]), 4);
    offset += 8;
    if (size - offset < 4u ||
        static_cast<size_t>(length) > size - offset - 4u) {
      if (error) {
        *error = "Truncated PNG chunk: " + type;
      }
      return false;
    }

    const uint8_t* chunk_data = &data[offset];
    if (type == "IHDR") {
      if (length != 13) {
        if (error) {
          *error = "Invalid IHDR length";
        }
        return false;
      }
      const uint32_t raw_width = read_be32(chunk_data);
      const uint32_t raw_height = read_be32(chunk_data + 4);
      if (raw_width == 0 || raw_height == 0 ||
          raw_width > kMaxPngDimension || raw_height > kMaxPngDimension ||
          static_cast<uint64_t>(raw_width) * static_cast<uint64_t>(raw_height) >
              kMaxPngPixels) {
        if (error) {
          *error = "PNG dimensions exceed safety limits";
        }
        return false;
      }
      width = static_cast<int>(raw_width);
      height = static_cast<int>(raw_height);
      bit_depth = chunk_data[8];
      color_type = chunk_data[9];
      const uint8_t compression = chunk_data[10];
      const uint8_t filter_method = chunk_data[11];
      const uint8_t interlace = chunk_data[12];
      // Support 8-bit Grayscale (0), RGB (2), Indexed Palette (3), Gray+Alpha (4), RGBA (6)
      if (bit_depth != 8 ||
          (color_type != 0 && color_type != 2 && color_type != 3 &&
           color_type != 4 && color_type != 6) ||
          compression != 0 || filter_method != 0 || interlace != 0) {
        if (error) {
          std::ostringstream oss;
          oss << "Unsupported PNG format (bit_depth=" << bit_depth
              << ", color_type=" << color_type << ", compression="
              << static_cast<int>(compression) << ", filter="
              << static_cast<int>(filter_method) << ", interlace="
              << static_cast<int>(interlace) << ")";
          *error = oss.str();
        }
        return false;
      }
      saw_header = true;
    } else if (type == "PLTE") {
      if (length % 3 != 0 || length > 768) {
        if (error) {
          *error = "Invalid PNG PLTE chunk";
        }
        return false;
      }
      plte.assign(chunk_data, chunk_data + length);
    } else if (type == "tRNS") {
      if (length > 256) {
        if (error) {
          *error = "Invalid PNG tRNS chunk";
        }
        return false;
      }
      trns.assign(chunk_data, chunk_data + length);
    } else if (type == "IDAT") {
      if (static_cast<size_t>(length) > kMaxPngIdatBytes - idat.size()) {
        if (error) {
          *error = "PNG IDAT exceeds 32 MiB size cap";
        }
        return false;
      }
      idat.insert(idat.end(), chunk_data, chunk_data + length);
    } else if (type == "IEND") {
      break;
    }

    offset += static_cast<size_t>(length) + 4u; // Skip chunk data + CRC
  }

  if (!saw_header || width <= 0 || height <= 0) {
    if (error) {
      *error = "Missing or invalid PNG header";
    }
    return false;
  }
  if (color_type == 3 && plte.empty()) {
    if (error) {
      *error = "Indexed PNG missing PLTE chunk";
    }
    return false;
  }
  if (idat.empty()) {
    if (error) {
      *error = "PNG has no image data";
    }
    return false;
  }
  int bpp = 4;
  switch (color_type) {
    case 0: bpp = 1; break;
    case 2: bpp = 3; break;
    case 3: bpp = 1; break;
    case 4: bpp = 2; break;
    case 6: bpp = 4; break;
    default: return false;
  }
  const uint64_t src_row_bytes_u64 =
      static_cast<uint64_t>(width) * static_cast<uint64_t>(bpp);
  const uint64_t expected_size_u64 =
      (src_row_bytes_u64 + 1ull) * static_cast<uint64_t>(height);
  const uint64_t dst_bytes_u64 =
      static_cast<uint64_t>(width) * static_cast<uint64_t>(height) * 4ull;
  if (expected_size_u64 > static_cast<uint64_t>(std::numeric_limits<size_t>::max()) ||
      expected_size_u64 > static_cast<uint64_t>(std::numeric_limits<mz_ulong>::max()) ||
      dst_bytes_u64 > static_cast<uint64_t>(std::numeric_limits<size_t>::max())) {
    if (error) {
      *error = "PNG buffer size overflow";
    }
    return false;
  }
  const size_t src_row_bytes = static_cast<size_t>(src_row_bytes_u64);
  const size_t expected_size = static_cast<size_t>(expected_size_u64);
  std::vector<uint8_t> raw(expected_size);
  mz_ulong dest_len = static_cast<mz_ulong>(expected_size);
  const int status =
      mz_uncompress(raw.data(), &dest_len, idat.data(),
                    static_cast<mz_ulong>(idat.size()));
  if (status != MZ_OK || dest_len != expected_size) {
    if (error) {
      *error = "PNG zlib inflate failed";
    }
    return false;
  }

  out->width = width;
  out->height = height;
  const size_t dst_row_bytes = static_cast<size_t>(width) * 4;
  out->rgba.assign(static_cast<size_t>(dst_bytes_u64), 255);
  std::vector<uint8_t> row_buf(src_row_bytes);
  std::vector<uint8_t> prev_row(src_row_bytes, 0);
  const size_t plte_entries = plte.size() / 3;

  size_t src_offset = 0;
  for (int y = 0; y < height; ++y) {
    const uint8_t filter = raw[src_offset++];

    for (size_t x = 0; x < src_row_bytes; ++x) {
      const uint8_t raw_byte = raw[src_offset + x];
      const uint8_t left = (x >= static_cast<size_t>(bpp)) ? row_buf[x - bpp] : 0;
      const uint8_t up = prev_row[x];
      const uint8_t up_left = (x >= static_cast<size_t>(bpp)) ? prev_row[x - bpp] : 0;

      switch (filter) {
        case 0: row_buf[x] = raw_byte; break;
        case 1: row_buf[x] = static_cast<uint8_t>(raw_byte + left); break;
        case 2: row_buf[x] = static_cast<uint8_t>(raw_byte + up); break;
        case 3:
          row_buf[x] = static_cast<uint8_t>(
              raw_byte + static_cast<uint8_t>((static_cast<int>(left) +
                                               static_cast<int>(up)) / 2));
          break;
        case 4:
          row_buf[x] = static_cast<uint8_t>(raw_byte + paeth_predictor(left, up, up_left));
          break;
        default:
          if (error) {
            *error = "Unsupported PNG filter";
          }
          return false;
      }
    }
    src_offset += src_row_bytes;
    uint8_t* dst = out->rgba.data() + static_cast<size_t>(y) * dst_row_bytes;
    if (color_type == 6) {
      std::memcpy(dst, row_buf.data(), src_row_bytes);
    } else if (color_type == 2) {
      for (int x = 0; x < width; ++x) {
        dst[x * 4 + 0] = row_buf[x * 3 + 0];
        dst[x * 4 + 1] = row_buf[x * 3 + 1];
        dst[x * 4 + 2] = row_buf[x * 3 + 2];
        dst[x * 4 + 3] = 255;
      }
    } else if (color_type == 0) {
      for (int x = 0; x < width; ++x) {
        const uint8_t g = row_buf[x];
        dst[x * 4 + 0] = g;
        dst[x * 4 + 1] = g;
        dst[x * 4 + 2] = g;
        dst[x * 4 + 3] = 255;
      }
    } else if (color_type == 4) {
      for (int x = 0; x < width; ++x) {
        const uint8_t g = row_buf[x * 2 + 0];
        dst[x * 4 + 0] = g;
        dst[x * 4 + 1] = g;
        dst[x * 4 + 2] = g;
        dst[x * 4 + 3] = row_buf[x * 2 + 1];
      }
    } else if (color_type == 3) {
      for (int x = 0; x < width; ++x) {
        const size_t idx = row_buf[x];
        if (idx < plte_entries) {
          dst[x * 4 + 0] = plte[idx * 3 + 0];
          dst[x * 4 + 1] = plte[idx * 3 + 1];
          dst[x * 4 + 2] = plte[idx * 3 + 2];
        } else {
          dst[x * 4 + 0] = 0;
          dst[x * 4 + 1] = 0;
          dst[x * 4 + 2] = 0;
        }
        dst[x * 4 + 3] = (idx < trns.size()) ? trns[idx] : 255;
      }
    }
    std::swap(row_buf, prev_row);
  }

  return true;
}

/** @brief Load a PNG file and decode it into RGBA pixel data. */
bool load_rgba(const std::string& path, Image* out, std::string* error) {
  if (!out) {
    if (error) {
      *error = "PNG output pointer is null";
    }
    return false;
  }

  std::vector<uint8_t> data;
  if (!read_file(path, &data, error)) {
    return false;
  }
  return decode_rgba(data.data(), data.size(), out, error);
}

} // namespace png
