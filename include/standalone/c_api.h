/*
 * BreadSurf Standalone RetroNetProxy — C ABI Bridge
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

#ifndef RETRO_NET_PROXY_C_API_H
#define RETRO_NET_PROXY_C_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bs_proxy_instance bs_proxy_instance_t;

typedef struct bs_proxy_options {
  const char *bind_address;       /* NULL -> "127.0.0.1" */
  uint16_t port;                  /* 0 -> ephemeral, default 8080 */
  int cnp_enabled;                /* 0 = off, non-zero = enable C64 OS CNP listener */
  uint16_t cnp_port;              /* 0 -> ephemeral, typical 6400 */
  const char *client_allow_csv;   /* Optional comma-separated IPv4 CIDRs */
  int https_upgrade;              /* 1 = enabled */
  int emulate_tags;               /* 1 = enabled */
  int images_enabled;             /* 1 = enabled */
  const char *image_mode;         /* "off" | "ascii" | "petscii" */
  const char *image_width;        /* "auto" | "20" | "32" | "38" | "76" */
  const char *user_agent;         /* "breadsurf" | "mobile" | "desktop" */
  const char *js_mode;            /* "off" | "lite" | "hardware" */
  const char *ca_bundle_path;     /* Optional PEM CA file path */
  int verbose;                    /* 0 = quiet, 1 = stderr logs */
} bs_proxy_options_t;

/** @brief Populate default safe loopback-only options. */
void bs_proxy_default_options(bs_proxy_options_t *out);

/**
 * @brief Create a standalone RetroProxyServer instance from options.
 * @return Non-NULL handle on success; NULL on validation error (writes @p err_buf).
 */
bs_proxy_instance_t *bs_proxy_create(const bs_proxy_options_t *opts,
                                     char *err_buf, size_t err_buf_len);

/** @brief Start TCP HTTP (and optional CNP) listeners. Returns 1 on success, 0 on error. */
int bs_proxy_start(bs_proxy_instance_t *handle, char *err_buf, size_t err_buf_len);

/** @brief Gracefully stop listeners and wait for active workers. */
void bs_proxy_stop(bs_proxy_instance_t *handle);

/** @brief Stop (if running) and free handle. Safe on NULL. */
void bs_proxy_destroy(bs_proxy_instance_t *handle);

/** @brief Return 1 if server is currently listening, 0 otherwise. */
int bs_proxy_is_running(const bs_proxy_instance_t *handle);

/** @brief Return bound HTTP TCP port (0 if not started). */
uint16_t bs_proxy_bound_port(const bs_proxy_instance_t *handle);

/** @brief Return bound CNP TCP port (0 if CNP disabled or not started). */
uint16_t bs_proxy_bound_cnp_port(const bs_proxy_instance_t *handle);

#ifdef __cplusplus
}
#endif

#endif /* RETRO_NET_PROXY_C_API_H */
