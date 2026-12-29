/*
 * c64ermu, a Commodore 64™ emulator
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
 * @file retro_js_engine.hpp
 * @brief Clean-room Apache 2.0 Tier-2 sandboxed JavaScript + DOM-Lite engine
 *        for RetroNetProxy (bounded steps, recursion, heap, DOM nodes,
 *        DestinationPolicy-gated fetch(), and opaque /__c64js/ click handlers).
 *
 * Security invariants:
 * - Zero host filesystem, process, or native memory access.
 * - Deterministic step, recursion-depth, string-size, DOM-node, and fetch caps
 *   prevent infinite loops, string doubling bombs, stack overflows, and DOM DoS.
 * - Every fetch() and location.href redirect is returned to or mediated by
 *   RetroNetProxy under DestinationPolicy and DNS IP pinning.
 */

#ifndef C64ERMU_UMNET_RETRO_JS_ENGINE_HPP
#define C64ERMU_UMNET_RETRO_JS_ENGINE_HPP

#include <cstddef>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace umnet {

/** @brief Deterministic sandbox resource caps for Tier-2 JS execution. */
struct RetroJsLimits {
  std::size_t max_steps = 16000;
  std::size_t max_recursion_depth = 28;
  std::size_t max_string_bytes = 32768;
  std::size_t max_dom_nodes = 512;
  std::size_t max_script_bytes = 65536;
  std::size_t max_fetches = 3;
  std::size_t max_event_handlers = 32;
};

/** @brief Policy-gated fetch callback supplied by RetroNetProxy. */
using RetroJsFetchFn = std::function<bool(const std::string &url,
                                          std::string *out_body,
                                          long *out_status)>;

/** @brief Interactive click handler registered on a DOM element. */
struct RetroJsEventSlot {
  int handler_id = -1;
  std::string label;
};

/** @brief Result of running inline document scripts (+ optional click handler). */
struct RetroJsResult {
  std::string html;
  std::string redirect_url;
  std::vector<RetroJsEventSlot> event_handlers;
  bool scripts_found = false;
  bool step_limit_hit = false;
  bool aborted = false;
};

/**
 * @brief Clean-room sandboxed JavaScript + DOM-Lite evaluator for RetroNetProxy.
 */
class RetroJsEngine {
 public:
  /**
   * @brief Parse @p html into a bounded DOM-Lite tree, execute inline `<script>`
   *        blocks, optionally invoke @p trigger_handler_id (`>= 0`), and
   *        serialize the resulting DOM back to HTML.
   *
   * Interactive buttons/elements with JS `onclick` or `addEventListener('click')`
   * handlers are annotated with `data-c64js-handler="<id>"` so RetroNetProxy
   * can emit opaque `/__c64js/<16-hex>` links.
   */
  static RetroJsResult run_document(std::string_view html,
                                    std::string_view user_agent,
                                    const RetroJsFetchFn &fetch_fn = {},
                                    const RetroJsLimits &limits = {},
                                    int trigger_handler_id = -1);
};

} // namespace umnet

#endif // C64ERMU_UMNET_RETRO_JS_ENGINE_HPP
