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
 * @file retro_js_engine.cpp
 * @brief Clean-room Apache 2.0 Tier-2 sandboxed JavaScript + DOM-Lite engine.
 */

#include "umnet/retro_js_engine.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <sstream>
#include <unordered_map>
#include <utility>
#include <vector>

namespace umnet {

namespace {

std::string to_lower_str(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) out.push_back(static_cast<char>(std::tolower(c)));
  return out;
}

std::string to_upper_str(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) out.push_back(static_cast<char>(std::toupper(c)));
  return out;
}

std::string trim_str(std::string_view sv) {
  std::size_t b = 0;
  while (b < sv.size() && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
  std::size_t e = sv.size();
  while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
  return std::string(sv.substr(b, e - b));
}

std::string html_escape_text(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default: out.push_back(c); break;
    }
  }
  return out;
}

bool is_void_tag(std::string_view t) {
  return t == "br" || t == "hr" || t == "img" || t == "input" || t == "meta" ||
         t == "link" || t == "source" || t == "area" || t == "base" ||
         t == "col" || t == "wbr" || t == "frame";
}

bool is_simple_location_onclick(std::string_view code) {
  const std::string l = to_lower_str(trim_str(code));
  if (l.empty()) return false;
  return (l.rfind("location.href", 0) == 0 || l.rfind("window.location", 0) == 0 ||
          l.rfind("window.open", 0) == 0) &&
         l.find(';') == std::string::npos;
}

// ===========================================================================
// Lightweight DOM-Lite Tree
// ===========================================================================

struct DomNode {
  int id = -1;
  bool is_text = false;
  std::string tag; // lowercase for elements
  std::string text;
  std::vector<std::pair<std::string, std::string>> attrs;
  int parent = -1;
  std::vector<int> children;
  int handler_id = -1; // assigned if interactive JS click handler exists
};

class DomTree {
 public:
  explicit DomTree(std::size_t max_nodes) : max_nodes_(max_nodes) {
    DomNode root;
    root.id = 0;
    root.tag = "#document";
    nodes_.push_back(std::move(root));
  }

  bool overflowed() const { return overflowed_; }

  int create_element(std::string_view tag_name) {
    if (nodes_.size() >= max_nodes_) {
      overflowed_ = true;
      return -1;
    }
    DomNode n;
    n.id = static_cast<int>(nodes_.size());
    n.is_text = false;
    n.tag = to_lower_str(tag_name);
    nodes_.push_back(std::move(n));
    return nodes_.back().id;
  }

  int create_text(std::string_view text) {
    if (nodes_.size() >= max_nodes_) {
      overflowed_ = true;
      return -1;
    }
    DomNode n;
    n.id = static_cast<int>(nodes_.size());
    n.is_text = true;
    n.text = std::string(text);
    nodes_.push_back(std::move(n));
    return nodes_.back().id;
  }

  void append_child(int parent_id, int child_id) {
    if (parent_id < 0 || child_id <= 0 ||
        static_cast<std::size_t>(parent_id) >= nodes_.size() ||
        static_cast<std::size_t>(child_id) >= nodes_.size() ||
        parent_id == child_id) {
      return;
    }
    // Detach from old parent if needed
    const int old_p = nodes_[child_id].parent;
    if (old_p >= 0 && static_cast<std::size_t>(old_p) < nodes_.size()) {
      auto &ch = nodes_[old_p].children;
      ch.erase(std::remove(ch.begin(), ch.end(), child_id), ch.end());
    }
    nodes_[child_id].parent = parent_id;
    nodes_[parent_id].children.push_back(child_id);
  }

  void remove_child(int parent_id, int child_id) {
    if (parent_id < 0 || static_cast<std::size_t>(parent_id) >= nodes_.size()) return;
    auto &ch = nodes_[parent_id].children;
    ch.erase(std::remove(ch.begin(), ch.end(), child_id), ch.end());
    if (child_id >= 0 && static_cast<std::size_t>(child_id) < nodes_.size() &&
        nodes_[child_id].parent == parent_id) {
      nodes_[child_id].parent = -1;
    }
  }

  DomNode *node(int id) {
    if (id < 0 || static_cast<std::size_t>(id) >= nodes_.size()) return nullptr;
    return &nodes_[id];
  }

  const DomNode *node(int id) const {
    if (id < 0 || static_cast<std::size_t>(id) >= nodes_.size()) return nullptr;
    return &nodes_[id];
  }

  std::size_t node_count() const { return nodes_.size(); }

  std::string get_attr(int id, std::string_view key) const {
    const DomNode *n = node(id);
    if (!n) return {};
    const std::string kl = to_lower_str(key);
    for (const auto &kv : n->attrs) {
      if (kv.first == kl) return kv.second;
    }
    return {};
  }

  void set_attr(int id, std::string_view key, std::string_view val) {
    DomNode *n = node(id);
    if (!n || key.empty()) return;
    const std::string kl = to_lower_str(key);
    for (auto &kv : n->attrs) {
      if (kv.first == kl) {
        kv.second = std::string(val);
        return;
      }
    }
    if (n->attrs.size() < 32) {
      n->attrs.emplace_back(kl, std::string(val));
    }
  }

  void remove_attr(int id, std::string_view key) {
    DomNode *n = node(id);
    if (!n) return;
    const std::string kl = to_lower_str(key);
    n->attrs.erase(std::remove_if(n->attrs.begin(), n->attrs.end(),
                                  [&](const auto &kv) { return kv.first == kl; }),
                   n->attrs.end());
  }

  void set_style_prop(int id, std::string_view prop, std::string_view val) {
    const std::string p_low = to_lower_str(prop);
    const std::string cur = get_attr(id, "style");
    std::vector<std::pair<std::string, std::string>> decls;
    std::size_t pos = 0;
    bool updated = false;
    while (pos < cur.size()) {
      const std::size_t semi = cur.find(';', pos);
      const std::string item = trim_str(
          (semi == std::string::npos) ? cur.substr(pos) : cur.substr(pos, semi - pos));
      pos = (semi == std::string::npos) ? cur.size() : semi + 1;
      const std::size_t col = item.find(':');
      if (col == std::string::npos) continue;
      const std::string k = to_lower_str(trim_str(item.substr(0, col)));
      std::string v = trim_str(item.substr(col + 1));
      if (k == p_low) {
        v = std::string(val);
        updated = true;
      }
      if (!k.empty()) decls.emplace_back(k, v);
    }
    if (!updated) decls.emplace_back(p_low, std::string(val));
    std::string rebuilt;
    for (const auto &kv : decls) {
      if (!kv.second.empty()) {
        rebuilt += kv.first + ":" + kv.second + ";";
      }
    }
    set_attr(id, "style", rebuilt);
  }

  std::string get_text_content(int id, int depth = 0) const {
    if (depth > 32) return {};
    const DomNode *n = node(id);
    if (!n) return {};
    if (n->is_text) return n->text;
    std::string out;
    for (int ch : n->children) {
      out += get_text_content(ch, depth + 1);
    }
    return out;
  }

  void set_text_content(int id, std::string_view txt) {
    DomNode *n = node(id);
    if (!n) return;
    n->children.clear();
    const int tn = create_text(txt);
    if (tn > 0) append_child(id, tn);
  }

  void parse_fragment_into(int parent_id, std::string_view html) {
    std::vector<int> stack;
    stack.push_back(parent_id);
    std::size_t pos = 0;
    while (pos < html.size() && !overflowed_) {
      const std::size_t lt = html.find('<', pos);
      const std::string_view chunk =
          (lt == std::string_view::npos) ? html.substr(pos) : html.substr(pos, lt - pos);
      if (!chunk.empty()) {
        const int tn = create_text(chunk);
        if (tn > 0) append_child(stack.back(), tn);
      }
      if (lt == std::string_view::npos) break;

      if (html.substr(lt, 4) == "<!--") {
        const std::size_t end_c = html.find("-->", lt + 4);
        pos = (end_c == std::string_view::npos) ? html.size() : end_c + 3;
        continue;
      }

      const std::size_t gt = html.find('>', lt + 1);
      if (gt == std::string_view::npos) break;
      pos = gt + 1;

      std::string_view inside = html.substr(lt + 1, gt - lt - 1);
      if (inside.empty() || inside[0] == '!' || inside[0] == '?') continue;

      const bool closing = (inside[0] == '/');
      if (closing) inside.remove_prefix(1);
      const bool self_close = !inside.empty() && inside.back() == '/';
      if (self_close) inside.remove_suffix(1);

      std::size_t ne = 0;
      while (ne < inside.size() && !std::isspace(static_cast<unsigned char>(inside[ne]))) ++ne;
      const std::string tag = to_lower_str(inside.substr(0, ne));
      if (tag.empty()) continue;

      if (closing) {
        for (std::size_t i = stack.size(); i > 1; --i) {
          if (nodes_[stack[i - 1]].tag == tag) {
            stack.resize(i - 1);
            break;
          }
        }
        continue;
      }

      const int el = create_element(tag);
      if (el <= 0) break;
      parse_attrs(el, inside.substr(ne));
      append_child(stack.back(), el);

      // Raw text elements (<script>, <style>) consume verbatim up to closing tag
      if (!self_close && (tag == "script" || tag == "style")) {
        const std::string close_pat = "</" + tag;
        const std::string lower_rest = to_lower_str(html.substr(pos));
        const std::size_t cpos = lower_rest.find(close_pat);
        if (cpos == std::string::npos) {
          const int tn = create_text(html.substr(pos));
          if (tn > 0) append_child(el, tn);
          pos = html.size();
        } else {
          if (cpos > 0) {
            const int tn = create_text(html.substr(pos, cpos));
            if (tn > 0) append_child(el, tn);
          }
          const std::size_t cgt = html.find('>', pos + cpos + close_pat.size());
          pos = (cgt == std::string_view::npos) ? html.size() : cgt + 1;
        }
        continue;
      }

      if (!self_close && !is_void_tag(tag) && stack.size() < 48) {
        stack.push_back(el);
      }
    }
  }

  int find_by_id(std::string_view id_val) const {
    for (const DomNode &n : nodes_) {
      if (!n.is_text && get_attr(n.id, "id") == id_val) return n.id;
    }
    return -1;
  }

  std::vector<int> query_selector_all(std::string_view sel_raw) const {
    std::vector<int> out;
    const std::string sel = trim_str(sel_raw);
    if (sel.empty()) return out;
    std::string want_tag, want_id, want_cls;
    if (sel[0] == '#') {
      want_id = sel.substr(1);
    } else if (sel[0] == '.') {
      want_cls = to_lower_str(sel.substr(1));
    } else {
      const std::size_t dot = sel.find('.');
      const std::size_t hash = sel.find('#');
      if (dot != std::string::npos) {
        want_tag = to_lower_str(sel.substr(0, dot));
        want_cls = to_lower_str(sel.substr(dot + 1));
      } else if (hash != std::string::npos) {
        want_tag = to_lower_str(sel.substr(0, hash));
        want_id = sel.substr(hash + 1);
      } else {
        want_tag = to_lower_str(sel);
      }
    }
    for (const DomNode &n : nodes_) {
      if (n.is_text || n.id == 0) continue;
      if (!want_tag.empty() && n.tag != want_tag) continue;
      if (!want_id.empty() && get_attr(n.id, "id") != want_id) continue;
      if (!want_cls.empty()) {
        std::istringstream iss(to_lower_str(get_attr(n.id, "class")));
        std::string tok;
        bool matched = false;
        while (iss >> tok) {
          if (tok == want_cls) { matched = true; break; }
        }
        if (!matched) continue;
      }
      out.push_back(n.id);
    }
    return out;
  }

  std::string serialize_node(int id, int depth = 0) const {
    if (depth > 48) return {};
    const DomNode *n = node(id);
    if (!n) return {};
    if (n->is_text) return html_escape_text(n->text);
    if (n->id == 0) {
      std::string out;
      for (int ch : n->children) out += serialize_node(ch, depth + 1);
      return out;
    }
    if (n->tag == "script") {
      // Omit executed scripts from final serialized HTML
      return {};
    }
    std::string out = "<" + n->tag;
    for (const auto &kv : n->attrs) {
      if (kv.first == "onclick" && n->handler_id >= 0) continue;
      out += " " + kv.first + "=\"" + html_escape_text(kv.second) + "\"";
    }
    if (n->handler_id >= 0) {
      out += " data-c64js-handler=\"" + std::to_string(n->handler_id) + "\"";
    }
    out += ">";
    if (!is_void_tag(n->tag)) {
      if (n->tag == "style") {
        for (int ch : n->children) {
          const DomNode *cn = node(ch);
          if (cn && cn->is_text) out += cn->text;
        }
      } else {
        for (int ch : n->children) out += serialize_node(ch, depth + 1);
      }
      out += "</" + n->tag + ">";
    }
    return out;
  }

  std::string serialize_children(int id) const {
    const DomNode *n = node(id);
    if (!n) return {};
    std::string out;
    for (int ch : n->children) out += serialize_node(ch, 0);
    return out;
  }

 private:
  void parse_attrs(int el_id, std::string_view raw) {
    std::size_t i = 0;
    while (i < raw.size()) {
      while (i < raw.size() && std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
      if (i >= raw.size()) break;
      const std::size_t ks = i;
      while (i < raw.size() && !std::isspace(static_cast<unsigned char>(raw[i])) &&
             raw[i] != '=') {
        ++i;
      }
      const std::string key = to_lower_str(raw.substr(ks, i - ks));
      while (i < raw.size() && std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
      std::string val;
      if (i < raw.size() && raw[i] == '=') {
        ++i;
        while (i < raw.size() && std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
        if (i < raw.size() && (raw[i] == '"' || raw[i] == '\'')) {
          const char q = raw[i++];
          const std::size_t vs = i;
          while (i < raw.size() && raw[i] != q) ++i;
          val = std::string(raw.substr(vs, i - vs));
          if (i < raw.size()) ++i;
        } else {
          const std::size_t vs = i;
          while (i < raw.size() && !std::isspace(static_cast<unsigned char>(raw[i]))) ++i;
          val = std::string(raw.substr(vs, i - vs));
        }
      }
      if (!key.empty()) set_attr(el_id, key, val);
    }
  }

  std::size_t max_nodes_;
  bool overflowed_ = false;
  std::vector<DomNode> nodes_;
};

// ===========================================================================
// Clean-Room Sandboxed JavaScript Lexer + Recursive-Descent VM
// ===========================================================================

enum class TokKind : uint8_t {
  kEof, kIdent, kNumber, kString, kPunct
};

struct Token {
  TokKind kind = TokKind::kEof;
  std::string text;
  double num = 0.0;
};

std::vector<Token> tokenize_js(std::string_view src) {
  std::vector<Token> toks;
  std::size_t i = 0;
  const std::size_t n = src.size();
  while (i < n && toks.size() < 16384) {
    const unsigned char c = static_cast<unsigned char>(src[i]);
    if (std::isspace(c)) { ++i; continue; }
    if (c == '/' && i + 1 < n && src[i + 1] == '/') {
      i += 2;
      while (i < n && src[i] != '\n') ++i;
      continue;
    }
    if (c == '/' && i + 1 < n && src[i + 1] == '*') {
      const std::size_t end = src.find("*/", i + 2);
      i = (end == std::string_view::npos) ? n : end + 2;
      continue;
    }
    if (c == '\'' || c == '"' || c == '`') {
      const char q = static_cast<char>(c);
      ++i;
      std::string s;
      while (i < n && src[i] != q) {
        if (src[i] == '\\' && i + 1 < n) {
          const char e = src[++i];
          switch (e) {
            case 'n': s.push_back('\n'); break;
            case 'r': s.push_back('\r'); break;
            case 't': s.push_back('\t'); break;
            default: s.push_back(e); break;
          }
          ++i;
        } else {
          s.push_back(src[i++]);
        }
      }
      if (i < n) ++i;
      toks.push_back({TokKind::kString, std::move(s), 0.0});
      continue;
    }
    if (std::isdigit(c) || (c == '.' && i + 1 < n && std::isdigit(static_cast<unsigned char>(src[i + 1])))) {
      const std::size_t st = i;
      if (c == '0' && i + 1 < n && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
        i += 2;
        while (i < n && std::isxdigit(static_cast<unsigned char>(src[i]))) ++i;
        const std::string lit(src.substr(st, i - st));
        toks.push_back({TokKind::kNumber, lit, static_cast<double>(std::strtoll(lit.c_str(), nullptr, 16))});
      } else {
        while (i < n && (std::isdigit(static_cast<unsigned char>(src[i])) || src[i] == '.')) ++i;
        const std::string lit(src.substr(st, i - st));
        toks.push_back({TokKind::kNumber, lit, std::strtod(lit.c_str(), nullptr)});
      }
      continue;
    }
    if (std::isalpha(c) || c == '_' || c == '$') {
      const std::size_t st = i;
      while (i < n && (std::isalnum(static_cast<unsigned char>(src[i])) || src[i] == '_' || src[i] == '$')) ++i;
      toks.push_back({TokKind::kIdent, std::string(src.substr(st, i - st)), 0.0});
      continue;
    }
    // 3-char punct
    if (i + 2 < n) {
      const std::string_view t3 = src.substr(i, 3);
      if (t3 == "===" || t3 == "!==") {
        toks.push_back({TokKind::kPunct, std::string(t3), 0.0});
        i += 3;
        continue;
      }
    }
    // 2-char punct
    if (i + 1 < n) {
      const std::string_view t2 = src.substr(i, 2);
      if (t2 == "==" || t2 == "!=" || t2 == "<=" || t2 == ">=" ||
          t2 == "&&" || t2 == "||" || t2 == "=>" || t2 == "+=" ||
          t2 == "-=" || t2 == "*=" || t2 == "/=" || t2 == "++" || t2 == "--") {
        toks.push_back({TokKind::kPunct, std::string(t2), 0.0});
        i += 2;
        continue;
      }
    }
    toks.push_back({TokKind::kPunct, std::string(1, static_cast<char>(c)), 0.0});
    ++i;
  }
  toks.push_back({TokKind::kEof, "", 0.0});
  return toks;
}

struct JsVal;
struct JsEnv;

struct JsFunc {
  std::vector<std::string> params;
  std::vector<Token> body_toks;
  bool is_expr_body = false;
  std::shared_ptr<JsEnv> closure;
};

struct JsVal {
  enum class Type : uint8_t {
    kUndefined, kNull, kBool, kNumber, kString, kArray, kObject, kDomNode, kFunc, kNative
  };
  Type type = Type::kUndefined;
  bool b = false;
  double num = 0.0;
  std::string str;
  int dom_id = -1;
  int native_id = 0;
  int native_aux = -1;
  std::shared_ptr<std::vector<JsVal>> arr;
  std::shared_ptr<std::unordered_map<std::string, JsVal>> obj;
  std::shared_ptr<JsFunc> fn;

  static JsVal undef() { return {}; }
  static JsVal null_v() { JsVal v; v.type = Type::kNull; return v; }
  static JsVal boolean(bool x) { JsVal v; v.type = Type::kBool; v.b = x; return v; }
  static JsVal number(double x) { JsVal v; v.type = Type::kNumber; v.num = x; return v; }
  static JsVal string(std::string x) { JsVal v; v.type = Type::kString; v.str = std::move(x); return v; }
  static JsVal dom(int id) { JsVal v; v.type = Type::kDomNode; v.dom_id = id; return v; }
  static JsVal make_array() {
    JsVal v;
    v.type = Type::kArray;
    v.arr = std::make_shared<std::vector<JsVal>>();
    return v;
  }
  static JsVal make_object() {
    JsVal v;
    v.type = Type::kObject;
    v.obj = std::make_shared<std::unordered_map<std::string, JsVal>>();
    return v;
  }
  static JsVal native(int nid, int aux = -1) {
    JsVal v;
    v.type = Type::kNative;
    v.native_id = nid;
    v.native_aux = aux;
    return v;
  }

  bool to_bool() const {
    switch (type) {
      case Type::kUndefined: case Type::kNull: return false;
      case Type::kBool: return b;
      case Type::kNumber: return num != 0.0 && !std::isnan(num);
      case Type::kString: return !str.empty();
      default: return true;
    }
  }

  double to_number() const {
    switch (type) {
      case Type::kNumber: return num;
      case Type::kBool: return b ? 1.0 : 0.0;
      case Type::kNull: return 0.0;
      case Type::kString: {
        const std::string t = trim_str(str);
        if (t.empty()) return 0.0;
        char *end = nullptr;
        const double d = std::strtod(t.c_str(), &end);
        return (end && *end == '\0') ? d : std::nan("");
      }
      default: return std::nan("");
    }
  }

  std::string to_string() const {
    switch (type) {
      case Type::kUndefined: return "undefined";
      case Type::kNull: return "null";
      case Type::kBool: return b ? "true" : "false";
      case Type::kNumber: {
        if (std::isnan(num)) return "NaN";
        if (std::isinf(num)) return num > 0 ? "Infinity" : "-Infinity";
        if (std::floor(num) == num && std::fabs(num) < 1e15) {
          char buf[32];
          std::snprintf(buf, sizeof(buf), "%.0f", num);
          return buf;
        }
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%.6g", num);
        return buf;
      }
      case Type::kString: return str;
      case Type::kArray: {
        std::string out;
        if (arr) {
          for (std::size_t i = 0; i < arr->size(); ++i) {
            if (i > 0) out.push_back(',');
            out += (*arr)[i].to_string();
          }
        }
        return out;
      }
      default: return "[object Object]";
    }
  }
};

struct JsEnv {
  std::shared_ptr<JsEnv> parent;
  std::unordered_map<std::string, JsVal> vars;

  JsVal get(const std::string &name) const {
    const auto it = vars.find(name);
    if (it != vars.end()) return it->second;
    if (parent) return parent->get(name);
    return JsVal::undef();
  }

  void define(const std::string &name, JsVal val) {
    vars[name] = std::move(val);
  }

  void assign(const std::string &name, JsVal val) {
    auto it = vars.find(name);
    if (it != vars.end()) {
      it->second = std::move(val);
      return;
    }
    if (parent && parent->has(name)) {
      parent->assign(name, std::move(val));
      return;
    }
    vars[name] = std::move(val);
  }

  bool has(const std::string &name) const {
    if (vars.find(name) != vars.end()) return true;
    return parent ? parent->has(name) : false;
  }
};

enum NativeId : int {
  kNatDocGetById = 1,
  kNatDocQuerySel,
  kNatDocQueryAll,
  kNatDocCreateEl,
  kNatDocGetByTag,
  kNatDocGetByClass,
  kNatDocWrite,
  kNatElAppendChild,
  kNatElRemoveChild,
  kNatElGetAttr,
  kNatElSetAttr,
  kNatElRemoveAttr,
  kNatElAddEventListener,
  kNatClassListAdd,
  kNatClassListRemove,
  kNatClassListToggle,
  kNatClassListContains,
  kNatFetch,
  kNatJsonParse,
  kNatJsonStringify,
  kNatParseInt,
  kNatParseFloat,
  kNatStringCtor,
  kNatNumberCtor,
  kNatBoolCtor,
  kNatSetTimeout,
  kNatConsoleLog,
  kNatLocationAssign,
  kNatMathFloor,
  kNatMathCeil,
  kNatMathRound,
  kNatMathAbs,
  kNatMathMin,
  kNatMathMax,
  kNatEncodeUriComp,
  kNatPromiseThen,
  kNatPromiseCatch,
  kNatRespText,
  kNatRespJson,
  kNatArrPush,
  kNatArrPop,
  kNatArrJoin,
  kNatArrSlice,
  kNatArrIndexOf,
  kNatArrForEach,
  kNatArrMap,
  kNatStrIndexOf,
  kNatStrIncludes,
  kNatStrToLower,
  kNatStrToUpper,
  kNatStrTrim,
  kNatStrSplit,
  kNatStrSlice,
  kNatStrReplace,
  kNatStrStartsWith,
  kNatStrEndsWith,
};

// Bounded JSON.parse implementation
JsVal parse_json_value(std::string_view s, std::size_t &p, int depth, std::size_t max_str) {
  auto skip_ws = [&]() {
    while (p < s.size() && std::isspace(static_cast<unsigned char>(s[p]))) ++p;
  };
  skip_ws();
  if (p >= s.size() || depth > 16) return JsVal::undef();
  const char c = s[p];
  if (c == '"') {
    ++p;
    std::string out;
    while (p < s.size() && s[p] != '"') {
      if (s[p] == '\\' && p + 1 < s.size()) {
        const char e = s[++p];
        switch (e) {
          case '"': case '\\': case '/': out.push_back(e); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': if (p + 4 < s.size()) p += 4; break;
          default: out.push_back(e); break;
        }
        ++p;
      } else {
        if (out.size() < max_str) out.push_back(s[p]);
        ++p;
      }
    }
    if (p < s.size()) ++p;
    return JsVal::string(std::move(out));
  }
  if (c == '{') {
    ++p;
    JsVal obj = JsVal::make_object();
    skip_ws();
    if (p < s.size() && s[p] == '}') { ++p; return obj; }
    std::size_t count = 0;
    while (p < s.size() && count < 256) {
      JsVal key = parse_json_value(s, p, depth + 1, max_str);
      skip_ws();
      if (p >= s.size() || s[p] != ':') break;
      ++p;
      JsVal val = parse_json_value(s, p, depth + 1, max_str);
      if (key.type == JsVal::Type::kString) {
        (*obj.obj)[key.str] = std::move(val);
        ++count;
      }
      skip_ws();
      if (p < s.size() && s[p] == ',') { ++p; continue; }
      if (p < s.size() && s[p] == '}') { ++p; break; }
      break;
    }
    return obj;
  }
  if (c == '[') {
    ++p;
    JsVal arr = JsVal::make_array();
    skip_ws();
    if (p < s.size() && s[p] == ']') { ++p; return arr; }
    while (p < s.size() && arr.arr->size() < 256) {
      arr.arr->push_back(parse_json_value(s, p, depth + 1, max_str));
      skip_ws();
      if (p < s.size() && s[p] == ',') { ++p; continue; }
      if (p < s.size() && s[p] == ']') { ++p; break; }
      break;
    }
    return arr;
  }
  if (s.substr(p, 4) == "true") { p += 4; return JsVal::boolean(true); }
  if (s.substr(p, 5) == "false") { p += 5; return JsVal::boolean(false); }
  if (s.substr(p, 4) == "null") { p += 4; return JsVal::null_v(); }
  if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
    const std::size_t st = p;
    if (s[p] == '-') ++p;
    while (p < s.size() && (std::isdigit(static_cast<unsigned char>(s[p])) ||
                            s[p] == '.' || s[p] == 'e' || s[p] == 'E' ||
                            s[p] == '+' || s[p] == '-')) {
      ++p;
    }
    const std::string lit(s.substr(st, p - st));
    return JsVal::number(std::strtod(lit.c_str(), nullptr));
  }
  return JsVal::undef();
}

enum class FlowCtrl : uint8_t { kNone, kReturn, kBreak, kContinue };

struct RegisteredClickListener {
  int dom_id = -1;
  std::string inline_code;
  JsVal callback;
};

class JsVm {
 public:
  JsVm(DomTree *dom, std::string_view user_agent, const RetroJsFetchFn &fetch_fn,
       const RetroJsLimits &limits)
      : dom_(dom), user_agent_(user_agent), fetch_fn_(fetch_fn), limits_(limits) {
    global_ = std::make_shared<JsEnv>();
    setup_globals();
  }

  void exec_source(std::string_view src) {
    if (aborted_ || src.empty()) return;
    if (script_bytes_ + src.size() > limits_.max_script_bytes) {
      src = src.substr(0, limits_.max_script_bytes - std::min(script_bytes_, limits_.max_script_bytes));
    }
    script_bytes_ += src.size();
    std::vector<Token> toks = tokenize_js(src);
    std::size_t pos = 0;
    FlowCtrl flow = FlowCtrl::kNone;
    JsVal ret;
    exec_stmt_list(toks, pos, global_, flow, ret, false);
  }

  void run_queued_timers() {
    std::size_t ran = 0;
    while (ran < queued_timers_.size() && ran < 16 && !aborted_) {
      JsVal fn = queued_timers_[ran++];
      call_value(fn, JsVal::undef(), {});
    }
  }

  void invoke_handler(int handler_id) {
    if (aborted_ || handler_id < 0 ||
        static_cast<std::size_t>(handler_id) >= listeners_.size()) {
      return;
    }
    const RegisteredClickListener &l = listeners_[handler_id];
    if (!l.inline_code.empty()) {
      exec_source(l.inline_code);
    } else if (l.callback.type == JsVal::Type::kFunc) {
      call_value(l.callback, JsVal::dom(l.dom_id), {});
    }
  }

  int register_inline_click(int dom_id, const std::string &code) {
    if (listeners_.size() >= limits_.max_event_handlers) return -1;
    const int hid = static_cast<int>(listeners_.size());
    listeners_.push_back({dom_id, code, JsVal::undef()});
    if (DomNode *n = dom_->node(dom_id)) n->handler_id = hid;
    return hid;
  }

  const std::vector<RegisteredClickListener> &listeners() const { return listeners_; }
  bool step_limit_hit() const { return step_limit_hit_; }
  bool aborted() const { return aborted_ || dom_->overflowed(); }
  const std::string &redirect_url() const { return redirect_url_; }

 private:
  void setup_globals() {
    JsVal doc = JsVal::make_object();
    (*doc.obj)["getElementById"] = JsVal::native(kNatDocGetById);
    (*doc.obj)["querySelector"] = JsVal::native(kNatDocQuerySel);
    (*doc.obj)["querySelectorAll"] = JsVal::native(kNatDocQueryAll);
    (*doc.obj)["createElement"] = JsVal::native(kNatDocCreateEl);
    (*doc.obj)["getElementsByTagName"] = JsVal::native(kNatDocGetByTag);
    (*doc.obj)["getElementsByClassName"] = JsVal::native(kNatDocGetByClass);
    (*doc.obj)["write"] = JsVal::native(kNatDocWrite);
    (*doc.obj)["__is_document__"] = JsVal::boolean(true);
    global_->define("document", doc);

    JsVal nav = JsVal::make_object();
    (*nav.obj)["userAgent"] = JsVal::string(user_agent_);
    global_->define("navigator", nav);

    JsVal loc = JsVal::make_object();
    (*loc.obj)["__is_location__"] = JsVal::boolean(true);
    (*loc.obj)["href"] = JsVal::string("");
    (*loc.obj)["assign"] = JsVal::native(kNatLocationAssign);
    (*loc.obj)["replace"] = JsVal::native(kNatLocationAssign);
    global_->define("location", loc);

    JsVal json = JsVal::make_object();
    (*json.obj)["parse"] = JsVal::native(kNatJsonParse);
    (*json.obj)["stringify"] = JsVal::native(kNatJsonStringify);
    global_->define("JSON", json);

    JsVal math = JsVal::make_object();
    (*math.obj)["floor"] = JsVal::native(kNatMathFloor);
    (*math.obj)["ceil"] = JsVal::native(kNatMathCeil);
    (*math.obj)["round"] = JsVal::native(kNatMathRound);
    (*math.obj)["abs"] = JsVal::native(kNatMathAbs);
    (*math.obj)["min"] = JsVal::native(kNatMathMin);
    (*math.obj)["max"] = JsVal::native(kNatMathMax);
    global_->define("Math", math);

    JsVal console = JsVal::make_object();
    (*console.obj)["log"] = JsVal::native(kNatConsoleLog);
    (*console.obj)["warn"] = JsVal::native(kNatConsoleLog);
    (*console.obj)["error"] = JsVal::native(kNatConsoleLog);
    global_->define("console", console);

    global_->define("fetch", JsVal::native(kNatFetch));
    global_->define("parseInt", JsVal::native(kNatParseInt));
    global_->define("parseFloat", JsVal::native(kNatParseFloat));
    global_->define("String", JsVal::native(kNatStringCtor));
    global_->define("Number", JsVal::native(kNatNumberCtor));
    global_->define("Boolean", JsVal::native(kNatBoolCtor));
    global_->define("setTimeout", JsVal::native(kNatSetTimeout));
    global_->define("alert", JsVal::native(kNatConsoleLog));
    global_->define("encodeURIComponent", JsVal::native(kNatEncodeUriComp));

    JsVal win = JsVal::make_object();
    (*win.obj)["document"] = doc;
    (*win.obj)["navigator"] = nav;
    (*win.obj)["location"] = loc;
    (*win.obj)["fetch"] = JsVal::native(kNatFetch);
    (*win.obj)["setTimeout"] = JsVal::native(kNatSetTimeout);
    global_->define("window", win);
  }

  bool tick() {
    if (aborted_ || dom_->overflowed()) {
      aborted_ = true;
      return false;
    }
    if (++steps_ > limits_.max_steps) {
      step_limit_hit_ = true;
      aborted_ = true;
      return false;
    }
    return true;
  }

  bool enter_depth() {
    if (++depth_ > limits_.max_recursion_depth) {
      aborted_ = true;
      return false;
    }
    return true;
  }

  void leave_depth() {
    if (depth_ > 0) --depth_;
  }

  static bool is_p(const Token &t, std::string_view p) {
    return t.kind == TokKind::kPunct && t.text == p;
  }

  static bool is_id(const Token &t, std::string_view id) {
    return t.kind == TokKind::kIdent && t.text == id;
  }

  static void skip_balanced(const std::vector<Token> &toks, std::size_t &pos,
                            std::string_view open_p, std::string_view close_p) {
    if (pos >= toks.size() || !is_p(toks[pos], open_p)) return;
    int d = 0;
    while (pos < toks.size() && toks[pos].kind != TokKind::kEof) {
      if (is_p(toks[pos], open_p)) ++d;
      else if (is_p(toks[pos], close_p)) {
        if (--d <= 0) { ++pos; return; }
      }
      ++pos;
    }
  }

  static std::vector<Token> slice_block_tokens(const std::vector<Token> &toks,
                                               std::size_t &pos) {
    std::vector<Token> out;
    if (pos >= toks.size() || !is_p(toks[pos], "{")) return out;
    ++pos;
    int d = 1;
    while (pos < toks.size() && toks[pos].kind != TokKind::kEof) {
      if (is_p(toks[pos], "{")) ++d;
      else if (is_p(toks[pos], "}")) {
        if (--d == 0) { ++pos; break; }
      }
      out.push_back(toks[pos++]);
    }
    out.push_back({TokKind::kEof, "", 0.0});
    return out;
  }

  void exec_stmt_list(const std::vector<Token> &toks, std::size_t &pos,
                      const std::shared_ptr<JsEnv> &env,
                      FlowCtrl &flow, JsVal &ret, bool stop_at_rbrace) {
    if (!enter_depth()) return;
    while (pos < toks.size() && toks[pos].kind != TokKind::kEof &&
           flow == FlowCtrl::kNone && tick()) {
      if (stop_at_rbrace && is_p(toks[pos], "}")) break;
      exec_stmt(toks, pos, env, flow, ret);
    }
    leave_depth();
  }

  void skip_stmt(const std::vector<Token> &toks, std::size_t &pos) {
    if (pos >= toks.size() || toks[pos].kind == TokKind::kEof) return;
    if (is_p(toks[pos], "{")) {
      skip_balanced(toks, pos, "{", "}");
      return;
    }
    if (is_id(toks[pos], "if") || is_id(toks[pos], "while") || is_id(toks[pos], "for")) {
      const bool is_if = is_id(toks[pos], "if");
      ++pos;
      if (pos < toks.size() && is_p(toks[pos], "(")) skip_balanced(toks, pos, "(", ")");
      skip_stmt(toks, pos);
      if (is_if && pos < toks.size() && is_id(toks[pos], "else")) {
        ++pos;
        skip_stmt(toks, pos);
      }
      return;
    }
    int parens = 0;
    while (pos < toks.size() && toks[pos].kind != TokKind::kEof) {
      if (is_p(toks[pos], "(")) ++parens;
      else if (is_p(toks[pos], ")")) { if (parens > 0) --parens; }
      else if (is_p(toks[pos], "{")) { skip_balanced(toks, pos, "{", "}"); return; }
      else if (parens == 0 && is_p(toks[pos], ";")) { ++pos; return; }
      else if (parens == 0 && is_p(toks[pos], "}")) return;
      ++pos;
    }
  }

  void exec_stmt(const std::vector<Token> &toks, std::size_t &pos,
                 const std::shared_ptr<JsEnv> &env,
                 FlowCtrl &flow, JsVal &ret) {
    if (!tick() || pos >= toks.size() || toks[pos].kind == TokKind::kEof) return;
    if (is_p(toks[pos], ";")) { ++pos; return; }
    if (is_p(toks[pos], "{")) {
      ++pos;
      auto block_env = std::make_shared<JsEnv>();
      block_env->parent = env;
      exec_stmt_list(toks, pos, block_env, flow, ret, true);
      if (pos < toks.size() && is_p(toks[pos], "}")) ++pos;
      return;
    }
    if (is_id(toks[pos], "var") || is_id(toks[pos], "let") || is_id(toks[pos], "const")) {
      const bool is_var = is_id(toks[pos], "var");
      ++pos;
      while (pos < toks.size() && toks[pos].kind == TokKind::kIdent && tick()) {
        const std::string name = toks[pos++].text;
        JsVal val = JsVal::undef();
        if (pos < toks.size() && is_p(toks[pos], "=")) {
          ++pos;
          val = eval_expr(toks, pos, env);
        }
        (is_var ? env : env)->define(name, std::move(val));
        if (pos < toks.size() && is_p(toks[pos], ",")) { ++pos; continue; }
        break;
      }
      if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
      return;
    }
    if (is_id(toks[pos], "function")) {
      ++pos;
      std::string fname;
      if (pos < toks.size() && toks[pos].kind == TokKind::kIdent) {
        fname = toks[pos++].text;
      }
      auto fn = parse_func_after_name(toks, pos, env);
      if (!fname.empty() && fn) {
        JsVal v;
        v.type = JsVal::Type::kFunc;
        v.fn = fn;
        env->define(fname, std::move(v));
      }
      return;
    }
    if (is_id(toks[pos], "return")) {
      ++pos;
      if (pos < toks.size() && !is_p(toks[pos], ";") && !is_p(toks[pos], "}") &&
          toks[pos].kind != TokKind::kEof) {
        ret = eval_expr(toks, pos, env);
      } else {
        ret = JsVal::undef();
      }
      if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
      flow = FlowCtrl::kReturn;
      return;
    }
    if (is_id(toks[pos], "break")) {
      ++pos;
      if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
      flow = FlowCtrl::kBreak;
      return;
    }
    if (is_id(toks[pos], "continue")) {
      ++pos;
      if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
      flow = FlowCtrl::kContinue;
      return;
    }
    if (is_id(toks[pos], "if")) {
      ++pos;
      if (pos < toks.size() && is_p(toks[pos], "(")) ++pos;
      const bool cond = eval_expr(toks, pos, env).to_bool();
      if (pos < toks.size() && is_p(toks[pos], ")")) ++pos;
      if (cond) {
        exec_stmt(toks, pos, env, flow, ret);
        if (pos < toks.size() && is_id(toks[pos], "else")) {
          ++pos;
          skip_stmt(toks, pos);
        }
      } else {
        skip_stmt(toks, pos);
        if (pos < toks.size() && is_id(toks[pos], "else")) {
          ++pos;
          exec_stmt(toks, pos, env, flow, ret);
        }
      }
      return;
    }
    if (is_id(toks[pos], "while")) {
      ++pos;
      const std::size_t cond_start = pos;
      if (pos < toks.size() && is_p(toks[pos], "(")) skip_balanced(toks, pos, "(", ")");
      const std::size_t body_start = pos;
      skip_stmt(toks, pos);
      const std::size_t after_while = pos;
      while (tick()) {
        std::size_t cp = cond_start;
        if (cp < toks.size() && is_p(toks[cp], "(")) ++cp;
        if (!eval_expr(toks, cp, env).to_bool()) break;
        std::size_t bp = body_start;
        exec_stmt(toks, bp, env, flow, ret);
        if (flow == FlowCtrl::kBreak) { flow = FlowCtrl::kNone; break; }
        if (flow == FlowCtrl::kContinue) { flow = FlowCtrl::kNone; continue; }
        if (flow == FlowCtrl::kReturn) break;
      }
      pos = after_while;
      return;
    }
    if (is_id(toks[pos], "for")) {
      ++pos;
      if (pos < toks.size() && is_p(toks[pos], "(")) ++pos;
      auto loop_env = std::make_shared<JsEnv>();
      loop_env->parent = env;
      // Init
      if (pos < toks.size() && !is_p(toks[pos], ";")) {
        if (is_id(toks[pos], "var") || is_id(toks[pos], "let") || is_id(toks[pos], "const")) {
          ++pos;
          if (pos < toks.size() && toks[pos].kind == TokKind::kIdent) {
            const std::string vname = toks[pos++].text;
            JsVal v = JsVal::undef();
            if (pos < toks.size() && is_p(toks[pos], "=")) {
              ++pos;
              v = eval_expr(toks, pos, loop_env);
            }
            loop_env->define(vname, std::move(v));
          }
        } else {
          (void)eval_expr(toks, pos, loop_env);
        }
      }
      if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
      const std::size_t cond_pos = pos;
      while (pos < toks.size() && !is_p(toks[pos], ";") && toks[pos].kind != TokKind::kEof) ++pos;
      if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
      const std::size_t step_pos = pos;
      int dp = 1;
      while (pos < toks.size() && toks[pos].kind != TokKind::kEof) {
        if (is_p(toks[pos], "(")) ++dp;
        else if (is_p(toks[pos], ")")) { if (--dp == 0) { ++pos; break; } }
        ++pos;
      }
      const std::size_t body_pos = pos;
      skip_stmt(toks, pos);
      const std::size_t after_for = pos;

      while (tick()) {
        std::size_t cp = cond_pos;
        if (cp < toks.size() && !is_p(toks[cp], ";")) {
          if (!eval_expr(toks, cp, loop_env).to_bool()) break;
        }
        std::size_t bp = body_pos;
        exec_stmt(toks, bp, loop_env, flow, ret);
        if (flow == FlowCtrl::kBreak) { flow = FlowCtrl::kNone; break; }
        if (flow == FlowCtrl::kReturn) break;
        if (flow == FlowCtrl::kContinue) flow = FlowCtrl::kNone;
        std::size_t sp = step_pos;
        if (sp < toks.size() && !is_p(toks[sp], ")")) {
          (void)eval_expr(toks, sp, loop_env);
        }
      }
      pos = after_for;
      return;
    }
    if (is_id(toks[pos], "try")) {
      ++pos;
      exec_stmt(toks, pos, env, flow, ret);
      if (pos < toks.size() && is_id(toks[pos], "catch")) {
        ++pos;
        if (pos < toks.size() && is_p(toks[pos], "(")) skip_balanced(toks, pos, "(", ")");
        skip_stmt(toks, pos);
      }
      if (pos < toks.size() && is_id(toks[pos], "finally")) {
        ++pos;
        exec_stmt(toks, pos, env, flow, ret);
      }
      return;
    }

    (void)eval_expr(toks, pos, env);
    if (pos < toks.size() && is_p(toks[pos], ";")) ++pos;
  }

  std::shared_ptr<JsFunc> parse_func_after_name(const std::vector<Token> &toks,
                                                std::size_t &pos,
                                                const std::shared_ptr<JsEnv> &env) {
    auto fn = std::make_shared<JsFunc>();
    fn->closure = env;
    if (pos < toks.size() && is_p(toks[pos], "(")) {
      ++pos;
      while (pos < toks.size() && !is_p(toks[pos], ")") && toks[pos].kind != TokKind::kEof) {
        if (toks[pos].kind == TokKind::kIdent) fn->params.push_back(toks[pos].text);
        ++pos;
        if (pos < toks.size() && is_p(toks[pos], ",")) ++pos;
      }
      if (pos < toks.size() && is_p(toks[pos], ")")) ++pos;
    }
    fn->body_toks = slice_block_tokens(toks, pos);
    return fn;
  }

  // ---- Expressions ----

  struct LValue {
    enum class Kind : uint8_t { kNone, kVar, kObjProp, kArrIdx, kDomProp, kDomStyleProp, kLocationHref };
    Kind kind = Kind::kNone;
    std::string name;
    JsVal container;
    int idx = -1;
  };

  JsVal eval_expr(const std::vector<Token> &toks, std::size_t &pos,
                  const std::shared_ptr<JsEnv> &env) {
    if (!tick() || !enter_depth()) return JsVal::undef();
    JsVal v = eval_assign(toks, pos, env);
    leave_depth();
    return v;
  }

  JsVal read_lval(const LValue &lv, const std::shared_ptr<JsEnv> &env) {
    switch (lv.kind) {
      case LValue::Kind::kVar: return env->get(lv.name);
      case LValue::Kind::kObjProp: return get_prop(lv.container, lv.name);
      case LValue::Kind::kArrIdx: return get_prop(lv.container, std::to_string(lv.idx));
      case LValue::Kind::kDomProp: return get_dom_prop(lv.idx, lv.name);
      case LValue::Kind::kDomStyleProp: return JsVal::string("");
      case LValue::Kind::kLocationHref: return JsVal::string(redirect_url_);
      default: return JsVal::undef();
    }
  }

  void write_lval(const LValue &lv, const JsVal &val, const std::shared_ptr<JsEnv> &env) {
    switch (lv.kind) {
      case LValue::Kind::kVar:
        env->assign(lv.name, val);
        break;
      case LValue::Kind::kObjProp:
        if (lv.container.type == JsVal::Type::kObject && lv.container.obj) {
          (*lv.container.obj)[lv.name] = val;
        }
        break;
      case LValue::Kind::kArrIdx:
        if (lv.container.type == JsVal::Type::kArray && lv.container.arr && lv.idx >= 0) {
          if (static_cast<std::size_t>(lv.idx) < 512) {
            if (static_cast<std::size_t>(lv.idx) >= lv.container.arr->size()) {
              lv.container.arr->resize(static_cast<std::size_t>(lv.idx) + 1);
            }
            (*lv.container.arr)[static_cast<std::size_t>(lv.idx)] = val;
          }
        }
        break;
      case LValue::Kind::kDomProp:
        set_dom_prop(lv.idx, lv.name, val);
        break;
      case LValue::Kind::kDomStyleProp:
        dom_->set_style_prop(lv.idx, camel_to_kebab(lv.name), val.to_string());
        break;
      case LValue::Kind::kLocationHref:
        redirect_url_ = val.to_string();
        break;
      default:
        break;
    }
  }

  static std::string camel_to_kebab(std::string_view s) {
    std::string out;
    for (char c : s) {
      if (std::isupper(static_cast<unsigned char>(c))) {
        out.push_back('-');
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
      } else {
        out.push_back(c);
      }
    }
    return out;
  }

  JsVal add_vals(const JsVal &a, const JsVal &b) {
    if (a.type == JsVal::Type::kString || b.type == JsVal::Type::kString) {
      const std::string sa = a.to_string();
      const std::string sb = b.to_string();
      if (sa.size() + sb.size() > limits_.max_string_bytes) {
        aborted_ = true;
        return JsVal::undef();
      }
      return JsVal::string(sa + sb);
    }
    return JsVal::number(a.to_number() + b.to_number());
  }

  JsVal eval_assign(const std::vector<Token> &toks, std::size_t &pos,
                    const std::shared_ptr<JsEnv> &env) {
    // Check arrow function: ident => ... or (p1, p2) => ...
    if (pos + 1 < toks.size() && toks[pos].kind == TokKind::kIdent &&
        is_p(toks[pos + 1], "=>")) {
      std::vector<std::string> params{toks[pos].text};
      pos += 2;
      return parse_arrow_body(toks, pos, std::move(params), env);
    }
    if (pos < toks.size() && is_p(toks[pos], "(")) {
      std::size_t scan = pos + 1;
      std::vector<std::string> params;
      bool looks_arrow = true;
      while (scan < toks.size() && !is_p(toks[scan], ")")) {
        if (toks[scan].kind != TokKind::kIdent) { looks_arrow = false; break; }
        params.push_back(toks[scan++].text);
        if (scan < toks.size() && is_p(toks[scan], ",")) ++scan;
        else if (scan < toks.size() && !is_p(toks[scan], ")")) { looks_arrow = false; break; }
      }
      if (looks_arrow && scan + 1 < toks.size() && is_p(toks[scan], ")") &&
          is_p(toks[scan + 1], "=>")) {
        pos = scan + 2;
        return parse_arrow_body(toks, pos, std::move(params), env);
      }
    }

    LValue lv;
    JsVal lhs = eval_ternary(toks, pos, env, &lv);
    if (pos < toks.size() &&
        (is_p(toks[pos], "=") || is_p(toks[pos], "+=") || is_p(toks[pos], "-=") ||
         is_p(toks[pos], "*=") || is_p(toks[pos], "/="))) {
      const std::string op = toks[pos++].text;
      JsVal rhs = eval_assign(toks, pos, env);
      JsVal res = rhs;
      if (op == "+=") res = add_vals(lhs, rhs);
      else if (op == "-=") res = JsVal::number(lhs.to_number() - rhs.to_number());
      else if (op == "*=") res = JsVal::number(lhs.to_number() * rhs.to_number());
      else if (op == "/=") res = JsVal::number(lhs.to_number() / rhs.to_number());
      write_lval(lv, res, env);
      return res;
    }
    return lhs;
  }

  JsVal parse_arrow_body(const std::vector<Token> &toks, std::size_t &pos,
                         std::vector<std::string> params,
                         const std::shared_ptr<JsEnv> &env) {
    auto fn = std::make_shared<JsFunc>();
    fn->params = std::move(params);
    fn->closure = env;
    if (pos < toks.size() && is_p(toks[pos], "{")) {
      fn->body_toks = slice_block_tokens(toks, pos);
      fn->is_expr_body = false;
    } else {
      fn->is_expr_body = true;
      int p = 0, b = 0, c = 0;
      while (pos < toks.size() && toks[pos].kind != TokKind::kEof) {
        if (p == 0 && b == 0 && c == 0 &&
            (is_p(toks[pos], ")") || is_p(toks[pos], ",") || is_p(toks[pos], ";") ||
             is_p(toks[pos], "}") || is_p(toks[pos], "]"))) {
          break;
        }
        if (is_p(toks[pos], "(")) ++p;
        else if (is_p(toks[pos], ")")) --p;
        else if (is_p(toks[pos], "[")) ++b;
        else if (is_p(toks[pos], "]")) --b;
        else if (is_p(toks[pos], "{")) ++c;
        else if (is_p(toks[pos], "}")) --c;
        fn->body_toks.push_back(toks[pos++]);
      }
      fn->body_toks.push_back({TokKind::kEof, "", 0.0});
    }
    JsVal v;
    v.type = JsVal::Type::kFunc;
    v.fn = fn;
    return v;
  }

  JsVal eval_ternary(const std::vector<Token> &toks, std::size_t &pos,
                     const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_or(toks, pos, env, lv);
    if (pos < toks.size() && is_p(toks[pos], "?")) {
      if (lv) lv->kind = LValue::Kind::kNone;
      ++pos;
      JsVal t = eval_assign(toks, pos, env);
      if (pos < toks.size() && is_p(toks[pos], ":")) ++pos;
      JsVal f = eval_assign(toks, pos, env);
      return v.to_bool() ? t : f;
    }
    return v;
  }

  JsVal eval_or(const std::vector<Token> &toks, std::size_t &pos,
                const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_and(toks, pos, env, lv);
    while (pos < toks.size() && is_p(toks[pos], "||") && tick()) {
      if (lv) lv->kind = LValue::Kind::kNone;
      ++pos;
      JsVal r = eval_and(toks, pos, env, nullptr);
      if (!v.to_bool()) v = r;
    }
    return v;
  }

  JsVal eval_and(const std::vector<Token> &toks, std::size_t &pos,
                 const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_eq(toks, pos, env, lv);
    while (pos < toks.size() && is_p(toks[pos], "&&") && tick()) {
      if (lv) lv->kind = LValue::Kind::kNone;
      ++pos;
      JsVal r = eval_eq(toks, pos, env, nullptr);
      v = v.to_bool() ? r : v;
    }
    return v;
  }

  static bool strict_eq(const JsVal &a, const JsVal &b) {
    if (a.type != b.type) return false;
    switch (a.type) {
      case JsVal::Type::kUndefined: case JsVal::Type::kNull: return true;
      case JsVal::Type::kBool: return a.b == b.b;
      case JsVal::Type::kNumber: return a.num == b.num;
      case JsVal::Type::kString: return a.str == b.str;
      case JsVal::Type::kDomNode: return a.dom_id == b.dom_id;
      default: return false;
    }
  }

  JsVal eval_eq(const std::vector<Token> &toks, std::size_t &pos,
                const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_rel(toks, pos, env, lv);
    while (pos < toks.size() &&
           (is_p(toks[pos], "===") || is_p(toks[pos], "!==") ||
            is_p(toks[pos], "==") || is_p(toks[pos], "!="))) {
      if (lv) lv->kind = LValue::Kind::kNone;
      const std::string op = toks[pos++].text;
      JsVal r = eval_rel(toks, pos, env, nullptr);
      bool eq = false;
      if (op == "===" || op == "!==") {
        eq = strict_eq(v, r);
      } else if (v.type == r.type) {
        eq = strict_eq(v, r);
      } else if ((v.type == JsVal::Type::kNull && r.type == JsVal::Type::kUndefined) ||
                 (v.type == JsVal::Type::kUndefined && r.type == JsVal::Type::kNull)) {
        eq = true;
      } else {
        eq = (v.to_number() == r.to_number());
      }
      v = JsVal::boolean((op[0] == '!') ? !eq : eq);
    }
    return v;
  }

  JsVal eval_rel(const std::vector<Token> &toks, std::size_t &pos,
                 const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_add(toks, pos, env, lv);
    while (pos < toks.size() &&
           (is_p(toks[pos], "<") || is_p(toks[pos], "<=") ||
            is_p(toks[pos], ">") || is_p(toks[pos], ">="))) {
      if (lv) lv->kind = LValue::Kind::kNone;
      const std::string op = toks[pos++].text;
      JsVal r = eval_add(toks, pos, env, nullptr);
      const double a = v.to_number(), b = r.to_number();
      bool res = false;
      if (op == "<") res = a < b;
      else if (op == "<=") res = a <= b;
      else if (op == ">") res = a > b;
      else if (op == ">=") res = a >= b;
      v = JsVal::boolean(res);
    }
    return v;
  }

  JsVal eval_add(const std::vector<Token> &toks, std::size_t &pos,
                 const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_mul(toks, pos, env, lv);
    while (pos < toks.size() && (is_p(toks[pos], "+") || is_p(toks[pos], "-")) && tick()) {
      if (lv) lv->kind = LValue::Kind::kNone;
      const bool plus = is_p(toks[pos++], "+");
      JsVal r = eval_mul(toks, pos, env, nullptr);
      v = plus ? add_vals(v, r) : JsVal::number(v.to_number() - r.to_number());
    }
    return v;
  }

  JsVal eval_mul(const std::vector<Token> &toks, std::size_t &pos,
                 const std::shared_ptr<JsEnv> &env, LValue *lv) {
    JsVal v = eval_unary(toks, pos, env, lv);
    while (pos < toks.size() &&
           (is_p(toks[pos], "*") || is_p(toks[pos], "/") || is_p(toks[pos], "%"))) {
      if (lv) lv->kind = LValue::Kind::kNone;
      const std::string op = toks[pos++].text;
      JsVal r = eval_unary(toks, pos, env, nullptr);
      const double a = v.to_number(), b = r.to_number();
      if (op == "*") v = JsVal::number(a * b);
      else if (op == "/") v = JsVal::number(b == 0.0 ? 0.0 : a / b);
      else v = JsVal::number(b == 0.0 ? 0.0 : std::fmod(a, b));
    }
    return v;
  }

  JsVal eval_unary(const std::vector<Token> &toks, std::size_t &pos,
                   const std::shared_ptr<JsEnv> &env, LValue *lv) {
    if (pos >= toks.size()) return JsVal::undef();
    if (is_p(toks[pos], "!")) {
      ++pos;
      return JsVal::boolean(!eval_unary(toks, pos, env, nullptr).to_bool());
    }
    if (is_p(toks[pos], "-")) {
      ++pos;
      return JsVal::number(-eval_unary(toks, pos, env, nullptr).to_number());
    }
    if (is_p(toks[pos], "+")) {
      ++pos;
      return JsVal::number(eval_unary(toks, pos, env, nullptr).to_number());
    }
    if (is_id(toks[pos], "typeof")) {
      ++pos;
      JsVal v = eval_unary(toks, pos, env, nullptr);
      switch (v.type) {
        case JsVal::Type::kUndefined: return JsVal::string("undefined");
        case JsVal::Type::kBool: return JsVal::string("boolean");
        case JsVal::Type::kNumber: return JsVal::string("number");
        case JsVal::Type::kString: return JsVal::string("string");
        case JsVal::Type::kFunc: case JsVal::Type::kNative: return JsVal::string("function");
        default: return JsVal::string("object");
      }
    }
    if (is_p(toks[pos], "++") || is_p(toks[pos], "--")) {
      const double delta = is_p(toks[pos++], "++") ? 1.0 : -1.0;
      LValue sub;
      JsVal cur = eval_postfix(toks, pos, env, &sub);
      JsVal nxt = JsVal::number(cur.to_number() + delta);
      write_lval(sub, nxt, env);
      return nxt;
    }
    return eval_postfix(toks, pos, env, lv);
  }

  JsVal eval_postfix(const std::vector<Token> &toks, std::size_t &pos,
                     const std::shared_ptr<JsEnv> &env, LValue *lv) {
    LValue cur_lv;
    JsVal v = eval_primary(toks, pos, env, &cur_lv);
    JsVal this_v = JsVal::undef();
    while (pos < toks.size() && tick()) {
      if (is_p(toks[pos], ".")) {
        ++pos;
        if (pos >= toks.size()) break;
        const std::string prop = toks[pos++].text;
        this_v = v;
        if (v.type == JsVal::Type::kDomNode) {
          if (prop == "style") {
            JsVal sty = JsVal::make_object();
            (*sty.obj)["__dom_style_id__"] = JsVal::number(v.dom_id);
            cur_lv.kind = LValue::Kind::kNone;
            v = sty;
            continue;
          }
          if (prop == "classList") {
            JsVal cl = JsVal::make_object();
            (*cl.obj)["add"] = JsVal::native(kNatClassListAdd, v.dom_id);
            (*cl.obj)["remove"] = JsVal::native(kNatClassListRemove, v.dom_id);
            (*cl.obj)["toggle"] = JsVal::native(kNatClassListToggle, v.dom_id);
            (*cl.obj)["contains"] = JsVal::native(kNatClassListContains, v.dom_id);
            cur_lv.kind = LValue::Kind::kNone;
            v = cl;
            continue;
          }
          cur_lv = {LValue::Kind::kDomProp, prop, JsVal::undef(), v.dom_id};
          v = get_dom_prop(v.dom_id, prop);
        } else if (v.type == JsVal::Type::kObject && v.obj &&
                   v.obj->count("__dom_style_id__")) {
          const int did = static_cast<int>((*v.obj)["__dom_style_id__"].num);
          cur_lv = {LValue::Kind::kDomStyleProp, prop, JsVal::undef(), did};
          v = JsVal::string("");
        } else if (v.type == JsVal::Type::kObject && v.obj &&
                   v.obj->count("__is_location__") && prop == "href") {
          cur_lv = {LValue::Kind::kLocationHref, "href", JsVal::undef(), -1};
          v = JsVal::string(redirect_url_);
        } else {
          cur_lv = {LValue::Kind::kObjProp, prop, v, -1};
          v = get_prop(v, prop);
        }
      } else if (is_p(toks[pos], "[")) {
        ++pos;
        JsVal idx_v = eval_expr(toks, pos, env);
        if (pos < toks.size() && is_p(toks[pos], "]")) ++pos;
        this_v = v;
        if (v.type == JsVal::Type::kArray) {
          const int idx = static_cast<int>(idx_v.to_number());
          cur_lv = {LValue::Kind::kArrIdx, "", v, idx};
          v = get_prop(v, std::to_string(idx));
        } else {
          const std::string k = idx_v.to_string();
          cur_lv = {LValue::Kind::kObjProp, k, v, -1};
          v = get_prop(v, k);
        }
      } else if (is_p(toks[pos], "(")) {
        ++pos;
        std::vector<JsVal> args;
        while (pos < toks.size() && !is_p(toks[pos], ")") && toks[pos].kind != TokKind::kEof) {
          args.push_back(eval_assign(toks, pos, env));
          if (pos < toks.size() && is_p(toks[pos], ",")) ++pos;
          else break;
        }
        if (pos < toks.size() && is_p(toks[pos], ")")) ++pos;
        v = call_value(v, this_v, args);
        this_v = JsVal::undef();
        cur_lv.kind = LValue::Kind::kNone;
      } else if (is_p(toks[pos], "++") || is_p(toks[pos], "--")) {
        const double delta = is_p(toks[pos++], "++") ? 1.0 : -1.0;
        JsVal old = v;
        write_lval(cur_lv, JsVal::number(old.to_number() + delta), env);
        cur_lv.kind = LValue::Kind::kNone;
        v = old;
      } else {
        break;
      }
    }
    if (lv) *lv = std::move(cur_lv);
    return v;
  }

  JsVal eval_primary(const std::vector<Token> &toks, std::size_t &pos,
                     const std::shared_ptr<JsEnv> &env, LValue *lv) {
    if (pos >= toks.size()) return JsVal::undef();
    const Token &t = toks[pos];
    if (t.kind == TokKind::kNumber) { ++pos; return JsVal::number(t.num); }
    if (t.kind == TokKind::kString) { ++pos; return JsVal::string(t.text); }
    if (t.kind == TokKind::kIdent) {
      if (t.text == "true") { ++pos; return JsVal::boolean(true); }
      if (t.text == "false") { ++pos; return JsVal::boolean(false); }
      if (t.text == "null") { ++pos; return JsVal::null_v(); }
      if (t.text == "undefined") { ++pos; return JsVal::undef(); }
      if (t.text == "function") {
        ++pos;
        if (pos < toks.size() && toks[pos].kind == TokKind::kIdent) ++pos;
        auto fn = parse_func_after_name(toks, pos, env);
        JsVal v;
        v.type = JsVal::Type::kFunc;
        v.fn = fn;
        return v;
      }
      if (t.text == "new") {
        ++pos;
        return eval_postfix(toks, pos, env, nullptr);
      }
      ++pos;
      if (lv) *lv = {LValue::Kind::kVar, t.text, JsVal::undef(), -1};
      return env->get(t.text);
    }
    if (is_p(t, "(")) {
      ++pos;
      JsVal v = eval_expr(toks, pos, env);
      if (pos < toks.size() && is_p(toks[pos], ")")) ++pos;
      return v;
    }
    if (is_p(t, "[")) {
      ++pos;
      JsVal arr = JsVal::make_array();
      while (pos < toks.size() && !is_p(toks[pos], "]") && toks[pos].kind != TokKind::kEof) {
        if (arr.arr->size() < 256) arr.arr->push_back(eval_assign(toks, pos, env));
        if (pos < toks.size() && is_p(toks[pos], ",")) ++pos;
        else break;
      }
      if (pos < toks.size() && is_p(toks[pos], "]")) ++pos;
      return arr;
    }
    if (is_p(t, "{")) {
      ++pos;
      JsVal obj = JsVal::make_object();
      while (pos < toks.size() && !is_p(toks[pos], "}") && toks[pos].kind != TokKind::kEof) {
        std::string key;
        if (toks[pos].kind == TokKind::kIdent || toks[pos].kind == TokKind::kString ||
            toks[pos].kind == TokKind::kNumber) {
          key = toks[pos++].text;
        } else {
          break;
        }
        if (pos < toks.size() && is_p(toks[pos], ":")) ++pos;
        JsVal val = eval_assign(toks, pos, env);
        if (obj.obj->size() < 256) (*obj.obj)[key] = std::move(val);
        if (pos < toks.size() && is_p(toks[pos], ",")) ++pos;
        else break;
      }
      if (pos < toks.size() && is_p(toks[pos], "}")) ++pos;
      return obj;
    }
    ++pos;
    return JsVal::undef();
  }

  // ---- Property & DOM access ----

  JsVal get_dom_prop(int id, const std::string &prop) {
    const DomNode *n = dom_->node(id);
    if (!n) return JsVal::undef();
    if (prop == "id") return JsVal::string(dom_->get_attr(id, "id"));
    if (prop == "tagName") return JsVal::string(to_upper_str(n->tag));
    if (prop == "className") return JsVal::string(dom_->get_attr(id, "class"));
    if (prop == "textContent" || prop == "innerText") {
      return JsVal::string(dom_->get_text_content(id));
    }
    if (prop == "innerHTML") return JsVal::string(dom_->serialize_children(id));
    if (prop == "href" || prop == "src" || prop == "alt" || prop == "value") {
      return JsVal::string(dom_->get_attr(id, prop));
    }
    if (prop == "parentNode") return n->parent >= 0 ? JsVal::dom(n->parent) : JsVal::null_v();
    if (prop == "children") {
      JsVal arr = JsVal::make_array();
      for (int ch : n->children) {
        const DomNode *cn = dom_->node(ch);
        if (cn && !cn->is_text) arr.arr->push_back(JsVal::dom(ch));
      }
      return arr;
    }
    if (prop == "appendChild") return JsVal::native(kNatElAppendChild, id);
    if (prop == "removeChild") return JsVal::native(kNatElRemoveChild, id);
    if (prop == "getAttribute") return JsVal::native(kNatElGetAttr, id);
    if (prop == "setAttribute") return JsVal::native(kNatElSetAttr, id);
    if (prop == "removeAttribute") return JsVal::native(kNatElRemoveAttr, id);
    if (prop == "addEventListener") return JsVal::native(kNatElAddEventListener, id);
    return JsVal::undef();
  }

  void set_dom_prop(int id, const std::string &prop, const JsVal &val) {
    DomNode *n = dom_->node(id);
    if (!n) return;
    if (prop == "textContent" || prop == "innerText") {
      dom_->set_text_content(id, val.to_string());
    } else if (prop == "innerHTML") {
      n->children.clear();
      dom_->parse_fragment_into(id, val.to_string());
    } else if (prop == "className") {
      dom_->set_attr(id, "class", val.to_string());
    } else if (prop == "id" || prop == "href" || prop == "src" ||
               prop == "alt" || prop == "value") {
      dom_->set_attr(id, prop, val.to_string());
    } else if (prop == "onclick" && val.type == JsVal::Type::kFunc) {
      if (listeners_.size() < limits_.max_event_handlers) {
        const int hid = static_cast<int>(listeners_.size());
        listeners_.push_back({id, "", val});
        n->handler_id = hid;
      }
    }
  }

  JsVal get_prop(const JsVal &obj, const std::string &prop) {
    if (obj.type == JsVal::Type::kObject && obj.obj) {
      if (obj.obj->count("__is_document__")) {
        if (prop == "body") {
          const auto bs = dom_->query_selector_all("body");
          return bs.empty() ? JsVal::dom(0) : JsVal::dom(bs[0]);
        }
        if (prop == "title") {
          const auto ts = dom_->query_selector_all("title");
          return ts.empty() ? JsVal::string("") : JsVal::string(dom_->get_text_content(ts[0]));
        }
      }
      const auto it = obj.obj->find(prop);
      return (it != obj.obj->end()) ? it->second : JsVal::undef();
    }
    if (obj.type == JsVal::Type::kArray && obj.arr) {
      if (prop == "length") return JsVal::number(static_cast<double>(obj.arr->size()));
      if (prop == "push") return JsVal::native(kNatArrPush);
      if (prop == "pop") return JsVal::native(kNatArrPop);
      if (prop == "join") return JsVal::native(kNatArrJoin);
      if (prop == "slice") return JsVal::native(kNatArrSlice);
      if (prop == "indexOf") return JsVal::native(kNatArrIndexOf);
      if (prop == "forEach") return JsVal::native(kNatArrForEach);
      if (prop == "map") return JsVal::native(kNatArrMap);
      char *end = nullptr;
      const long idx = std::strtol(prop.c_str(), &end, 10);
      if (end && *end == '\0' && idx >= 0 &&
          static_cast<std::size_t>(idx) < obj.arr->size()) {
        return (*obj.arr)[static_cast<std::size_t>(idx)];
      }
      return JsVal::undef();
    }
    if (obj.type == JsVal::Type::kString) {
      if (prop == "length") return JsVal::number(static_cast<double>(obj.str.size()));
      if (prop == "indexOf") return JsVal::native(kNatStrIndexOf);
      if (prop == "includes") return JsVal::native(kNatStrIncludes);
      if (prop == "toLowerCase") return JsVal::native(kNatStrToLower);
      if (prop == "toUpperCase") return JsVal::native(kNatStrToUpper);
      if (prop == "trim") return JsVal::native(kNatStrTrim);
      if (prop == "split") return JsVal::native(kNatStrSplit);
      if (prop == "slice" || prop == "substring") return JsVal::native(kNatStrSlice);
      if (prop == "replace") return JsVal::native(kNatStrReplace);
      if (prop == "startsWith") return JsVal::native(kNatStrStartsWith);
      if (prop == "endsWith") return JsVal::native(kNatStrEndsWith);
    }
    return JsVal::undef();
  }

  JsVal make_resolved_promise(JsVal val) {
    JsVal p = JsVal::make_object();
    (*p.obj)["__resolved__"] = std::move(val);
    (*p.obj)["then"] = JsVal::native(kNatPromiseThen);
    (*p.obj)["catch"] = JsVal::native(kNatPromiseCatch);
    return p;
  }

  JsVal make_rejected_promise() {
    JsVal p = JsVal::make_object();
    (*p.obj)["__rejected__"] = JsVal::boolean(true);
    (*p.obj)["then"] = JsVal::native(kNatPromiseThen);
    (*p.obj)["catch"] = JsVal::native(kNatPromiseCatch);
    return p;
  }

  JsVal call_value(const JsVal &callee, const JsVal &this_v,
                   const std::vector<JsVal> &args) {
    if (!tick() || !enter_depth()) return JsVal::undef();
    JsVal result = JsVal::undef();
    if (callee.type == JsVal::Type::kFunc && callee.fn) {
      auto call_env = std::make_shared<JsEnv>();
      call_env->parent = callee.fn->closure ? callee.fn->closure : global_;
      for (std::size_t i = 0; i < callee.fn->params.size(); ++i) {
        call_env->define(callee.fn->params[i],
                         i < args.size() ? args[i] : JsVal::undef());
      }
      std::size_t fp = 0;
      if (callee.fn->is_expr_body) {
        result = eval_expr(callee.fn->body_toks, fp, call_env);
      } else {
        FlowCtrl flow = FlowCtrl::kNone;
        exec_stmt_list(callee.fn->body_toks, fp, call_env, flow, result, false);
      }
    } else if (callee.type == JsVal::Type::kNative) {
      result = call_native(callee.native_id, callee.native_aux, this_v, args);
    }
    leave_depth();
    return result;
  }

  JsVal call_native(int nid, int aux, const JsVal &this_v,
                    const std::vector<JsVal> &args) {
    auto arg = [&](std::size_t idx) -> JsVal {
      return idx < args.size() ? args[idx] : JsVal::undef();
    };
    switch (nid) {
      case kNatDocGetById: {
        const int id = dom_->find_by_id(arg(0).to_string());
        return id >= 0 ? JsVal::dom(id) : JsVal::null_v();
      }
      case kNatDocQuerySel: {
        const auto ids = dom_->query_selector_all(arg(0).to_string());
        return ids.empty() ? JsVal::null_v() : JsVal::dom(ids[0]);
      }
      case kNatDocQueryAll: {
        const auto ids = dom_->query_selector_all(arg(0).to_string());
        JsVal arr = JsVal::make_array();
        for (int id : ids) arr.arr->push_back(JsVal::dom(id));
        return arr;
      }
      case kNatDocGetByTag: {
        const auto ids = dom_->query_selector_all(arg(0).to_string());
        JsVal arr = JsVal::make_array();
        for (int id : ids) arr.arr->push_back(JsVal::dom(id));
        return arr;
      }
      case kNatDocGetByClass: {
        const auto ids = dom_->query_selector_all("." + arg(0).to_string());
        JsVal arr = JsVal::make_array();
        for (int id : ids) arr.arr->push_back(JsVal::dom(id));
        return arr;
      }
      case kNatDocCreateEl: {
        const int id = dom_->create_element(arg(0).to_string());
        return id >= 0 ? JsVal::dom(id) : JsVal::null_v();
      }
      case kNatDocWrite: {
        const auto bs = dom_->query_selector_all("body");
        const int target = bs.empty() ? 0 : bs[0];
        dom_->parse_fragment_into(target, arg(0).to_string());
        return JsVal::undef();
      }
      case kNatElAppendChild: {
        if (arg(0).type == JsVal::Type::kDomNode) {
          dom_->append_child(aux, arg(0).dom_id);
          return arg(0);
        }
        return JsVal::undef();
      }
      case kNatElRemoveChild: {
        if (arg(0).type == JsVal::Type::kDomNode) {
          dom_->remove_child(aux, arg(0).dom_id);
          return arg(0);
        }
        return JsVal::undef();
      }
      case kNatElGetAttr:
        return JsVal::string(dom_->get_attr(aux, arg(0).to_string()));
      case kNatElSetAttr:
        dom_->set_attr(aux, arg(0).to_string(), arg(1).to_string());
        return JsVal::undef();
      case kNatElRemoveAttr:
        dom_->remove_attr(aux, arg(0).to_string());
        return JsVal::undef();
      case kNatElAddEventListener: {
        if (to_lower_str(arg(0).to_string()) == "click" &&
            arg(1).type == JsVal::Type::kFunc &&
            listeners_.size() < limits_.max_event_handlers) {
          const int hid = static_cast<int>(listeners_.size());
          listeners_.push_back({aux, "", arg(1)});
          if (DomNode *n = dom_->node(aux)) n->handler_id = hid;
        }
        return JsVal::undef();
      }
      case kNatClassListAdd:
      case kNatClassListRemove:
      case kNatClassListToggle:
      case kNatClassListContains: {
        const std::string cls = trim_str(arg(0).to_string());
        std::istringstream iss(dom_->get_attr(aux, "class"));
        std::vector<std::string> parts;
        std::string tok;
        bool found = false;
        while (iss >> tok) {
          if (tok == cls) found = true;
          parts.push_back(tok);
        }
        if (nid == kNatClassListContains) return JsVal::boolean(found);
        if (nid == kNatClassListAdd && !found && !cls.empty()) parts.push_back(cls);
        if ((nid == kNatClassListRemove || (nid == kNatClassListToggle && found))) {
          parts.erase(std::remove(parts.begin(), parts.end(), cls), parts.end());
        } else if (nid == kNatClassListToggle && !found && !cls.empty()) {
          parts.push_back(cls);
        }
        std::string joined;
        for (std::size_t i = 0; i < parts.size(); ++i) {
          if (i > 0) joined.push_back(' ');
          joined += parts[i];
        }
        dom_->set_attr(aux, "class", joined);
        return JsVal::boolean(nid == kNatClassListToggle ? !found : true);
      }
      case kNatFetch: {
        if (!fetch_fn_ || fetches_used_ >= limits_.max_fetches) {
          return make_rejected_promise();
        }
        ++fetches_used_;
        std::string body;
        long status = 0;
        if (!fetch_fn_(arg(0).to_string(), &body, &status)) {
          return make_rejected_promise();
        }
        if (body.size() > limits_.max_string_bytes * 2) {
          body.resize(limits_.max_string_bytes * 2);
        }
        JsVal resp = JsVal::make_object();
        (*resp.obj)["ok"] = JsVal::boolean(status >= 200 && status < 300);
        (*resp.obj)["status"] = JsVal::number(static_cast<double>(status));
        (*resp.obj)["__body__"] = JsVal::string(std::move(body));
        (*resp.obj)["text"] = JsVal::native(kNatRespText);
        (*resp.obj)["json"] = JsVal::native(kNatRespJson);
        return make_resolved_promise(std::move(resp));
      }
      case kNatRespText: {
        const std::string b = (this_v.type == JsVal::Type::kObject && this_v.obj)
                                  ? (*this_v.obj)["__body__"].to_string()
                                  : "";
        return make_resolved_promise(JsVal::string(b));
      }
      case kNatRespJson: {
        const std::string b = (this_v.type == JsVal::Type::kObject && this_v.obj)
                                  ? (*this_v.obj)["__body__"].to_string()
                                  : "";
        std::size_t p = 0;
        return make_resolved_promise(parse_json_value(b, p, 0, limits_.max_string_bytes));
      }
      case kNatPromiseThen: {
        if (this_v.type == JsVal::Type::kObject && this_v.obj) {
          if (this_v.obj->count("__rejected__")) return this_v;
          JsVal val = (*this_v.obj)["__resolved__"];
          if (arg(0).type == JsVal::Type::kFunc || arg(0).type == JsVal::Type::kNative) {
            JsVal out = call_value(arg(0), JsVal::undef(), {val});
            if (out.type == JsVal::Type::kObject && out.obj &&
                (out.obj->count("__resolved__") || out.obj->count("__rejected__"))) {
              return out;
            }
            return make_resolved_promise(std::move(out));
          }
          return make_resolved_promise(std::move(val));
        }
        return make_rejected_promise();
      }
      case kNatPromiseCatch: {
        if (this_v.type == JsVal::Type::kObject && this_v.obj &&
            this_v.obj->count("__rejected__") &&
            (arg(0).type == JsVal::Type::kFunc || arg(0).type == JsVal::Type::kNative)) {
          return make_resolved_promise(call_value(arg(0), JsVal::undef(), {JsVal::string("error")}));
        }
        return this_v;
      }
      case kNatJsonParse: {
        const std::string s = arg(0).to_string();
        std::size_t p = 0;
        return parse_json_value(s, p, 0, limits_.max_string_bytes);
      }
      case kNatJsonStringify:
        return JsVal::string(arg(0).to_string());
      case kNatParseInt:
        return JsVal::number(static_cast<double>(std::strtol(arg(0).to_string().c_str(), nullptr, 10)));
      case kNatParseFloat:
        return JsVal::number(std::strtod(arg(0).to_string().c_str(), nullptr));
      case kNatStringCtor:
        return JsVal::string(arg(0).to_string());
      case kNatNumberCtor:
        return JsVal::number(arg(0).to_number());
      case kNatBoolCtor:
        return JsVal::boolean(arg(0).to_bool());
      case kNatSetTimeout:
        if (arg(0).type == JsVal::Type::kFunc && queued_timers_.size() < 16) {
          queued_timers_.push_back(arg(0));
        }
        return JsVal::number(static_cast<double>(queued_timers_.size()));
      case kNatConsoleLog:
        return JsVal::undef();
      case kNatLocationAssign:
        redirect_url_ = arg(0).to_string();
        return JsVal::undef();
      case kNatMathFloor: return JsVal::number(std::floor(arg(0).to_number()));
      case kNatMathCeil: return JsVal::number(std::ceil(arg(0).to_number()));
      case kNatMathRound: return JsVal::number(std::round(arg(0).to_number()));
      case kNatMathAbs: return JsVal::number(std::fabs(arg(0).to_number()));
      case kNatMathMin: return JsVal::number(std::min(arg(0).to_number(), arg(1).to_number()));
      case kNatMathMax: return JsVal::number(std::max(arg(0).to_number(), arg(1).to_number()));
      case kNatEncodeUriComp: {
        const std::string s = arg(0).to_string();
        std::string out;
        for (unsigned char c : s) {
          if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
          } else {
            char hex[4];
            std::snprintf(hex, sizeof(hex), "%%%02X", static_cast<unsigned>(c));
            out += hex;
          }
        }
        return JsVal::string(std::move(out));
      }
      case kNatArrPush:
        if (this_v.type == JsVal::Type::kArray && this_v.arr) {
          for (const auto &a : args) {
            if (this_v.arr->size() < 512) this_v.arr->push_back(a);
          }
          return JsVal::number(static_cast<double>(this_v.arr->size()));
        }
        return JsVal::number(0);
      case kNatArrPop:
        if (this_v.type == JsVal::Type::kArray && this_v.arr && !this_v.arr->empty()) {
          JsVal back = this_v.arr->back();
          this_v.arr->pop_back();
          return back;
        }
        return JsVal::undef();
      case kNatArrJoin: {
        if (this_v.type != JsVal::Type::kArray || !this_v.arr) return JsVal::string("");
        const std::string sep = args.empty() ? "," : arg(0).to_string();
        std::string out;
        for (std::size_t i = 0; i < this_v.arr->size(); ++i) {
          if (i > 0) out += sep;
          const std::string item = (*this_v.arr)[i].to_string();
          if (out.size() + item.size() > limits_.max_string_bytes) {
            aborted_ = true;
            break;
          }
          out += item;
        }
        return JsVal::string(std::move(out));
      }
      case kNatArrIndexOf: {
        if (this_v.type != JsVal::Type::kArray || !this_v.arr) return JsVal::number(-1);
        for (std::size_t i = 0; i < this_v.arr->size(); ++i) {
          if (strict_eq((*this_v.arr)[i], arg(0))) return JsVal::number(static_cast<double>(i));
        }
        return JsVal::number(-1);
      }
      case kNatArrForEach: {
        if (this_v.type == JsVal::Type::kArray && this_v.arr) {
          for (std::size_t i = 0; i < this_v.arr->size() && tick(); ++i) {
            call_value(arg(0), JsVal::undef(), {(*this_v.arr)[i], JsVal::number(static_cast<double>(i))});
          }
        }
        return JsVal::undef();
      }
      case kNatArrMap: {
        JsVal res = JsVal::make_array();
        if (this_v.type == JsVal::Type::kArray && this_v.arr) {
          for (std::size_t i = 0; i < this_v.arr->size() && tick(); ++i) {
            res.arr->push_back(call_value(arg(0), JsVal::undef(),
                                          {(*this_v.arr)[i], JsVal::number(static_cast<double>(i))}));
          }
        }
        return res;
      }
      case kNatStrIndexOf: {
        const std::size_t f = this_v.str.find(arg(0).to_string());
        return JsVal::number(f == std::string::npos ? -1.0 : static_cast<double>(f));
      }
      case kNatStrIncludes:
        return JsVal::boolean(this_v.str.find(arg(0).to_string()) != std::string::npos);
      case kNatStrToLower:
        return JsVal::string(to_lower_str(this_v.str));
      case kNatStrToUpper:
        return JsVal::string(to_upper_str(this_v.str));
      case kNatStrTrim:
        return JsVal::string(trim_str(this_v.str));
      case kNatStrSplit: {
        JsVal arr = JsVal::make_array();
        const std::string sep = arg(0).to_string();
        if (sep.empty()) {
          for (char c : this_v.str) {
            if (arr.arr->size() >= 256) break;
            arr.arr->push_back(JsVal::string(std::string(1, c)));
          }
          return arr;
        }
        std::size_t p = 0;
        while (p <= this_v.str.size() && arr.arr->size() < 256) {
          const std::size_t f = this_v.str.find(sep, p);
          if (f == std::string::npos) {
            arr.arr->push_back(JsVal::string(this_v.str.substr(p)));
            break;
          }
          arr.arr->push_back(JsVal::string(this_v.str.substr(p, f - p)));
          p = f + sep.size();
        }
        return arr;
      }
      case kNatStrSlice: {
        const long len = static_cast<long>(this_v.str.size());
        long s = static_cast<long>(arg(0).to_number());
        long e = args.size() > 1 ? static_cast<long>(arg(1).to_number()) : len;
        if (s < 0) s = std::max(0L, len + s);
        if (e < 0) e = std::max(0L, len + e);
        s = std::clamp(s, 0L, len);
        e = std::clamp(e, s, len);
        return JsVal::string(this_v.str.substr(static_cast<std::size_t>(s),
                                               static_cast<std::size_t>(e - s)));
      }
      case kNatStrReplace: {
        const std::string needle = arg(0).to_string();
        const std::string repl = arg(1).to_string();
        std::string s = this_v.str;
        const std::size_t f = s.find(needle);
        if (!needle.empty() && f != std::string::npos &&
            s.size() - needle.size() + repl.size() <= limits_.max_string_bytes) {
          s.replace(f, needle.size(), repl);
        }
        return JsVal::string(std::move(s));
      }
      case kNatStrStartsWith:
        return JsVal::boolean(this_v.str.rfind(arg(0).to_string(), 0) == 0);
      case kNatStrEndsWith: {
        const std::string suf = arg(0).to_string();
        return JsVal::boolean(this_v.str.size() >= suf.size() &&
                              this_v.str.compare(this_v.str.size() - suf.size(), suf.size(), suf) == 0);
      }
      default:
        return JsVal::undef();
    }
  }

  DomTree *dom_;
  std::string user_agent_;
  RetroJsFetchFn fetch_fn_;
  RetroJsLimits limits_;
  std::shared_ptr<JsEnv> global_;
  std::vector<RegisteredClickListener> listeners_;
  std::vector<JsVal> queued_timers_;
  std::string redirect_url_;
  std::size_t steps_ = 0;
  std::size_t depth_ = 0;
  std::size_t script_bytes_ = 0;
  std::size_t fetches_used_ = 0;
  bool step_limit_hit_ = false;
  bool aborted_ = false;
};

} // namespace

RetroJsResult RetroJsEngine::run_document(std::string_view html,
                                          std::string_view user_agent,
                                          const RetroJsFetchFn &fetch_fn,
                                          const RetroJsLimits &limits,
                                          int trigger_handler_id) {
  RetroJsResult res;
  DomTree dom(limits.max_dom_nodes);
  dom.parse_fragment_into(0, html);

  JsVm vm(&dom, user_agent, fetch_fn, limits);

  // 1. Register inline onclick="..." attributes (skipping simple location.href
  //    navigations already converted directly to <a> links by Tier-1).
  for (std::size_t i = 1; i < dom.node_count(); ++i) {
    const DomNode *n = dom.node(static_cast<int>(i));
    if (!n || n->is_text) continue;
    const std::string oc = trim_str(dom.get_attr(n->id, "onclick"));
    if (!oc.empty() && !is_simple_location_onclick(oc)) {
      vm.register_inline_click(n->id, oc);
    }
  }

  // 2. Execute executable inline <script> blocks in document order.
  const std::vector<int> scripts = dom.query_selector_all("script");
  for (int sid : scripts) {
    const std::string type_l = to_lower_str(trim_str(dom.get_attr(sid, "type")));
    if (!type_l.empty() && type_l != "text/javascript" &&
        type_l != "application/javascript" && type_l != "module") {
      continue; // Skip application/ld+json, application/json, etc.
    }
    if (!dom.get_attr(sid, "src").empty()) continue;
    const std::string code = dom.get_text_content(sid);
    if (!trim_str(code).empty()) {
      res.scripts_found = true;
      vm.exec_source(code);
      if (vm.aborted()) break;
    }
  }

  if (!vm.aborted()) {
    vm.run_queued_timers();
  }

  // 3. Optionally invoke a clicked interactive handler from /__c64js/<token>.
  if (trigger_handler_id >= 0 && !vm.aborted()) {
    vm.invoke_handler(trigger_handler_id);
    if (!vm.aborted()) vm.run_queued_timers();
  }

  // 4. Collect registered click handler metadata.
  for (std::size_t hid = 0; hid < vm.listeners().size(); ++hid) {
    const int did = vm.listeners()[hid].dom_id;
    std::string lbl = trim_str(dom.get_text_content(did));
    if (lbl.empty()) lbl = "Action";
    if (lbl.size() > 32) lbl.resize(32);
    res.event_handlers.push_back({static_cast<int>(hid), std::move(lbl)});
  }

  res.html = dom.serialize_node(0);
  res.redirect_url = vm.redirect_url();
  res.step_limit_hit = vm.step_limit_hit();
  res.aborted = vm.aborted();
  return res;
}

} // namespace umnet
