// Author: Rajib Dash
// Description: Reading text that comes from outside: base64, JSON, queries, and ids.
#include "sba/text.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <set>
#include <vector>

namespace sba {
namespace {

constexpr int kMaximumDepth = 32;

int sextet(char c, bool url) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == (url ? '-' : '+')) return 62;
  if (c == (url ? '_' : '/')) return 63;
  return -1;
}

std::string decode(std::string_view text, bool url) {
  if (text.size() % 4 == 1) throw BadInput("not valid base64");
  std::string result;
  result.reserve(text.size() * 3 / 4);
  unsigned buffer = 0;
  int bits = 0;
  for (char c : text) {
    const int value = sextet(c, url);
    if (value < 0) throw BadInput("not valid base64");
    buffer = (buffer << 6 | static_cast<unsigned>(value)) & 0xffffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      result.push_back(static_cast<char>(buffer >> bits & 0xff));
    }
  }
  // The unused bits must be zero, or two texts would mean the same value
  if (buffer & ((1U << bits) - 1)) throw BadInput("not valid base64");
  return result;
}

int hex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

std::string percent_decode(std::string_view text) {
  std::string result;
  for (std::size_t i = 0; i < text.size(); ++i) {
    if (text[i] == '+') {
      result.push_back(' ');
    } else if (text[i] == '%') {
      if (i + 2 >= text.size() || hex(text[i + 1]) < 0 || hex(text[i + 2]) < 0)
        throw BadInput("not a valid query");
      result.push_back(static_cast<char>(hex(text[i + 1]) * 16 + hex(text[i + 2])));
      i += 2;
    } else {
      result.push_back(text[i]);
    }
  }
  return result;
}

}  // namespace

std::string decode_base64url(std::string_view text) { return decode(text, true); }

std::string decode_base64(std::string_view text) {
  if (text.empty() || text.size() % 4) throw BadInput("not valid base64");
  for (int i = 0; i < 2 && text.back() == '='; ++i) text.remove_suffix(1);
  return decode(text, false);
}

Json parse_json(std::string_view text) {
  // The parser would skip a byte order mark, which other programs refuse
  if (text.starts_with("\xef\xbb\xbf")) throw BadInput("not valid JSON");
  std::vector<std::set<std::string>> names;
  const auto check = [&names](int depth, Json::parse_event_t event, Json& value) {
    if (depth > kMaximumDepth) throw BadInput("JSON is nested too deeply");
    if (event == Json::parse_event_t::object_start) names.emplace_back();
    if (event == Json::parse_event_t::object_end) names.pop_back();
    if (event == Json::parse_event_t::key &&
        !names.back().insert(value.get<std::string>()).second)
      throw BadInput("a JSON object repeats a key");
    return true;
  };
  try {
    return Json::parse(text, check);
  } catch (const Json::exception&) {
    throw BadInput("not valid JSON");
  }
}

Fields parse_query(std::string_view text) {
  Fields result;
  while (true) {
    const auto end = text.find('&');
    const auto pair = text.substr(0, end);
    const auto equals = pair.find('=');
    if (equals == std::string_view::npos || equals + 1 == pair.size())
      throw BadInput("not a valid query");
    if (!result.emplace(percent_decode(pair.substr(0, equals)),
                        percent_decode(pair.substr(equals + 1))).second)
      throw BadInput("a field is repeated");
    if (end == std::string_view::npos) return result;
    text.remove_prefix(end + 1);
  }
}

bool is_uuid4(std::string_view text) {
  if (text.size() != 36) return false;
  for (std::size_t i = 0; i < text.size(); ++i) {
    const char c = text[i];
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (c != '-') return false;
    } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
      return false;
    }
  }
  return text[14] == '4' && std::string_view("89ab").find(text[19]) != std::string_view::npos;
}

std::string read_slice(std::string_view text) {
  Json value = parse_json(text);
  if (value.is_array() && value.size() == 1) value = Json(value[0]);
  if (!value.is_object() || !value.contains("sst") || !value["sst"].is_number_integer() ||
      value.size() != 1U + value.count("sd"))
    throw BadInput("expected one slice");
  std::string result = value["sst"].dump();
  if (!value.contains("sd")) return result;
  if (!value["sd"].is_string()) throw BadInput("expected one slice");
  std::string part = value["sd"].get<std::string>();
  std::transform(part.begin(), part.end(), part.begin(),
                 [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
  return result + "-" + part;
}

Json slice_claim(const std::string& slice) {
  const auto dash = slice.find('-');
  const std::string number = slice.substr(0, dash);
  unsigned type = 0;
  const auto [end, error] =
      std::from_chars(number.data(), number.data() + number.size(), type);
  if (error != std::errc{} || end != number.data() + number.size() || type > 255 ||
      std::to_string(type) != number)
    throw BadInput("a slice must look like 1 or 1-0000a1");
  Json result = {{"sst", type}};
  if (dash == std::string::npos) return result;
  const std::string part = slice.substr(dash + 1);
  if (part.size() != 6 || !std::all_of(part.begin(), part.end(), [](char c) {
        return hex(c) >= 0 && !(c >= 'A' && c <= 'F');
      }))
    throw BadInput("a slice must look like 1 or 1-0000a1");
  result["sd"] = part;
  return result;
}

}  // namespace sba
