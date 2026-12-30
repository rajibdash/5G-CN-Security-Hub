// Author: Rajib Dash
// Description: Reading text that comes from outside: base64, JSON, queries, and ids.
#pragma once

#include <map>
#include <nlohmann/json.hpp>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace sba {

using Json = nlohmann::json;
using Fields = std::map<std::string, std::string>;

// The text is malformed. The message never contains the text itself.
struct BadInput : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// Read base64url without padding. Each value has only one valid spelling.
std::string decode_base64url(std::string_view text);

// Write base64url without padding.
std::string encode_base64url(std::string_view value);

// Read ordinary base64 with padding, as certificates in a proof have it.
std::string decode_base64(std::string_view text);

// Read JSON. A repeated name, deep nesting, and trailing text are refused.
Json parse_json(std::string_view text);

// Read name=value pairs with percent encoding. A repeated name is refused.
Fields parse_query(std::string_view text);

// Return whether the text is a UUID of version 4 in lower case.
bool is_uuid4(std::string_view text);

// Return a slice as the policy writes it, such as 1 or 1-0000a1, from its JSON. The JSON
// may also be a list with exactly one slice.
std::string read_slice(std::string_view text);

// Return a slice as tokens hold it, such as {"sst": 1, "sd": "0000a1"}.
Json slice_claim(const std::string& slice);

// Return a network such as 001-01 from its JSON, and the other way around.
std::string read_plmn(const Json& value);
Json plmn_claim(const std::string& plmn);

// Return whether the text has only digits, and is not empty.
bool is_digits(std::string_view text);

// Read a date and time as in RFC 3339, and return seconds since 1970.
double read_time(std::string_view text);

}  // namespace sba
