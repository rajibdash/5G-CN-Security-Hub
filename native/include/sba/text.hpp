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

// Read ordinary base64 with padding, as certificates in a proof have it.
std::string decode_base64(std::string_view text);

// Read JSON. A repeated name, deep nesting, and trailing text are refused.
Json parse_json(std::string_view text);

// Read name=value pairs with percent encoding. A repeated name is refused.
Fields parse_query(std::string_view text);

// Return whether the text is a UUID of version 4 in lower case.
bool is_uuid4(std::string_view text);

// Return a slice as the policy writes it, such as 1 or 1-0000a1, from its JSON.
std::string read_slice(std::string_view text);

// Return a slice as tokens hold it, such as {"sst": 1, "sd": "0000a1"}.
Json slice_claim(const std::string& slice);

}  // namespace sba
