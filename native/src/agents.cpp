// Author: Rajib Dash
// Description: Seals, grants, requests, and guardrails of AI agents, as in Python.
#include "sba/agents.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <cmath>

namespace sba {
namespace {

constexpr const char* kGrantPurpose = "security-hub-grant-v1";
constexpr const char* kRequestPurpose = "security-hub-ai-request-v1";
constexpr const char* kEveryone = "*";
constexpr std::size_t kLongest = 16'384;  // Of a request, and of a grant
constexpr double kRefusalWindow = 600;

bool is_digit(char c) { return c >= '0' && c <= '9'; }
bool is_letter(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
char lower(char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; }

const unsigned char* bytes(std::string_view text) {
  return reinterpret_cast<const unsigned char*>(text.data());
}

std::string to_hex(const unsigned char* data, std::size_t size) {
  constexpr char digits[] = "0123456789abcdef";
  std::string result;
  for (std::size_t i = 0; i < size; ++i) {
    result += digits[data[i] >> 4];
    result += digits[data[i] & 15];
  }
  return result;
}

// Read hexadecimal digits in lower case, so that each text has only one form.
std::string from_hex(std::string_view text) {
  const auto digit = [](char c) {
    if (is_digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    throw BadInput("not hexadecimal");
  };
  if (text.size() % 2) throw BadInput("not hexadecimal");
  std::string result;
  for (std::size_t i = 0; i < text.size(); i += 2)
    result += static_cast<char>(digit(text[i]) * 16 + digit(text[i + 1]));
  return result;
}

std::string digest(const std::string& text) {
  unsigned char hash[SHA256_DIGEST_LENGTH];
  SHA256(bytes(text), text.size(), hash);
  return to_hex(hash, sizeof hash);
}

// Return whether an object has exactly these members.
bool has_exactly(const Json& value, const std::set<std::string>& names) {
  if (!value.is_object() || value.size() != names.size()) return false;
  return std::all_of(names.begin(), names.end(),
                     [&](const auto& name) { return value.contains(name); });
}

std::string name_in(const Json& value, const char* member) {
  const Json& found = value.at(member);
  if (!found.is_string() || !is_name(found.get_ref<const std::string&>()))
    throw BadInput("expected a name");
  return found.get<std::string>();
}

std::set<std::string> names_in(const Json& value, const char* member) {
  std::set<std::string> result;
  if (!value.at(member).is_array()) throw BadInput("expected a list");
  for (const auto& item : value.at(member)) {
    if (!item.is_string() || !is_name(item.get_ref<const std::string&>()))
      throw BadInput("expected a name");
    result.insert(item.get<std::string>());
  }
  return result;
}

bool is_sealed(const KeyRing& keys, const char* purpose, std::string_view body,
               std::string_view seal) {
  const auto end = seal.find('~');
  const std::string name(end == std::string_view::npos ? "" : seal.substr(0, end));
  const auto key = keys.find(name);
  return key != keys.end() &&
         key->second.check(purpose, body,
                           end == std::string_view::npos ? seal : seal.substr(end + 1));
}

bool holds_a_secret(const std::string& text) {
  std::string low;
  for (const char c : text) low += lower(c);
  for (const char* word : {"imsi-", "suci-", "nai-", "private key"})
    if (low.find(word) != std::string::npos) return true;
  for (std::size_t i = 0; i < low.size();) {  // The number of a subscriber or a device
    std::size_t end = i;
    while (end < low.size() && is_digit(low[end])) ++end;
    if (end - i >= 14 && end - i <= 16) return true;
    i = end + 1;
  }
  for (auto at = low.find("eyj"); at != std::string::npos; at = low.find("eyj", at + 1)) {
    std::size_t end = at + 3;  // The start of a signed web token
    while (end < low.size() && (is_digit(low[end]) || is_letter(low[end]) || low[end] == '_' ||
                                low[end] == '-'))
      ++end;
    if (end - at >= 11 && end < low.size() && low[end] == '.') return true;
  }
  return false;
}

}  // namespace

bool is_name(std::string_view text) {
  return !text.empty() && text.size() <= 256 && text.front() != ' ' && text.back() != ' ' &&
         std::all_of(text.begin(), text.end(), [](char c) { return c >= ' ' && c <= '~'; });
}

bool is_identifier(std::string_view text) {
  if (text.empty() || text.size() > 128 || !(is_letter(text[0]) || is_digit(text[0])))
    return false;
  return std::all_of(text.begin(), text.end(), [](char c) {
    return is_letter(c) || is_digit(c) || std::string_view("._:/-").find(c) != std::string::npos;
  });
}

std::string random_name() {
  unsigned char data[16];
  if (RAND_bytes(data, sizeof data) != 1) throw std::runtime_error("no random numbers");
  return to_hex(data, sizeof data);
}

SealKey SealKey::shared(std::string secret) {
  if (secret.size() < 32) throw std::runtime_error("a shared key needs at least 32 bytes");
  SealKey key;
  key.secret_ = std::move(secret);
  return key;
}

SealKey SealKey::public_key(std::string_view hex) {
  const std::string raw = from_hex(hex);
  SealKey key;
  key.public_ = hex;
  key.key_.reset(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, bytes(raw), raw.size()),
                 EVP_PKEY_free);
  if (!key.key_) throw std::runtime_error("expected an Ed25519 public key");
  return key;
}

SealKey SealKey::read(const Json& value, bool allow_secret) {
  if (!value.is_object() || value.size() != 1) throw BadInput("expected one key");
  const auto found = value.begin();
  if (!found->is_string()) throw BadInput("expected one key");
  try {
    if (found.key() == "public") return public_key(found->get_ref<const std::string&>());
    if (found.key() == "secret" && allow_secret) return shared(found->get<std::string>());
  } catch (const std::runtime_error&) {  // The reason below is enough
  }
  throw BadInput("the key is not valid");
}

bool SealKey::check(const std::string& purpose, std::string_view body,
                    std::string_view seal) const {
  std::string message = purpose;
  message += '\0';
  message += body;
  if (!key_) {
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int size = 0;
    if (!HMAC(EVP_sha256(), secret_.data(), static_cast<int>(secret_.size()), bytes(message),
              message.size(), hash, &size))
      return false;
    const std::string expected = to_hex(hash, size);
    return seal.size() == expected.size() &&
           CRYPTO_memcmp(seal.data(), expected.data(), expected.size()) == 0;
  }
  std::string signature;
  try {
    signature = from_hex(seal);
  } catch (const BadInput&) {
    return false;
  }
  const std::unique_ptr<EVP_MD_CTX, Deleter<EVP_MD_CTX_free>> context(EVP_MD_CTX_new());
  return context &&
         EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key_.get()) == 1 &&
         EVP_DigestVerify(context.get(), bytes(signature), signature.size(), bytes(message),
                          message.size()) == 1;
}

Principal Grants::verify(const std::string& grant, const std::string& audience,
                         double now) const {
  const auto dot = grant.rfind('.');
  if (dot == std::string::npos || grant.size() > kLongest)
    throw Refused("the grant is not authentic");
  const std::string_view body = std::string_view(grant).substr(0, dot);
  if (!is_sealed(keys_, kGrantPurpose, body, std::string_view(grant).substr(dot + 1)))
    throw Refused("the grant is not authentic");
  static const std::set<std::string> kClaims = {"id", "issuer", "subject", "audience",
                                                "capabilities", "targets", "issued_at",
                                                "expires_at", "ancestors"};
  static const std::set<std::string> kWithoutDeadline = [] {
    auto names = kClaims;
    names.erase("expires_at");
    return names;
  }();
  try {
    const Json claims = parse_json(from_hex(body));
    if (has_exactly(claims, kWithoutDeadline)) throw DeadlineRefused("no deadline");
    if (!has_exactly(claims, kClaims)) throw BadInput("other members");
    if (claims["issuer"] != issuer_ || claims["audience"] != audience)
      throw Refused("the grant is for another service");
    if (!claims["expires_at"].is_number()) throw DeadlineRefused("no deadline");
    if (!claims["issued_at"].is_number() || now < claims["issued_at"].get<double>())
      throw Refused("the grant is not valid yet");
    const double issued = claims["issued_at"].get<double>();
    const double deadline = claims["expires_at"].get<double>();
    if (now >= deadline || deadline - issued > longest_s_)
      throw DeadlineRefused("the deadline has passed or is too far away");
    std::set<std::string> ids = names_in(claims, "ancestors");
    ids.insert(name_in(claims, "id"));
    for (const auto& id : ids)
      if (revoked_.contains(id)) throw Refused("the grant is revoked");
    return {name_in(claims, "subject"), issuer_, names_in(claims, "capabilities"),
            names_in(claims, "targets")};
  } catch (const BadInput&) {
    throw Refused("the grant is not authentic");
  }
}

std::string authorize(const Principal& principal, const std::string& issuer,
                      const std::set<std::string>& allowed, const std::string& capability,
                      const std::string& target) {
  if (principal.issuer != issuer) return "issuer_not_trusted";
  if (!allowed.contains(capability)) return "capability_not_allowed_by_policy";
  if (!principal.capabilities.contains(capability)) return "capability_not_granted_to_principal";
  if (!principal.targets.contains(target)) return "target_outside_principal_scope";
  return "policy_allow";
}

Json AgentRequest::parameters_as_json() const {
  Json result = Json::object();
  for (const auto& [name, value] : parameters)
    std::visit([&, &key = name](const auto& item) { result[key] = item; }, value);
  return result;
}

std::optional<AgentRequest> read_request(
    const std::string& signed_text, const std::string& grant,
    const std::function<const SealKey*(const std::string&)>& key_of) {
  if (signed_text.size() > kLongest || grant.size() > kLongest) return std::nullopt;
  const auto dot = signed_text.find('.');
  if (dot == std::string::npos) return std::nullopt;
  const std::string_view body = std::string_view(signed_text).substr(0, dot);
  try {
    const Json value = parse_json(from_hex(body));
    if (!has_exactly(value, {"id", "agent", "action", "target", "parameters", "created_at",
                             "grant"}))
      return std::nullopt;
    // The name chooses the key. Nothing else is used before the signature is checked
    AgentRequest request;
    request.agent = name_in(value, "agent");
    const SealKey* key = key_of(request.agent);
    if (!key || !key->check(kRequestPurpose, body, std::string_view(signed_text).substr(dot + 1)))
      return std::nullopt;
    request.id = name_in(value, "id");
    request.action = name_in(value, "action");
    request.target = name_in(value, "target");
    if (!value["created_at"].is_number() || !value["parameters"].is_object() ||
        value["grant"] != digest(grant))
      return std::nullopt;
    request.created_at = value["created_at"].get<double>();
    for (const auto& [name, item] : value["parameters"].items()) {
      if (item.is_string())
        request.parameters[name] = item.get<std::string>();
      else if (item.is_number())
        request.parameters[name] = item.get<double>();
      else
        return std::nullopt;
    }
    return request;
  } catch (const BadInput&) {
    return std::nullopt;
  }
}

std::string output_problem(const Json& result) {
  if (result.is_string())
    return holds_a_secret(result.get_ref<const std::string&>()) ? "output_holds_a_secret" : "";
  if (result.is_object() || result.is_array()) {
    for (const auto& [name, value] : result.items()) {
      if (result.is_object() && holds_a_secret(name)) return "output_holds_a_secret";
      if (auto problem = output_problem(value); !problem.empty()) return problem;
    }
  }
  return "";
}

Guardrails::Guardrails(Record record, std::size_t per_minute, std::size_t refusals_until_stop,
                       const std::string& path)
    : record_(std::move(record)), per_minute_(per_minute),
      refusals_until_stop_(refusals_until_stop), journal_(path) {
  if (per_minute < 1 || refusals_until_stop < 1)
    throw std::runtime_error("the limits of the guardrails must be positive");
  if (!journal_.enabled()) return;
  for (const auto& line : journal_.load()) {
    const std::string agent = name_in(line, "agent");
    if (line.at("stopped").get<bool>())
      stopped_.insert(agent);
    else
      stopped_.erase(agent);
  }
  journal_.rewrite(everything());
}

std::vector<Json> Guardrails::everything() const {
  std::vector<Json> result;
  for (const auto& agent : stopped_) result.push_back({{"agent", agent}, {"stopped", true}});
  return result;
}

void Guardrails::save(const std::string& agent, bool stopped) {
  if (!journal_.enabled()) return;
  if (journal_.full()) journal_.rewrite(everything());
  Json change = {{"agent", agent}, {"stopped", stopped}};
  journal_.add({std::move(change)});
}

void Guardrails::stop(const std::string& agent, const std::string& operator_name) {
  if (!is_name(agent) || !is_name(operator_name)) throw BadInput("expected names");
  stopped_.insert(agent);  // This works before it is recorded
  save(agent, true);
  record_(operator_name, "stopped:" + agent);
}

void Guardrails::resume(const std::string& agent, const std::string& operator_name) {
  if (!is_name(agent) || !is_name(operator_name)) throw BadInput("expected names");
  record_(operator_name, "resumed:" + agent);
  save(agent, false);
  stopped_.erase(agent);
  refusals_.erase(agent);
}

bool Guardrails::is_stopped(const std::string& agent) const {
  return stopped_.contains(kEveryone) || stopped_.contains(agent);
}

std::deque<double>& Guardrails::recent(Times& times, const std::string& agent, double window,
                                       double now) {
  auto& found = times[agent];
  while (!found.empty() && now - found.front() > window) found.pop_front();
  return found;
}

std::string Guardrails::before(const std::string& agent,
                               const std::vector<std::pair<std::string, std::string>>& inputs,
                               double now) {
  std::string reason;
  if (is_stopped(agent)) {
    reason = "agent_stopped";
  } else if (auto& asked = recent(requests_, agent, 60, now); asked.size() >= per_minute_) {
    reason = "budget_used_up";
  } else {
    asked.push_back(now);
    for (const auto& [label, value] : inputs)
      if (!is_identifier(value)) reason = "input_not_plain:" + label;
  }
  if (!reason.empty()) refused(agent, reason, now);
  return reason;
}

void Guardrails::refused(const std::string& agent, const std::string& reason, double now) {
  const bool already = stopped_.contains(agent);
  auto& found = recent(refusals_, agent, kRefusalWindow, now);
  if (found.size() < refusals_until_stop_) found.push_back(now);
  const bool stop = !already && found.size() >= refusals_until_stop_;
  if (stop) {
    stopped_.insert(agent);
    save(agent, true);
  }
  record_(agent, "refused:" + reason);
  if (stop) record_(agent, "stopped:too_many_refusals");
}

}  // namespace sba
