// Author: Rajib Dash
// Description: Who an AI agent is and what it may ask: seals, grants, requests, guardrails.
#pragma once

#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <variant>
#include <vector>

#include "sba/crypto.hpp"
#include "sba/state.hpp"
#include "sba/text.hpp"

namespace sba {

// Return whether a text can name one thing. The Python version also takes letters outside
// ASCII. This one refuses them, because it cannot see whether two of them look the same.
bool is_name(std::string_view text);

// Return whether a name is so plain that it cannot hold a sentence.
bool is_identifier(std::string_view text);

// Return a random name of 32 hexadecimal digits.
std::string random_name();

// Checks the seal under a text, as keys.py does: a shared secret, or an Ed25519 public key.
class SealKey {
 public:
  static SealKey shared(std::string secret);
  static SealKey public_key(std::string_view hex);

  bool check(const std::string& purpose, std::string_view body, std::string_view seal) const;

  // Read {"public": "..."}, and where it is allowed also {"secret": "..."}.
  static SealKey read(const Json& value, bool allow_secret);

  bool operator==(const SealKey& other) const {
    return secret_ == other.secret_ && public_ == other.public_;
  }

 private:
  SealKey() = default;
  std::string public_;
  std::string secret_;
  std::shared_ptr<EVP_PKEY> key_;
};

// Keys with names, so that one can be replaced while everything runs. A seal without a name
// needs the key with the empty name.
using KeyRing = std::map<std::string, SealKey>;

// What a grant allows its holder.
struct Principal {
  std::string identity;
  std::string issuer;
  std::set<std::string> capabilities;
  std::set<std::string> targets;
};

// An authentic grant without a usable deadline. Its holder must be cleared again.
struct DeadlineRefused : Refused {
  using Refused::Refused;
};

// Checks grants. It cannot create one. See agents/identity/grants.py.
class Grants {
 public:
  Grants(std::string issuer, KeyRing keys, double longest_s)
      : issuer_(std::move(issuer)), keys_(std::move(keys)), longest_s_(longest_s) {}

  // Replace the list of revoked grants.
  void set_revoked(std::set<std::string> ids) { revoked_ = std::move(ids); }

  // Return what the grant allows at this service, or throw Refused or DeadlineRefused.
  Principal verify(const std::string& grant, const std::string& audience, double now) const;

 private:
  std::string issuer_;
  KeyRing keys_;
  double longest_s_;
  std::set<std::string> revoked_;
};

// Return policy_allow, or the first reason against it. See agents/identity/governance.py.
std::string authorize(const Principal& principal, const std::string& issuer,
                      const std::set<std::string>& allowed, const std::string& capability,
                      const std::string& target);

// One action that an agent wants, with exact values.
struct AgentRequest {
  std::string id;
  std::string agent;
  std::string action;
  std::string target;
  double created_at = 0;
  std::map<std::string, std::variant<double, std::string>> parameters = {};

  // The device or the edge site on which the agent runs.
  std::string host() const { return agent.substr(0, agent.find('/')); }
  Json parameters_as_json() const;
};

// Return an authentic request, or nothing. See hub/ai_domain/requests.py.
std::optional<AgentRequest> read_request(const std::string& signed_text,
                                         const std::string& grant,
                                         const std::function<const SealKey*(const std::string&)>& key_of);

// Return the first problem of a result that an agent is about to get, or an empty text.
std::string output_problem(const Json& result);

// Stops an agent that asks too often or breaks rules, as agents/identity/guardrails.py does. It has no
// lock of its own.
class Guardrails {
 public:
  using Record = std::function<void(const std::string& name, const std::string& what)>;

  // With a path, stopped agents stay stopped after a restart.
  Guardrails(Record record, std::size_t per_minute, std::size_t refusals_until_stop,
             const std::string& path);

  void stop(const std::string& agent, const std::string& operator_name);
  void resume(const std::string& agent, const std::string& operator_name);
  bool is_stopped(const std::string& agent) const;
  const std::set<std::string>& stopped() const { return stopped_; }

  // Return an empty text, or why this request must not go on. A refusal is counted here.
  std::string before(const std::string& agent,
                     const std::vector<std::pair<std::string, std::string>>& inputs, double now);

  // Count and record a refusal of another check. Too many stop the agent.
  void refused(const std::string& agent, const std::string& reason, double now);

 private:
  using Times = std::map<std::string, std::deque<double>>;
  static std::deque<double>& recent(Times& times, const std::string& agent, double window,
                                    double now);
  void save(const std::string& agent, bool stopped);
  std::vector<Json> everything() const;

  Record record_;
  std::size_t per_minute_, refusals_until_stop_;
  Times requests_, refusals_;
  std::set<std::string> stopped_;
  Journal journal_;
};

}  // namespace sba
