// Author: Rajib Dash
// Description: The decisions of an NRF: who is known, who finds whom, tokens, and isolation.
#pragma once

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "sba/checks.hpp"

namespace sba {

// Where other functions reach one function, as the operator states it.
struct NfAddress {
  std::string host;
  int port = 0;
  std::map<std::string, std::string> versions = {};  // Of a service, if it is not 1.0.0
};

// What the operator allows one network function to do.
struct NfProfile {
  Identity identity;
  std::set<std::string> slices;
  std::map<std::string, std::set<std::string>> services;  // Service to consumer types
  std::optional<NfAddress> address = {};
};

struct NrfPolicy {
  Identity self;
  PrivateKey key;
  std::string kid;
  std::vector<NfProfile> profiles;
  std::set<std::string> proxies;
  int token_lifetime_s = 120;
  int maximum_automatic = 1;  // Isolations at a time without an operator
  std::string isolations;     // The file that keeps them. Empty is none
};

// The isolated functions, one id in each line. A new file replaces the old one at once,
// so a crash leaves either the old state or the new one.
class IsolationFile {
 public:
  explicit IsolationFile(std::string path) : path_(std::move(path)) {}

  // Return what is stored. A damaged file must stop the program, or a function would be back.
  std::set<std::string> load() const;
  void save(const std::set<std::string>& isolated) const;

 private:
  std::string path_;
};

struct TokenRequest {
  std::string nf_type;
  std::string scope;
  std::optional<std::string> slice = {};  // Without it: each slice that both sides share
  std::optional<std::string> proof = {};
  std::optional<std::string> plmn = {};
  std::optional<std::string> target = {};
  std::optional<std::string> claimed_type = {};  // What the consumer says about itself
  std::optional<std::string> claimed_plmn = {};
};

// The same decisions as LabNrf in sba.py, with the same reasons. Roaming is not included.
// A refusal is thrown as Refused, and an unknown function as BadInput.
class NrfCheck {
 public:
  using Listener = std::function<void(const std::string& id, bool isolated)>;

  NrfCheck(NrfPolicy policy, const ProofVerifier& proofs);

  // Hear about each isolation (true), and each release or arrival (false).
  void subscribe(Listener listener) { listener_ = std::move(listener); }

  // Return the operator's profile if the certificate matches it.
  const NfProfile& known(const Identity& caller) const;

  // Mark a known function as available, and return whether it was not.
  bool arrive(const std::string& id);
  void leave(const std::string& id) { available_.erase(id); }

  std::vector<std::string> discover(const Identity& caller, const std::string& nf_type,
                                    const std::string& service,
                                    const std::optional<std::string>& slice,
                                    const std::optional<std::string>& proof,
                                    const std::string& claimed_type, double now);

  std::string token(const Identity& caller, const TokenRequest& request, double now);

  // Cut a function off. Return false if an operator has to decide.
  bool isolate(const std::string& id, bool keep_last);
  void release(const std::string& id);

  const std::set<std::string>& isolated() const { return isolated_; }
  std::optional<std::string> nf_type(const std::string& id) const;
  std::optional<NfAddress> address(const std::string& id) const;
  const NrfPolicy& policy() const { return policy_; }

 private:
  const NfProfile& consumer(const Identity& caller, const std::optional<std::string>& proof,
                            const std::optional<std::string>& claimed_type,
                            const std::optional<std::string>& claimed_plmn, double now);
  std::vector<std::string> producers(const Identity& consumer, const std::string& nf_type,
                                     const std::string& scope,
                                     const std::set<std::string>& slices) const;
  std::string sign(const Identity& consumer, const Json& audience, const std::string& scope,
                   double now, const Json& slices) const;
  void remember() const;

  NrfPolicy policy_;
  CallerCheck callers_;
  std::map<std::string, NfProfile> profiles_;
  std::set<std::string> available_;
  std::set<std::string> isolated_;
  Listener listener_;
  SteadyTime time_;
};

}  // namespace sba
