// Author: Rajib Dash
// Description: The decisions of a producer and a proxy, without any network code.
#pragma once

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>

#include "sba/crypto.hpp"

namespace sba {

constexpr double kClockSkew = 2;  // The clocks of two hosts are never exactly equal

struct Response {
  int status = 0;
  Fields headers = {};
  std::string body = {};
};

// Return JSON as an answer.
Response answer(int status, const Json& value, Fields headers = {});

// Return an error as ProblemDetails (TS 29.571), without the exact reason.
Response problem(int status, const std::string& cause = "", Fields headers = {});

// Turn a reason into the answer that TS 29.500 clauses 6.7.3 and 6.7.5 ask for.
Response refusal(const std::string& reason, const std::string& api, const std::string& service,
                 bool has_proof);

// A clock that never runs backwards, so that an expired token stays expired.
class SteadyTime {
 public:
  // Return the time, or refuse when it is no number.
  double at(double now);

 private:
  double latest_ = 0;
};

// Finds out who is really asking, also when a proxy forwards the request. The proxy proves
// only its own identity, so the consumer behind it has to add its own signed proof.
class CallerCheck {
 public:
  CallerCheck(std::string own_type, std::set<std::string> proxies, const ProofVerifier& proofs)
      : own_type_(std::move(own_type)), proxies_(std::move(proxies)), proofs_(proofs) {}

  // Return the consumer behind a request, or refuse.
  Identity consumer(const Identity& caller, const std::optional<std::string>& proof,
                    double now) const;

 private:
  const std::string own_type_;
  const std::set<std::string> proxies_;
  const ProofVerifier& proofs_;
  const long long longest_proof_s_ = 10;
};

// What the operator allows at one producer.
struct ProducerPolicy {
  Identity self;
  std::string nrf_id;
  std::map<std::string, PublicKey> nrf_keys;
  std::set<std::string> slices;
  std::map<std::string, std::set<std::string>> services;  // Service to consumer types
  std::set<std::string> proxies;
  long long longest_token_s = 300;
};

struct ProducerRequest {
  Identity caller;  // What TLS has proved
  std::string token;
  std::string service;
  std::optional<std::string> slice;  // Nothing if the request concerns no slice
  std::optional<std::string> proof;
};

// Checks each request in the same order as LabProducer in sba.py.
class ProducerCheck {
 public:
  ProducerCheck(ProducerPolicy policy, const ProofVerifier& proofs);

  // A producer's own rule for one request. It gets the consumer and the time.
  using Rule = std::function<void(const Identity& consumer, double now)>;

  // Return the consumer's id, or throw Refused. ``rule`` is asked last.
  std::string check(const ProducerRequest& request, double now, const Rule& rule = nullptr);

  // Refuse an isolated function at once instead of when its token ends.
  void isolation_changed(const std::string& id, bool isolated);

  const ProducerPolicy& policy() const { return policy_; }

 private:
  ProducerPolicy policy_;
  CallerCheck callers_;
  std::set<std::string> isolated_;
  SteadyTime time_;
};

// What one function did since the Hub last asked.
struct Counts {
  Identity function;
  unsigned long long requests = 0;
  unsigned long long refusals = 0;
  bool unusual = false;
};

struct ProxyPolicy {
  double rate_per_s = 0;  // 0 is no limit
  double burst = 0;
  // For each consumer type, pairs of producer type and service
  std::map<std::string, std::set<std::pair<std::string, std::string>>> usual;
};

// Refuses isolated functions, limits rates, and counts for the Hub.
class ProxyCheck {
 public:
  explicit ProxyCheck(ProxyPolicy policy) : policy_(std::move(policy)) {}

  // Throw Refused if the request must not be forwarded. ``now`` never goes back.
  void check(const Identity& caller, const std::optional<std::string>& proof, double now);

  void count(const Identity& caller, const std::string& type, const std::string& service,
             bool refused);
  void isolation_changed(const std::string& id, bool isolated);

  // Return the counts, and start a new window.
  std::map<std::string, Counts> finish_window();

 private:
  struct Bucket {
    double left;
    double last;
  };
  ProxyPolicy policy_;
  std::set<std::string> isolated_;
  std::map<std::string, Bucket> buckets_;
  std::map<std::string, Counts> window_;
};

}  // namespace sba
