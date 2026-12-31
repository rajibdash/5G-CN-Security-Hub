// Author: Rajib Dash
// Description: The decisions of a producer and a proxy, without any network code.
#include "sba/checks.hpp"

#include <algorithm>
#include <cmath>

namespace sba {
namespace {

constexpr long long kLatest = 1LL << 53;  // Far beyond any date, and safe to subtract

std::optional<long long> whole_number(const Json& claims, const char* name) {
  const auto found = claims.find(name);
  if (found == claims.end() || !found->is_number_integer()) return std::nullopt;
  if (found->is_number_unsigned() && found->get<unsigned long long>() > kLatest)
    return std::nullopt;
  const auto value = found->get<long long>();
  if (value < -kLatest) return std::nullopt;
  return value;
}

// Refuse claims from the future, expired ones, and ones that last too long.
void check_time(const Json& claims, double now, long long longest, const std::string& label) {
  const auto issued = whole_number(claims, "iat");
  const auto expires = whole_number(claims, "exp");
  if (!issued || !expires || now + kClockSkew < static_cast<double>(*issued))
    throw Refused(label + "_time_not_valid");
  if (now >= static_cast<double>(*expires)) throw Refused(label + "_expired");
  if (*expires - *issued > longest) throw Refused(label + "_lasts_too_long");
}

bool contains(const Json& list, const Json& value) {
  return list.is_array() && std::find(list.begin(), list.end(), value) != list.end();
}

// Return whether a scope, with spaces between the services, holds this service.
bool covers(const Json& scope, const std::string& service) {
  return scope.is_string() &&
         (" " + scope.get<std::string>() + " ").find(" " + service + " ") != std::string::npos;
}

}  // namespace

Response answer(int status, const Json& value, Fields headers) {
  headers["content-type"] = "application/json";
  return {status, std::move(headers), value.dump()};
}

Response problem(int status, const std::string& cause, Fields headers) {
  Json body = {{"status", status}};
  if (!cause.empty()) body["cause"] = cause;
  headers["content-type"] = "application/problem+json";
  return {status, std::move(headers), body.dump()};
}

Response refusal(const std::string& reason, const std::string& api, const std::string& service,
                 bool has_proof) {
  static const std::set<std::string> invalid = {
      "token_not_authentic", "token_from_another_issuer", "token_time_not_valid",
      "token_expired", "token_lasts_too_long"};
  static const std::set<std::string> mismatch = {
      "token_for_another_network", "token_for_another_audience", "slice_not_allowed"};
  const std::string realm = "Bearer realm=\"" + api + "\"";
  if (reason == "token_missing") return problem(401, "", {{"www-authenticate", realm}});
  if (invalid.contains(reason))
    return problem(401, "", {{"www-authenticate", realm + ", error=\"invalid_token\""}});
  if (reason == "service_not_allowed")
    return problem(403, "", {{"www-authenticate", realm + ", error=\"insufficient_scope\"" +
                                                      ", scope=\"" + service + "\""}});
  if (reason == "too_many_requests" || reason == "too_many_subscribers")
    return problem(429, "NF_CONGESTION_RISK", {{"retry-after", "1"}});
  if (reason == "no_room_for_subscribers")
    return problem(503, "NF_CONGESTION", {{"retry-after", "1"}});
  if (reason == "reauthentication_required")  // TS 29.503 table 6.2.7.3-1
    return problem(403, "REAUTHENTICATION_REQUIRED");
  if (reason == "not_the_registered_amf" || reason == "guami_of_another_network")
    return problem(403, "INVALID_GUAMI");
  if (reason == "token_of_another_function")
    return problem(403, has_proof ? "TOKEN_CCA_MISMATCH" : "ACCESS_TOKEN_CLAIM_MISMATCH");
  if (mismatch.contains(reason)) return problem(403, "ACCESS_TOKEN_CLAIM_MISMATCH");
  return problem(403, reason.starts_with("proof_") ? "CCA_VERIFICATION_FAILURE" : "");
}

ProducerCheck::ProducerCheck(ProducerPolicy policy, const ProofVerifier& proofs)
    : policy_(std::move(policy)), callers_(policy_.self.type, policy_.proxies, proofs),
      isolated_(policy_.isolations) {
  if (policy_.slices.empty() || policy_.nrf_keys.empty())
    throw std::runtime_error("a producer needs a slice and a key of the NRF");
  for (const auto& slice : policy_.slices) slice_claim(slice);
}

double SteadyTime::at(double now) {
  if (!std::isfinite(now)) throw Refused("clock_not_valid");
  const std::lock_guard lock(mutex_);
  return latest_ = std::max(latest_, now);
}

ProducerCheck::Proven ProducerCheck::verify(const ProducerRequest& request, double now) {
  now = time_.at(now);
  if (request.token.empty()) throw Refused("token_missing");
  Token token;
  try {
    token = read_token(request.token);
  } catch (const BadInput&) {
    throw Refused("token_not_authentic");
  }
  // The key decides the algorithm, not the token
  const Json kid = token.header.value("kid", Json());
  const auto key = kid.is_string() ? policy_.nrf_keys.find(kid.get<std::string>())
                                   : policy_.nrf_keys.end();
  if (key == policy_.nrf_keys.end() || !is_signed_by(token, key->second.get()))
    throw Refused("token_not_authentic");

  const Json& claims = token.claims;
  const auto claim = [&claims](const char* name) { return claims.value(name, Json()); };
  // Claims that this producer does not know are ignored, as TS 29.510 asks
  if (claim("iss") != policy_.nrf_id) throw Refused("token_from_another_issuer");
  check_time(claims, now, policy_.longest_token_s, "token");
  if (claim("producerPlmnId") != plmn_claim(policy_.self.plmn))
    throw Refused("token_for_another_network");
  if (claim("aud") != policy_.self.type && !contains(claim("aud"), policy_.self.id))
    throw Refused("token_for_another_audience");
  const auto service = policy_.services.find(request.service);
  if (service == policy_.services.end() || !covers(claim("scope"), request.service))
    throw Refused("service_not_allowed");
  // Without a slice in the request, the token must be for any slice of this producer
  const Json allowed = claim("producerSnssaiList");
  if (std::none_of(policy_.slices.begin(), policy_.slices.end(), [&](const auto& own) {
        return (!request.slice || *request.slice == own) && contains(allowed, slice_claim(own));
      }))
    throw Refused("slice_not_allowed");
  const Json subject = claim("sub");
  if (!subject.is_string()) throw Refused("token_of_another_function");
  const Identity who = callers_.consumer(request.caller, request.proof, now);
  if (subject != who.id || claim("consumerPlmnId") != plmn_claim(who.plmn))
    throw Refused("token_of_another_function");
  // Roaming is not supported here, so the consumer must belong to this network
  if (who.plmn != policy_.self.plmn || !service->second.contains(who.type))
    throw Refused("consumer_type_not_allowed");
  return {who, now};
}

void ProducerCheck::decide(const Identity& caller, const Proven& proven, const Rule& rule) const {
  if (isolated_.contains(caller.id) || isolated_.contains(proven.consumer.id))
    throw Refused("function_isolated");
  // May it do this to this object? The token cannot answer that
  if (rule) rule(proven.consumer, proven.now);
}

std::string ProducerCheck::check(const ProducerRequest& request, double now, const Rule& rule) {
  const Proven proven = verify(request, now);
  decide(request.caller, proven, rule);
  return proven.consumer.id;
}

Identity CallerCheck::consumer(const Identity& caller, const std::optional<std::string>& proof,
                               double now) const {
  if (!proxies_.contains(caller.id)) {
    if (proof) throw Refused("proxy_not_trusted");
    return caller;
  }
  if (!proof) throw Refused("proof_missing");
  auto [who, claims] = proofs_.verify(*proof);
  if (claims.value("sub", Json()) != who.id) throw Refused("proof_for_another_function");
  check_time(claims, now, longest_proof_s_, "proof");
  if (!contains(claims.value("aud", Json()), own_type_))
    throw Refused("proof_for_another_audience");
  return who;
}

void ProxyCheck::check(const Identity& caller, const std::optional<std::string>& proof,
                       double now) {
  std::unique_lock lock(mutex_);
  if (isolated_.contains(caller.id)) throw Refused("function_isolated");
  if (policy_.rate_per_s > 0) {
    auto& bucket = buckets_.try_emplace(caller.id, Bucket{policy_.burst, now}).first->second;
    // Two threads may read the clock in one order, and arrive here in the other one
    now = std::max(now, bucket.last);
    bucket.left = std::min(policy_.burst, bucket.left + (now - bucket.last) * policy_.rate_per_s);
    bucket.last = now;
    if (bucket.left < 1) throw Refused("too_many_requests");
    bucket.left -= 1;
  }
  lock.unlock();
  if (!proof) return;  // The producer refuses a request without one
  // The producer checks the signature. This check stops a stolen proof, which the
  // producer cannot notice, because it sees only the proxy
  try {
    if (read_token(*proof).claims.value("sub", Json()) == caller.id) return;
  } catch (const BadInput&) {
  }
  throw Refused("proof_of_another_function");
}

void ProxyCheck::count(const Identity& caller, const std::string& type,
                       const std::string& service, bool refused) {
  const std::lock_guard lock(mutex_);
  Counts& counts = window_.try_emplace(caller.id, Counts{caller}).first->second;
  ++counts.requests;
  counts.refusals += refused;
  const auto usual = policy_.usual.find(caller.type);
  if (usual == policy_.usual.end() || !usual->second.contains({type, service}))
    counts.unusual = true;
}

void ProxyCheck::isolation_changed(const std::string& id, bool isolated) {
  const std::lock_guard lock(mutex_);
  isolated_.changed(id, isolated);
}

std::map<std::string, Counts> ProxyCheck::finish_window() {
  const std::lock_guard lock(mutex_);
  return std::exchange(window_, {});
}

}  // namespace sba
