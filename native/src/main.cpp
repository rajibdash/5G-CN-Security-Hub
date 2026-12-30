// Author: Rajib Dash
// Description: Run the proxy or the producer from a JSON file, or check requests from a list.
#include <csignal>
#include <cstdio>
#include <iostream>

#include "sba/services.hpp"

namespace {

using namespace sba;

volatile std::sig_atomic_t stopped = 0;

// Return an object's member, after refusing names that nothing reads. A misspelled
// setting would otherwise be ignored in silence.
class Settings {
 public:
  Settings(const Json& value, std::string where, std::set<std::string> known)
      : value_(value), where_(std::move(where)) {
    if (!value.is_object()) throw std::runtime_error(where_ + " must be an object");
    for (const auto& [name, unused] : value.items())
      if (!known.contains(name))
        throw std::runtime_error(where_ + " has an unknown setting: " + name);
  }

  template <class T>
  T get(const char* name) const {
    try {
      return value_.at(name).get<T>();
    } catch (const Json::exception&) {
      throw std::runtime_error(where_ + " needs a valid value for " + name);
    }
  }

  template <class T>
  T get(const char* name, T fallback) const {
    return value_.contains(name) ? get<T>(name) : fallback;
  }

  // An empty object stands for a missing one.
  Json object(const char* name) const { return get<Json>(name, Json::object()); }

 private:
  const Json& value_;
  std::string where_;
};

// Return a text that is an instance id. An empty or wrong one could never match.
std::string checked_id(const std::string& id) {
  if (!is_uuid4(id)) throw std::runtime_error("an instance id must be a UUID of version 4");
  return id;
}

ProducerPolicy read_policy(const Json& value, const Identity& self) {
  const Settings settings(value, "producer", {"nrf_id", "nrf_keys", "slices", "services",
                                              "proxies", "longest_token_s", "audit", "contents"});
  ProducerPolicy policy;
  policy.self = self;
  policy.nrf_id = checked_id(settings.get<std::string>("nrf_id"));
  for (const auto& [kid, path] : settings.get<Fields>("nrf_keys"))
    policy.nrf_keys.emplace(kid, load_public_key(path));
  policy.slices = settings.get<std::set<std::string>>("slices");
  policy.services =
      settings.get<std::map<std::string, std::set<std::string>>>("services");
  policy.proxies = settings.get("proxies", std::set<std::string>());
  for (const auto& id : policy.proxies) checked_id(id);
  policy.longest_token_s = settings.get("longest_token_s", 300LL);
  if (policy.longest_token_s < 1) throw std::runtime_error("longest_token_s must be positive");
  return policy;
}

int run_producer(Loop& loop, const ProofVerifier& proofs, const Json& value,
                 const Identity& self, const std::string& host, int port) {
  ProducerCheck check(read_policy(value, self), proofs);
  const Json audit_value = value.value("audit", Json());
  const Settings audit(audit_value, "audit", {"path", "key"});
  AuditLog log(audit.get<std::string>("path"), read_file(audit.get<std::string>("key")));
  ProducerService::Contents contents;
  const Json listed = value.value("contents", Json::object());
  for (const auto& [service, ends] : listed.items())
    for (const auto& [end, content] : ends.items()) contents[service].emplace_back(end, content);
  ProducerService producer(check, log, std::move(contents));
  const int bound = loop.listen(host, port, [&](const Identity& caller, Request request,
                                                Reply reply) {
    loop.respond(reply, producer.handle(caller, request));
  });
  std::cout << "listening on port " << bound << std::endl;
  loop.run([] { return stopped != 0; });
  return 0;
}

int run_proxy(Loop& loop, const Json& value, const std::string& host, int port) {
  const Settings settings(value, "proxy", {"nrf_id", "hub_id", "routes", "rate", "usual"});
  ProxyPolicy policy;
  if (value.contains("rate")) {
    const Json rate_value = settings.object("rate");
    const Settings rate(rate_value, "rate", {"per_second", "burst"});
    policy.rate_per_s = rate.get<double>("per_second");
    policy.burst = rate.get<int>("burst");
    if (!(policy.rate_per_s > 0) || policy.burst < 1)
      throw std::runtime_error("the rate and the burst must be positive");
  }
  policy.usual = settings.get("usual", decltype(policy.usual)());
  std::map<std::string, Route> routes;
  const Json listed = settings.object("routes");
  for (const auto& [root, item] : listed.items()) {
    const Settings route(item, "route", {"type", "host", "port", "id"});
    if (root.empty()) throw std::runtime_error("a route needs an address");
    routes[root] = {route.get<std::string>("type"), route.get<std::string>("host"),
                    route.get<int>("port"), checked_id(route.get<std::string>("id"))};
  }
  ProxyCheck check(std::move(policy));
  ProxyService proxy(check, loop, checked_id(settings.get<std::string>("nrf_id")),
                     checked_id(settings.get<std::string>("hub_id")), std::move(routes));
  const int bound = loop.listen(host, port, [&proxy](const Identity& caller, Request request,
                                                     Reply reply) {
    proxy.handle(caller, std::move(request), reply);
  });
  std::cout << "listening on port " << bound << std::endl;
  loop.run([] { return stopped != 0; });
  return 0;
}

// Read one request in each line, and print the reason for each. No network is used.
// The tests compare the reasons with those of the Python version.
int run_check(const ProofVerifier& proofs, const Json& value, const Identity& self) {
  ProducerCheck check(read_policy(value, self), proofs);
  for (std::string line; std::getline(std::cin, line);) {
    const Json item = parse_json(line);
    ProducerRequest request{{item.at("id"), item.at("type"), item.at("plmn")},
                            item.at("token"), item.at("service"), item.at("slice"), std::nullopt};
    if (!item.at("proof").is_null()) request.proof = item.at("proof").get<std::string>();
    const auto isolated = item.value("isolated", std::set<std::string>());
    for (const auto& id : isolated) check.isolation_changed(id, true);
    try {
      check.check(request, item.at("now").get<double>());
      std::cout << "policy_allow\n";
    } catch (const Refused& error) {
      std::cout << error.what() << "\n";
    }
    for (const auto& id : isolated) check.isolation_changed(id, false);
  }
  return 0;
}

int run(int count, char** arguments) {
  if (count != 2 && !(count == 3 && std::string(arguments[2]) == "--check"))
    throw std::runtime_error("usage: sba-native settings.json [--check]");
  const Json value = parse_json(read_file(arguments[1]));
  const Settings settings(value, "the file", {"tls", "listen", "idle_ms", "request_ms",
                                             "proxy", "producer"});
  const Json tls_value = settings.get<Json>("tls");
  const Settings tls(tls_value, "tls", {"certificate", "key", "authority", "revoked"});
  const TlsFiles files{tls.get<std::string>("certificate"), tls.get<std::string>("key"),
                       tls.get<std::string>("authority"), tls.get("revoked", std::string())};
  const Identity self = read_identity(load_certificate(files.certificate).get());
  ProofVerifier proofs(files.authority, files.revoked);
  if (value.contains("proxy") == value.contains("producer"))
    throw std::runtime_error("the file needs either a proxy or a producer");
  if (count == 3) return run_check(proofs, value.at("producer"), self);

  const Json listen_value = settings.object("listen");
  const Settings listen(listen_value, "listen", {"host", "port"});
  const std::string host = listen.get("host", std::string("127.0.0.1"));
  const int port = listen.get("port", 0);
  Limits limits;
  limits.idle = std::chrono::milliseconds(settings.get("idle_ms", 60'000));
  limits.request = std::chrono::milliseconds(settings.get("request_ms", 5'000));
  if (limits.idle.count() < 1 || limits.request.count() < 1)
    throw std::runtime_error("idle_ms and request_ms must be positive");
  Loop loop(files, limits, proofs);
  std::signal(SIGTERM, [](int) { stopped = 1; });
  std::signal(SIGINT, [](int) { stopped = 1; });
  if (value.contains("proxy")) return run_proxy(loop, value.at("proxy"), host, port);
  return run_producer(loop, proofs, value.at("producer"), self, host, port);
}

}  // namespace

int main(int count, char** arguments) {
  try {
    return run(count, arguments);
  } catch (const std::exception& error) {
    std::cerr << "sba-native: " << error.what() << "\n";
    return 1;
  }
}
