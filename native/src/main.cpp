// Author: Rajib Dash
// Description: Run the proxy, the UDM, the NRF, or the gate from a JSON file, or check requests.
#include <atomic>
#include <csignal>
#include <cstdio>
#include <iostream>
#include <thread>

#include "sba/gate_role.hpp"
#include "sba/services.hpp"
#include "sba/settings.hpp"

namespace {

using namespace sba;

std::atomic<bool> stopped = false;

using Services = std::map<std::string, std::set<std::string>>;

// Wait for SIGTERM or SIGINT in a thread of its own. A signal handler could interrupt any
// code, also code that holds a lock, so there is none. Create this before other threads:
// they inherit that both signals are blocked.
class StopSignals {
 public:
  explicit StopSignals(Loop& loop) {
    sigemptyset(&signals_);
    sigaddset(&signals_, SIGTERM);
    sigaddset(&signals_, SIGINT);
    if (pthread_sigmask(SIG_BLOCK, &signals_, nullptr) != 0)
      throw std::runtime_error("cannot block the signals");
    waiter_ = std::thread([this, &loop] {
      int received = 0;
      while (sigwait(&signals_, &received) != 0) {
      }
      stopped = true;
      loop.post([] {});  // Wakes it, so that it sees the change at once
    });
  }
  StopSignals(const StopSignals&) = delete;
  StopSignals& operator=(const StopSignals&) = delete;
  ~StopSignals() {
    pthread_kill(waiter_.native_handle(), SIGTERM);  // It may still wait, after an error
    waiter_.join();
  }

 private:
  sigset_t signals_{};
  std::thread waiter_;
};

// Everything that a UDM consists of. The parts refer to each other, so it never moves.
class Udm {
 public:
  Udm(const Json& value, const Identity& self, const ProofVerifier& proofs)
      : settings_(value, "producer",
                  {"nrf_id", "nrf_keys", "slices", "services", "proxies", "longest_token_s",
                   "audit", "contents", "subscribers", "isolations"}),
        check(read_policy(self), proofs),
        register_(read_subscribers(),
                  settings_.object("subscribers").value("file", std::string())),
        log_(open_log(settings_)),
        service(check, register_, log_, settings_.get("contents", UdmService::Contents())) {
    // The program may have ended between the two files
    for (const auto& id : check.isolated()) register_.isolation_changed(id, true);
  }

 private:
  ProducerPolicy read_policy(const Identity& self) const {
    ProducerPolicy policy;
    policy.self = self;
    policy.nrf_id = checked_id(settings_.get<std::string>("nrf_id"));
    for (const auto& [kid, path] : settings_.get<Fields>("nrf_keys"))
      policy.nrf_keys.emplace(kid, load_public_key(path));
    policy.slices = settings_.get<std::set<std::string>>("slices");
    policy.services = settings_.get<Services>("services");
    policy.proxies = settings_.get("proxies", std::set<std::string>());
    for (const auto& id : policy.proxies) checked_id(id);
    policy.longest_token_s = settings_.get("longest_token_s", 300LL);
    if (policy.longest_token_s < 1) throw std::runtime_error("longest_token_s must be positive");
    policy.isolations = settings_.get("isolations", std::string());
    return policy;
  }

  SubscriberPolicy read_subscribers() const {
    const Json value = settings_.object("subscribers");
    const Settings settings(value, "subscribers",
                            {"confirmation_s", "sessions_per_period", "period_s", "maximum",
                             "file"});
    settings.get("file", std::string());
    SubscriberPolicy policy;
    policy.confirmation_s = settings.whole("confirmation_s", policy.confirmation_s);
    policy.sessions_per_period =
        settings.whole("sessions_per_period", policy.sessions_per_period);
    policy.period_s = settings.whole("period_s", policy.period_s);
    policy.maximum = settings.whole("maximum", policy.maximum);
    return policy;
  }

  Settings settings_;

 public:
  ProducerCheck check;

 private:
  SubscriberRegister register_;
  AuditLog log_;

 public:
  UdmService service;
};

// Everything that an NRF consists of, except the notices, which need a network.
class Nrf {
 public:
  Nrf(const Json& value, const Identity& self, const ProofVerifier& proofs)
      : settings_(value, "nrf",
                  {"hub_id", "key", "kid", "profiles", "proxies", "token_lifetime_s",
                   "maximum_automatic", "isolations", "receivers", "audit"}),
        check(read_policy(self), proofs), log_(open_log(settings_)),
        service(check, log_, checked_id(settings_.get<std::string>("hub_id")),
                [this](const std::string& id) {
                  if (notifier) check.with_states([&](const NrfCheck::States& states) {
                    notifier->resend(id, states);
                  });
                }) {}

  void start_notices(Loop& loop) {
    std::vector<Route> receivers;
    const Json listed = settings_.get("receivers", Json::array());
    if (!listed.is_array()) throw std::runtime_error("receivers must be a list");
    for (const auto& item : listed) {
      const Settings route(item, "receiver", {"host", "port", "id"});
      receivers.push_back({"", route.get<std::string>("host"), route.whole("port"),
                           checked_id(route.get<std::string>("id"))});
    }
    notifier = std::make_unique<Notifier>(loop, receivers);
    check.subscribe([this](const std::string& id, bool isolated) {
      notifier->changed(id, isolated);
    });
    // The receivers may have restarted together with this program
    check.with_states([this](const NrfCheck::States& states) {
      for (const auto& [id, isolated] : states) notifier->changed(id, isolated);
    });
  }

 private:
  NrfPolicy read_policy(const Identity& self) const {
    NrfPolicy policy;
    policy.self = self;
    policy.key = load_private_key(settings_.get<std::string>("key"));
    policy.kid = settings_.get<std::string>("kid");
    const Json profiles = settings_.get<Json>("profiles");
    if (!profiles.is_array()) throw std::runtime_error("profiles must be a list");
    for (const auto& item : profiles) {
      const Settings profile(item, "profile", {"id", "type", "slices", "services", "address"});
      policy.profiles.push_back(
          {{checked_id(profile.get<std::string>("id")), profile.get<std::string>("type"),
            self.plmn},
           profile.get<std::set<std::string>>("slices"),
           profile.get("services", Services()), read_address(item)});
    }
    policy.proxies = settings_.get("proxies", std::set<std::string>());
    for (const auto& id : policy.proxies) checked_id(id);
    policy.token_lifetime_s = settings_.whole("token_lifetime_s", policy.token_lifetime_s);
    policy.maximum_automatic = settings_.whole("maximum_automatic", policy.maximum_automatic);
    policy.isolations = settings_.get("isolations", std::string());
    return policy;
  }

  static std::optional<NfAddress> read_address(const Json& profile) {
    if (!profile.contains("address")) return std::nullopt;
    const Settings address(profile["address"], "address", {"host", "port", "versions"});
    return NfAddress{address.get<std::string>("host"), address.whole("port", 0),
                     address.get("versions", std::map<std::string, std::string>())};
  }

  Settings settings_;

 public:
  NrfCheck check;
  std::unique_ptr<Notifier> notifier;

 private:
  AuditLog log_;

 public:
  NrfService service;
};

// The threads of the program, each with a part of the connections. The first one is the one
// that starts them. It also accepts connections and sends the notices.
class Threads {
 public:
  Threads(int count, const TlsFiles& files, const Limits& limits, ProofVerifier& proofs)
      : census_(limits) {
    for (int i = 0; i < count; ++i)
      loops_.push_back(std::make_unique<Loop>(files, limits, proofs, census_));
  }

  Loop& first() { return *loops_.front(); }

  // Serve requests until somebody stops the program. ``make`` returns what answers the
  // requests of one loop.
  int serve(const std::string& host, int port, const std::function<Handler(Loop&)>& make) {
    std::vector<Loop*> others;
    for (const auto& loop : loops_) {
      loop->handle_with(make(*loop));
      if (loop != loops_.front()) others.push_back(loop.get());
    }
    const int bound = first().listen(host, port, others);
    std::atomic<bool> failed = false;
    const auto work = [this, &failed](Loop& loop) {
      try {
        loop.run([] { return stopped.load(); });
      } catch (const std::exception& error) {
        std::fprintf(stderr, "a thread has failed: %s\n", error.what());
        failed = true;
      }
      // One missing thread would leave its connections without an answer
      stopped = true;
      for (const auto& other : loops_) other->post([] {});
    };
    std::vector<std::thread> threads;
    for (Loop* loop : others) threads.emplace_back(work, std::ref(*loop));
    std::cout << "listening on port " << bound << std::endl;
    work(first());
    for (auto& thread : threads) thread.join();
    return failed ? 1 : 0;
  }

 private:
  Census census_;
  std::vector<std::unique_ptr<Loop>> loops_;
};

int run_proxy(Threads& threads, const Json& value, const std::string& host, int port) {
  const Settings settings(value, "proxy",
                          {"nrf_id", "hub_id", "routes", "rate", "usual", "isolations"});
  ProxyPolicy policy;
  if (value.contains("rate")) {
    const Json rate_value = settings.object("rate");
    const Settings rate(rate_value, "rate", {"per_second", "burst"});
    policy.rate_per_s = rate.get<double>("per_second");
    policy.burst = rate.whole("burst");
    if (!(policy.rate_per_s > 0) || policy.burst < 1)
      throw std::runtime_error("the rate and the burst must be positive");
  }
  policy.usual = settings.get("usual", decltype(policy.usual)());
  policy.isolations = settings.get("isolations", std::string());
  std::map<std::string, Route> routes;
  const Json listed = settings.object("routes");
  for (const auto& [root, item] : listed.items()) {
    const Settings route(item, "route", {"type", "host", "port", "id"});
    if (root.empty()) throw std::runtime_error("a route needs an address");
    routes[root] = {route.get<std::string>("type"), route.get<std::string>("host"),
                    route.whole("port"), checked_id(route.get<std::string>("id"))};
  }
  ProxyCheck check(std::move(policy));
  const std::string nrf_id = checked_id(settings.get<std::string>("nrf_id"));
  const std::string hub_id = checked_id(settings.get<std::string>("hub_id"));
  std::vector<std::unique_ptr<ProxyService>> proxies;
  return threads.serve(host, port, [&](Loop& loop) -> Handler {
    proxies.push_back(std::make_unique<ProxyService>(check, loop, nrf_id, hub_id, routes));
    return [proxy = proxies.back().get()](const Identity& caller, Request request, Reply reply) {
      proxy->handle(caller, std::move(request), reply);
    };
  });
}

// Return the outcome of one decision about a token, without HTTP.
Json decide(ProducerCheck& check, const Identity& caller, const Json& item) {
  ProducerRequest request{caller, item.at("token"), item.at("service"),
                          item.at("slice").get<std::string>(), std::nullopt};
  if (!item.at("proof").is_null()) request.proof = item.at("proof").get<std::string>();
  const auto isolated = item.value("isolated", std::set<std::string>());
  for (const auto& id : isolated) check.isolation_changed(id, true);
  std::string reason = "policy_allow";
  try {
    check.check(request, item.at("now").get<double>());
  } catch (const Refused& error) {
    reason = error.what();
  }
  for (const auto& id : isolated) check.isolation_changed(id, false);
  return reason;
}

// Read one request in each line, and print the answer to each. No network is used. The tests
// compare the answers with those of the Python version.
template <class Service>
int run_check(Service& service, ProducerCheck* check) {
  for (std::string line; std::getline(std::cin, line);) {
    const Json item = parse_json(line);
    const Identity caller{item.at("id"), item.at("type"), item.at("plmn")};
    if (check && item.contains("token")) {
      std::cout << decide(*check, caller, item) << "\n";
      continue;
    }
    const Request request{item.at("method"), item.at("path"), item.at("headers").get<Fields>(),
                          item.at("body")};
    const Response response = service.handle(caller, request, item.at("now").get<double>());
    std::cout << Json{{"status", response.status}, {"headers", response.headers},
                      {"body", response.body}} << "\n";
  }
  return 0;
}

int run(int count, char** arguments) {
  if (count != 2 && !(count == 3 && std::string(arguments[2]) == "--check"))
    throw std::runtime_error("usage: sba-native settings.json [--check]");
  const Json value = parse_json(read_file(arguments[1]));
  const Settings settings(value, "the file", {"tls", "listen", "idle_ms", "request_ms",
                                             "threads", "proxy", "producer", "nrf", "gate"});
  const Json tls_value = settings.get<Json>("tls");
  const Settings tls(tls_value, "tls", {"certificate", "key", "authority", "revoked"});
  const TlsFiles files{tls.get<std::string>("certificate"), tls.get<std::string>("key"),
                       tls.get<std::string>("authority"), tls.get("revoked", std::string())};
  const Identity self = read_identity(load_certificate(files.certificate).get());
  ProofVerifier proofs(files.authority, files.revoked);
  if (value.contains("proxy") + value.contains("producer") + value.contains("nrf") +
          value.contains("gate") != 1)
    throw std::runtime_error("the file needs a proxy, a producer, an nrf, or a gate, and only one");
  if (count == 3) {
    if (value.contains("gate")) return check_gate(value.at("gate"));
    if (value.contains("nrf")) {
      Nrf nrf(value.at("nrf"), self, proofs);
      return run_check(nrf.service, nullptr);
    }
    if (!value.contains("producer")) throw std::runtime_error("a proxy has nothing to check");
    Udm udm(value.at("producer"), self, proofs);
    return run_check(udm.service, &udm.check);
  }

  const Json listen_value = settings.object("listen");
  const Settings listen(listen_value, "listen", {"host", "port"});
  const std::string host = listen.get("host", std::string("127.0.0.1"));
  const int port = listen.whole("port", 0);
  Limits limits;
  limits.idle = std::chrono::milliseconds(settings.whole("idle_ms", 60'000));
  limits.request = std::chrono::milliseconds(settings.whole("request_ms", 5'000));
  if (limits.idle.count() < 1 || limits.request.count() < 1)
    throw std::runtime_error("idle_ms and request_ms must be positive");
  const int count_threads = settings.whole("threads", 1);
  if (count_threads < 1 || count_threads > 16)
    throw std::runtime_error("threads must be from 1 to 16");
  if (value.contains("gate")) {
    limits.body = 1'048'576;  // The state of all devices comes in one message
    limits.streams = 8;
  }
  Threads threads(count_threads, files, limits, proofs);
  const StopSignals signals(threads.first());
  if (value.contains("proxy")) return run_proxy(threads, value.at("proxy"), host, port);
  const auto answer_with = [&threads, &host, port](auto& service) {
    return threads.serve(host, port, [&service](Loop& loop) -> Handler {
      return [&service, &loop](const Identity& caller, Request request, Reply reply) {
        loop.respond(reply, service.handle(caller, request, wall_clock()));
      };
    });
  };
  if (value.contains("gate")) {
    GateRole gate(value.at("gate"), wall_clock());
    return threads.serve(host, port, [&](Loop& loop) {
      return gate.serve(loop, &loop == &threads.first());
    });
  }
  if (value.contains("nrf")) {
    Nrf nrf(value.at("nrf"), self, proofs);
    nrf.start_notices(threads.first());
    return answer_with(nrf.service);
  }
  Udm udm(value.at("producer"), self, proofs);
  return answer_with(udm.service);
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
