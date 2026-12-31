// Author: Rajib Dash
// Description: Build the gate from its settings, run it, or give it the commands of a test.
#include "sba/gate_role.hpp"

#include <cmath>
#include <iostream>

namespace sba {
namespace {

KeyRing read_keys(const Settings& settings) {
  KeyRing result;
  const Json value = settings.object("grant_keys");
  for (const auto& [name, key] : value.items())
    result.emplace(name, SealKey::read(key, true));
  if (result.empty()) throw std::runtime_error("the gate needs a key for grants");
  return result;
}

GatePolicy read_policy(const Settings& settings) {
  GatePolicy policy;
  policy.translators = settings.get<std::set<std::string>>("translators");
  policy.operators = settings.get<std::set<std::string>>("operators");
  policy.rules = read_rules(settings.object("rules"));
  policy.issuer = settings.get<std::string>("issuer");
  policy.capabilities = settings.get<std::set<std::string>>("capabilities");
  policy.valid_s = settings.number("valid_s", policy.valid_s);
  policy.review_s = settings.number("review_s", policy.review_s);
  policy.reviews_per_host =
      static_cast<std::size_t>(settings.whole("reviews_per_host", 3));
  if (!(policy.valid_s > 0 && policy.valid_s <= 60) || !(policy.review_s > 0) ||
      settings.whole("reviews_per_host", 3) < 1)
    throw std::runtime_error("the times and limits of the gate must be positive");
  for (const auto* names : {&policy.translators, &policy.operators})
    for (const auto& name : *names)
      if (!is_name(name)) throw std::runtime_error("expected names");
  return policy;
}

std::size_t positive(const Settings& settings, const char* name, int fallback) {
  const int value = settings.whole(name, fallback);
  if (value < 1) throw std::runtime_error(std::string(name) + " must be positive");
  return static_cast<std::size_t>(value);
}

double longest_grant(const Settings& settings) {
  const double value = settings.number("longest_grant_s", 300);
  if (!(value > 0 && std::isfinite(value)))
    throw std::runtime_error("longest_grant_s must be positive");
  return value;
}

GatePeers read_peers(const Settings& settings) {
  GatePeers peers;
  peers.hub_id = checked_id(settings.get<std::string>("hub_id"));
  peers.access = settings.get("access", std::set<std::string>());
  for (const auto& id : peers.access) checked_id(id);
  for (const auto& id : settings.get<std::set<std::string>>("translators")) checked_id(id);
  const Settings core(settings.object("core"), "core", {"host", "port", "id"});
  peers.core = {"", core.get<std::string>("host"), core.whole("port"),
                checked_id(core.get<std::string>("id"))};
  return peers;
}

Json as_json(const GateDecision& decision) {
  const auto next = decision.next == GateDecision::Next::apply  ? "apply"
                    : decision.next == GateDecision::Next::read ? "read"
                                                                : "answer";
  const auto outcome = decision.outcome == GateOutcome::allow  ? "allow"
                       : decision.outcome == GateOutcome::deny ? "deny"
                                                               : "review";
  return {{"outcome", outcome},          {"reason", decision.reason},
          {"reference", decision.reference}, {"result", decision.result},
          {"next", next},                {"ends_at", decision.ends_at}};
}

}  // namespace

GateRole::GateRole(const Json& value, double now)
    : settings_(value, "gate",
                {"hub_id", "translators", "operators", "access", "core", "issuer", "grant_keys",
                 "longest_grant_s", "capabilities", "networks", "rules", "valid_s", "review_s",
                 "reviews_per_host", "requests_per_minute", "refusals_until_stop", "stopped",
                 "audit"}),
      log_(open_log(settings_)),
      guardrails_([this](const std::string& name, const std::string& what) {
                    log_.write("agent_guardrail", name, "agents", "noted", what, "lab-guardrails-v1");
                  },
                  positive(settings_, "requests_per_minute", 30),
                  positive(settings_, "refusals_until_stop", 5),
                  settings_.get("stopped", std::string())),
      grants_(settings_.get<std::string>("issuer"), read_keys(settings_),
              longest_grant(settings_)),
      gate_(read_policy(settings_), devices_, grants_, guardrails_, log_, mutex_, now),
      gateway_(settings_.get<std::string>("issuer"),
               settings_.get<std::set<std::string>>("capabilities"),
               read_networks(settings_.object("networks")), devices_, grants_, guardrails_, log_,
               mutex_) {}

Handler GateRole::serve(Loop& loop, bool first) {
  if (services_.empty()) peers_ = read_peers(settings_);
  services_.push_back(std::make_unique<GateService>(gate_, gateway_, loop, peers_, ready_));
  GateService* service = services_.back().get();
  if (first) loop.post([service] { service->start(); });
  return [service](const Identity& caller, Request request, Reply reply) {
    service->handle(caller, request, reply);
  };
}

Json GateRole::command(const Json& item) {
  try {
    const Json& time = item.at("now");
    return {{"answer", run(item.at("command"), item,
                           time.is_null() ? std::nan("") : time.get<double>())}};
  } catch (const Refused& error) {
    return {{"refused", error.what()}};
  } catch (const Json::exception& error) {
    return {{"wrong", error.what()}};
  } catch (const BadInput& error) {
    return {{"wrong", error.what()}};
  } catch (const std::exception& error) {
    return {{"failed", error.what()}};
  }
}

Json GateRole::run(const std::string& name, const Json& item, double now) {
  const auto text = [&item](const char* member) { return item.at(member).get<std::string>(); };
  if (name == "update") {
    const auto sent_back =
        gate_.update(DeviceStates::read(item), read_agents(item.at("agents"), true), now);
    return sent_back ? Json(*sent_back) : Json(nullptr);
  }
  if (name == "submit")
    return as_json(gate_.submit(text("translator"), text("request"), text("grant"), now));
  if (name == "applied")
    return as_json(gate_.applied(text("reference"), item.at("confirmed"), now));
  if (name == "read_done") {
    AgentRequest request;
    request.agent = text("agent");
    request.target = text("target");
    const bool answered = item.at("answered");
    return as_json(gate_.read_done(
        request, answered ? std::optional(item.at("result")) : std::nullopt, now));
  }
  if (name == "maintain") return gate_.maintain(now);
  if (name == "removed") {
    gate_.removed(text("reference"), item.at("confirmed"), now);
    return nullptr;
  }
  if (name == "ending") return gate_.ending();
  if (name == "reviews") {
    Json list = Json::object();
    for (const auto& [reference, request] : gate_.reviews(now))
      list[reference] = request.parameters_as_json();
    return list;
  }
  if (name == "approve")
    return as_json(gate_.approve(text("reference"), text("operator"), now));
  if (name == "reject") {
    gate_.reject(text("reference"), text("operator"), now);
    return nullptr;
  }
  if (name == "stop" || name == "resume") {
    if (name == "stop")
      gate_.stop(text("agent"), text("operator"));
    else
      gate_.resume(text("agent"), text("operator"));
    return nullptr;
  }
  if (name == "is_stopped") return guardrails_.is_stopped(text("agent"));
  if (name == "connect")
    return gateway_.connect(text("device"), text("agent"), text("grant"), text("network"), now);
  if (name == "cleared_agents") {
    const auto agents = gateway_.cleared_agents(text("device"), now);
    return agents ? Json(*agents) : Json(nullptr);
  }
  throw BadInput("an unknown command");
}

int check_gate(const Json& value) {
  std::string line;
  if (!std::getline(std::cin, line)) throw std::runtime_error("expected the time of the start");
  GateRole gate(value, parse_json(line).at("now").get<double>());
  std::cout << Json{{"answer", "started"}} << std::endl;
  while (std::getline(std::cin, line)) std::cout << gate.command(parse_json(line)) << std::endl;
  return 0;
}

}  // namespace sba
