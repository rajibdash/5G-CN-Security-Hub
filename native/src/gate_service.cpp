// Author: Rajib Dash
// Description: The gate over HTTP/2: who may ask what, and the exchange with the core.
#include "sba/gate_service.hpp"

#include <cstdio>

namespace sba {
namespace {

constexpr const char* kRequests = "/lab-ai/v1/requests";
constexpr const char* kState = "/lab-ai/v1/state";
constexpr std::string_view kReviews = "/lab-ai/v1/reviews";
constexpr const char* kStop = "/lab-ai/v1/agents/stop";
constexpr const char* kResume = "/lab-ai/v1/agents/resume";
constexpr const char* kConnections = "/lab-ps/v1/connections";
constexpr const char* kAgents = "/lab-ps/v1/agents";
constexpr const char* kChanges = "/lab-core/v1/changes";
constexpr const char* kReadings = "/lab-core/v1/readings";
constexpr std::chrono::milliseconds kInterval{1'000};

bool succeeded(const std::optional<Response>& response) {
  return response && response->status >= 200 && response->status < 300;
}

Json as_json(const AgentRequest& request) {
  return {{"agent", request.agent}, {"action", request.action}, {"target", request.target},
          {"parameters", request.parameters_as_json()}};
}

// An agent learns only the outcome. The exact reason would help an attacker, for example to
// find out which devices exist. It is in the audit log.
Response for_agent(const GateDecision& decision) {
  const bool allowed = decision.outcome == GateOutcome::allow;
  Json value = {{"outcome", allowed                                    ? "allow"
                            : decision.outcome == GateOutcome::review ? "review"
                                                                      : "deny"},
                {"reference", decision.reference}};
  if (!decision.result.is_null()) value["result"] = decision.result;
  return answer(decision.outcome == GateOutcome::deny ? 403 : 200, value);
}

// Run something that happens later than a request. Its failure must not end the thread.
template <class Action>
void guarded(Action action) {
  try {
    action();
  } catch (const std::exception& error) {
    std::fprintf(stderr, "the gate has failed: %s\n", error.what());
  }
}

}  // namespace

void GateService::handle(const Identity& caller, const Request& request, Reply reply) {
  if (!ready_) return loop_.respond(reply, problem(503, "", {{"retry-after", "1"}}));
  const double now = wall_clock();
  try {
    if (request.path == kRequests) {
      if (request.method != "POST") return loop_.respond(reply, problem(405));
      const Json body = parse_json(request.body);
      // The gate itself knows the translators, and records who else has tried
      return carry_out(gate_.submit(caller.id, required_text(body, "request"),
                                    required_text(body, "grant"), now), reply);
    }
    if (caller.id == peers_.hub_id && request.method == "POST" &&
        request.path.starts_with(kReviews) && request.path.ends_with("/approve")) {
      std::string reference = request.path.substr(kReviews.size());
      reference.resize(reference.size() - std::string_view("/approve").size());
      const Json body = parse_json(request.body);
      return carry_out(gate_.approve(reference.empty() ? "" : reference.substr(1),
                                     required_text(body, "operator"), now), reply);
    }
  } catch (const BadInput&) {
    return loop_.respond(reply, problem(400, "MANDATORY_IE_INCORRECT"));
  } catch (const Refused&) {
    return loop_.respond(reply, problem(403));
  }
  loop_.respond(reply, answer_now(caller, request));
}

Response GateService::answer_now(const Identity& caller, const Request& request) {
  try {
    if (peers_.access.contains(caller.id)) return from_access(request, wall_clock());
    if (caller.id != peers_.hub_id) return problem(403);
    Response response = from_hub(request, wall_clock());
    end_due();  // The Hub may have withdrawn something
    return response;
  } catch (const BadInput&) {
    return problem(400, "MANDATORY_IE_INCORRECT");
  } catch (const Refused&) {
    return problem(403);
  }
}

Response GateService::from_access(const Request& request, double now) {
  if (request.path != kConnections && request.path != kAgents) return problem(404);
  if (request.method != "POST") return problem(405);
  const Json body = parse_json(request.body);
  const std::string device = required_text(body, "device");
  if (request.path == kAgents) {
    const auto agents = gateway_.cleared_agents(device, now);
    return answer(200, {{"agents", agents ? Json(*agents) : Json(nullptr)}});
  }
  const std::string reason =
      gateway_.connect(device, required_text(body, "agent"), required_text(body, "grant"),
                       required_text(body, "network"), now);
  return answer(200, {{"allowed", reason == "policy_allow"}, {"reason", reason}});
}

Response GateService::from_hub(const Request& request, double now) {
  if (request.path == kReviews) {
    if (request.method != "GET") return problem(405);
    Json list = Json::object();
    for (const auto& [reference, item] : gate_.reviews(now)) list[reference] = as_json(item);
    return answer(200, {{"reviews", list}});
  }
  const Json body = parse_json(request.body);
  if (request.path == kState) {
    if (request.method != "PUT") return problem(405);
    if (!body.is_object() || !body.contains("agents")) throw BadInput("expected the agents");
    // The Hub gives only public keys. With a shared secret, the gate could sign as an agent
    const auto sent_back =
        gate_.update(DeviceStates::read(body), read_agents(body["agents"], false), now);
    if (!sent_back) return problem(409);
    return answer(200, {{"sent_back", *sent_back}});
  }
  const bool stop = request.path == kStop;
  const bool reject = request.path.starts_with(kReviews) && request.path.ends_with("/reject");
  if (!stop && !reject && request.path != kResume) return problem(404);
  if (request.method != "POST") return problem(405);
  const std::string operator_name = required_text(body, "operator");
  if (stop) {
    gate_.stop(required_text(body, "agent"), operator_name);
  } else if (reject) {
    std::string reference = request.path.substr(kReviews.size());
    reference.resize(reference.size() - std::string_view("/reject").size());
    gate_.reject(reference.empty() ? "" : reference.substr(1), operator_name, now);
  } else {
    gate_.resume(required_text(body, "agent"), operator_name);
  }
  return {204};
}

void GateService::ask_core(Request request, Receiver receiver) {
  loop_.send(peers_.core.host, peers_.core.port, peers_.core.id, std::move(request),
             std::move(receiver));
}

// Do what the gate has allowed, and answer only when the core has.
void GateService::carry_out(GateDecision decision, Reply reply) {
  if (decision.next == GateDecision::Next::answer) return finish(std::move(decision), reply);
  const bool reads = decision.next == GateDecision::Next::read;
  Json body = as_json(decision.request);
  if (!reads) body["endsAt"] = decision.ends_at;
  const std::string reference = decision.reference;
  Request request{reads ? "POST" : "PUT",
                  reads ? kReadings : kChanges + ("/" + reference),
                  {{"content-type", "application/json"}}, body.dump()};
  ask_core(std::move(request), [this, reads, reference, item = std::move(decision.request),
                                reply](std::optional<Response> response) {
    guarded([&] {
      try {
        const bool good = succeeded(response);
        if (!reads) {
          finish(gate_.applied(reference, good, wall_clock()), reply);
          return end_due();  // At once, if the core did not confirm it
        }
        std::optional<Json> result;
        try {
          if (good) result = parse_json(response->body);
        } catch (const BadInput&) {  // It counts as no answer
        }
        finish(gate_.read_done(item, result, wall_clock()), reply);
      } catch (...) {
        loop_.respond(reply, problem(500));
        throw;
      }
    });
  });
}

void GateService::finish(GateDecision decision, Reply reply) {
  loop_.respond(reply, for_agent(decision));
}

void GateService::end_due() {
  for (const auto& reference : gate_.maintain(wall_clock())) {
    ask_core({"DELETE", kChanges + ("/" + reference)},
             [this, reference](std::optional<Response> response) {
               // An unknown change is as good as a removed one
               const bool gone = succeeded(response) || (response && response->status == 404);
               guarded([&] { gate_.removed(reference, gone, wall_clock()); });
             });
  }
}

void GateService::start() {
  if (!ready_) {
    ask_core({"DELETE", kChanges}, [this](std::optional<Response> response) {
      if (succeeded(response)) ready_ = true;
      loop_.after(ready_ ? std::chrono::milliseconds(0) : kInterval, [this] { start(); });
    });
    return;
  }
  guarded([this] { end_due(); });
  loop_.after(kInterval, [this] { start(); });
}

}  // namespace sba
