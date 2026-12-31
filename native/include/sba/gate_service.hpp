// Author: Rajib Dash
// Description: The gate as a service: requests of agents, orders of the Hub, and the core.
//
//   Who calls            Address                              What it does
//   translator           POST /lab-ai/v1/requests             asks for an agent
//   Hub                  PUT  /lab-ai/v1/state                 names cleared devices and agents
//   Hub                  GET  /lab-ai/v1/reviews               lists what waits for a person
//   Hub                  POST /lab-ai/v1/reviews/{ref}/approve or /reject
//   Hub                  POST /lab-ai/v1/agents/stop or /resume
//   access function      POST /lab-ps/v1/connections           asks for a device's agent
//   access function      POST /lab-ps/v1/agents                asks who may use the network
//
// The gate itself calls the core: PUT and DELETE /lab-core/v1/changes/{ref}, DELETE
// /lab-core/v1/changes at its start, and POST /lab-core/v1/readings. All of these addresses
// are of this project. No standard defines them.
#pragma once

#include <atomic>
#include <set>
#include <string>

#include "sba/gate.hpp"
#include "sba/services.hpp"

namespace sba {

// Who may call the gate, as instance ids, and where the core is.
struct GatePeers {
  std::string hub_id;
  std::set<std::string> access;  // Functions that have proved which device asks
  Route core;
};

// Each thread has its own, because an answer returns to the thread that sent the request.
class GateService {
 public:
  GateService(AiGate& gate, PsGateway& gateway, Loop& loop, const GatePeers& peers,
              std::atomic<bool>& ready)
      : gate_(gate), gateway_(gateway), loop_(loop), peers_(peers), ready_(ready) {}

  void handle(const Identity& caller, const Request& request, Reply reply);

  // Remove every change that an earlier process has made. Only then the gate decides. After
  // that, look every second for changes that have to end. One thread does this for all.
  void start();

 private:
  Response answer_now(const Identity& caller, const Request& request);
  Response from_access(const Request& request, double now);
  Response from_hub(const Request& request, double now);
  void carry_out(GateDecision decision, Reply reply);
  void finish(GateDecision decision, Reply reply);
  void end_due();
  void ask_core(Request request, Receiver receiver);

  AiGate& gate_;
  PsGateway& gateway_;
  Loop& loop_;
  const GatePeers& peers_;
  std::atomic<bool>& ready_;
};

}  // namespace sba
