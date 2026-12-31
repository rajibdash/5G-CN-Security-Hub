// Author: Rajib Dash
// Description: Everything that a gate consists of, built from the settings file.
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

#include "sba/gate_service.hpp"
#include "sba/settings.hpp"

namespace sba {

// The parts refer to each other, so this never moves.
class GateRole {
 public:
  GateRole(const Json& value, double now);

  // Return what answers the requests of one thread. The first thread also ends changes.
  Handler serve(Loop& loop, bool first);

  // Carry out one command of a test without a network, and return the answer.
  Json command(const Json& item);

 private:
  Json run(const std::string& name, const Json& item, double now);

  const Settings settings_;
  std::mutex mutex_;
  AuditLog log_;
  Guardrails guardrails_;
  Grants grants_;
  DeviceStates devices_;
  AiGate gate_;
  PsGateway gateway_;
  GatePeers peers_;
  std::atomic<bool> ready_ = false;
  std::vector<std::unique_ptr<GateService>> services_;
};

// Read one command in each line, and print the answer to each. The tests of the Python gate
// use this to run every one of their attacks against this version too.
int check_gate(const Json& value);

}  // namespace sba
