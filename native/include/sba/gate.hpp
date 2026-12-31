// Author: Rajib Dash
// Description: The gate in front of the PS domain, without network code.
//
// AI agents reach the PS domain in two ways. An agent on a device opens a connection, which
// ``PsGateway`` decides. An agent on a device or at an edge site asks for a change of the
// network through the AI domain, which ``AiGate`` decides. Both decide from what the Hub last
// said about the devices, and never from what a device or an agent says about itself.
#pragma once

#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "sba/agents.hpp"
#include "sba/audit.hpp"
#include "sba/checks.hpp"

namespace sba {

// What the Hub says about the devices. It counts for a short time only, so when the Hub is
// silent, no device is cleared any more.
class DeviceStates {
 public:
  struct Snapshot {
    std::pair<long long, long long> number;  // Of the Hub, and of its message
    double lease_s = 0;
    std::map<std::string, std::string> cleared;  // Device to a name that is new each time
    std::optional<std::set<std::string>> agent_devices;  // Nothing means every device
    std::map<std::string, std::set<std::string>> present;  // Edge site to its devices
    std::set<std::string> revoked;                         // Grants
  };

  // Read a message of the Hub, or throw BadInput.
  static Snapshot read(const Json& value);

  // Take a message. One that is not newer is refused with false.
  bool update(Snapshot snapshot, double now);

  std::optional<std::string> clearance(const std::string& device, double now) const;
  bool may_run_agents(const std::string& device) const;
  bool is_cleared_for_agents(const std::string& device, double now) const;
  bool is_present(const std::string& site, const std::string& device) const;

  // End the clearance of a device now. The Hub gets its name with the next answer, and only a
  // new clearance counts again.
  void send_back(const std::string& device);
  const std::set<std::string>& sent_back() const { return sent_back_; }

 private:
  Snapshot last_;
  double until_ = -std::numeric_limits<double>::infinity();
  std::set<std::string> ended_;      // Clearances
  std::set<std::string> sent_back_;  // Devices
};

enum class HostKind { device, edge };

// What the operator allows for one action. See ActionRule in gate.py.
struct ActionRule {
  std::set<HostKind> kinds;
  std::map<std::string, std::pair<double, double>> numbers = {};
  std::map<std::string, std::set<std::string>> choices = {};
  std::string amount = {};  // The number that adds up. Without it, each action counts as 1
  double per_host = std::numeric_limits<double>::infinity();
  double total = std::numeric_limits<double>::infinity();
  std::string group = {};
  double lasts_s = 60;
  double pause_s = 30;
  bool needs_approval = false;
  bool only_reads = false;

  void check() const;  // Throw if the rule makes no sense
};

struct EnrolledAgent {
  HostKind kind;
  SealKey key;
  bool operator==(const EnrolledAgent&) const = default;
};
using Agents = std::map<std::string, EnrolledAgent>;

// Read the enrolled agents, or throw BadInput.
Agents read_agents(const Json& value, bool allow_secrets);

// Read the rules of the operator, or throw.
std::map<std::string, ActionRule> read_rules(const Json& value);

struct GatePolicy {
  std::set<std::string> translators, operators;
  std::map<std::string, ActionRule> rules;
  std::string issuer;
  std::set<std::string> capabilities;  // Of grants, for the gate and for connections
  double valid_s = 10;
  double review_s = 300;
  std::size_t reviews_per_host = 3;
};

enum class GateOutcome { allow, deny, review };

// The answer of the gate. For ``apply`` and ``read``, the caller has to ask the core first,
// and to give its answer to ``applied`` or ``read_done``. Nothing may leave before that.
struct GateDecision {
  enum class Next { answer, apply, read };

  GateOutcome outcome;
  std::string reason;
  std::string reference = {};
  Json result = nullptr;
  Next next = Next::answer;
  AgentRequest request = {};
  double ends_at = 0;
};

// Decides about every request that comes through the AI domain, in the order of gate.py.
// Several threads may use it. It never waits for the core while it holds its lock.
class AiGate {
 public:
  AiGate(GatePolicy policy, DeviceStates& devices, Grants& grants, Guardrails& guardrails,
         AuditLog& audit, std::mutex& mutex, double now);

  GateDecision submit(const std::string& translator, const std::string& signed_text,
                      const std::string& grant, double now);
  GateDecision applied(const std::string& reference, bool confirmed, double now);
  GateDecision read_done(const AgentRequest& request, const std::optional<Json>& result,
                         double now);

  // Return the changes that the core has to remove now. Give each answer to ``removed``.
  // Call this about once a second.
  std::vector<std::string> maintain(double now);
  void removed(const std::string& reference, bool confirmed, double now);

  std::map<std::string, AgentRequest> reviews(double now);
  // Both throw Refused if this person or this reference is wrong.
  GateDecision approve(const std::string& reference, const std::string& operator_name,
                       double now);
  void reject(const std::string& reference, const std::string& operator_name, double now);

  // Take what the Hub says about the devices and the agents. Everything of an agent that is
  // no longer enrolled as before ends. Return the devices that lost their clearance here, or
  // nothing if the message is an old one.
  std::optional<std::set<std::string>> update(DeviceStates::Snapshot snapshot, Agents agents,
                                              double now);

  // An operator stops an agent, or all with "*", or lets it work again.
  void stop(const std::string& agent, const std::string& operator_name);
  void resume(const std::string& agent, const std::string& operator_name);

  // The changes that have to end, but which the core has not removed yet.
  std::vector<std::string> ending();

 private:
  using Clearances = std::pair<std::optional<std::string>, std::optional<std::string>>;
  struct InForce {
    std::string reference;
    AgentRequest request;
    std::string grant;
    std::string reason;  // Why it was allowed
    double ends_at;
    Clearances clearances;
    bool applying = true;    // The core has not answered yet
    bool removing = false;   // The same for its removal
    bool recorded = false;   // Whether the first attempt to remove it is in the log
    std::string end = {};    // Why it has to end, or nothing
  };
  struct Waiting {
    AgentRequest request;
    std::string grant;
    Clearances clearances;
    double until;
  };
  struct Stop {  // Why a request is refused, and whether that speaks against the agent
    std::string reason;
    bool blame = true;
    bool counted = false;
  };

  GateDecision refuse(const Stop& stop, const std::string& agent, const std::string& target,
                      double now);
  void use_once(const AgentRequest& request, double now);
  GateDecision decide(const AgentRequest& request, const std::string& grant, double now);
  const ActionRule& check(const AgentRequest& request, const std::string& grant, double now);
  void check_room(const AgentRequest& request, const ActionRule& rule, double now);
  GateDecision apply(const AgentRequest& request, const std::string& grant,
                     const ActionRule& rule, const std::string& reason, double now);
  GateDecision ask_a_person(const AgentRequest& request, const std::string& grant, double now);
  std::string why_end(const InForce& item, double now);
  Waiting take(const std::string& reference, const std::string& operator_name, double now);
  std::vector<InForce>::iterator find(const std::string& reference);
  Clearances clearances(const AgentRequest& request, double now) const;
  void record(const std::string& event, const std::string& subject, const std::string& target,
              const std::string& outcome, const std::string& reason);

  const GatePolicy policy_;
  Agents agents_;
  DeviceStates& devices_;
  Grants& grants_;
  Guardrails& guardrails_;
  AuditLog& audit_;
  std::mutex& mutex_;  // One for everything in this file
  SteadyTime time_;
  const double started_;
  std::map<std::string, std::map<std::string, double>> used_;
  std::vector<InForce> in_force_;  // The oldest first
  std::map<std::string, Waiting> waiting_;
  std::map<std::tuple<std::string, std::string, std::string>, double> pauses_;
};

// The address ranges of each network, or of each agent.
using Ranges = std::map<std::string, std::set<std::string>>;

// Read the networks of the settings. Throw for a wrong range, or if two networks overlap.
Ranges read_networks(const Json& value);

// Decides whether an agent on a device may reach a network, as PsDomainGateway does.
class PsGateway {
 public:
  PsGateway(std::string issuer, std::set<std::string> capabilities, Ranges networks,
            DeviceStates& devices, Grants& grants, Guardrails& guardrails, AuditLog& audit,
            std::mutex& mutex)
      : issuer_(std::move(issuer)), capabilities_(std::move(capabilities)),
        networks_(std::move(networks)), devices_(devices), grants_(grants),
        guardrails_(guardrails), audit_(audit), mutex_(mutex) {}

  // Return policy_allow, or the reason of the refusal. Throw BadInput for a wrong name.
  std::string connect(const std::string& device, const std::string& agent,
                      const std::string& grant, const std::string& network, double now);

  // Return which ranges each agent may reach now, or nothing without a clearance.
  std::optional<Ranges> cleared_agents(const std::string& device, double now);

 private:
  using InUse = std::map<std::string, std::map<std::string, std::string>>;  // Agent, network
  std::string reason(const std::string& device, const std::string& subject,
                     const std::string& grant, const std::string& network, double now);
  InUse& agents_of(const std::string& device, double now);

  const std::string issuer_;
  const std::set<std::string> capabilities_;
  const Ranges networks_;
  DeviceStates& devices_;
  Grants& grants_;
  Guardrails& guardrails_;
  AuditLog& audit_;
  std::mutex& mutex_;
  SteadyTime time_;
  std::map<std::string, std::pair<std::optional<std::string>, InUse>> in_use_;
};

}  // namespace sba
