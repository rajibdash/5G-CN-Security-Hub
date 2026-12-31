// Author: Rajib Dash
// Description: The decisions of the gate in front of the PS domain, in the order of Python.
#include "sba/gate.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>

#include "sba/settings.hpp"

namespace sba {
namespace {

constexpr const char* kGateAudience = "ai-domain-gate";
constexpr const char* kGateVersion = "lab-ai-domain-v1";
constexpr const char* kPsAudience = "ps-domain-gateway";
constexpr const char* kPsVersion = "lab-ps-access-v3";
constexpr const char* kConnect = "ps_domain.connect";
constexpr const char* kNoDeadline = "grant_deadline_missing_or_passed";
constexpr std::size_t kRemembered = 256;  // Requests of one agent
constexpr double kLongestLease = 60;

std::string text_of(GateOutcome outcome) {
  return outcome == GateOutcome::allow ? "allow" : outcome == GateOutcome::deny ? "deny" : "review";
}

std::set<std::string> read_names(const Json& value) {
  std::set<std::string> result;
  if (!value.is_array()) throw BadInput("expected a list of names");
  for (const auto& item : value) {
    if (!item.is_string() || !is_name(item.get_ref<const std::string&>()))
      throw BadInput("expected a name");
    result.insert(item.get<std::string>());
  }
  return result;
}

using Address = std::array<unsigned char, 16>;

// An address range such as 10.1.0.0/16.
struct Range {
  int family;
  Address address;
  std::size_t bits;
};

bool bit_of(const Address& address, std::size_t bit) {
  return (address[bit / 8] >> (7 - bit % 8)) & 1;
}

// Return whether two ranges share an address: the shorter one has the start of the longer one.
bool overlap(const Range& one, const Range& two) {
  if (one.family != two.family) return false;
  for (std::size_t bit = 0; bit < std::min(one.bits, two.bits); ++bit)
    if (bit_of(one.address, bit) != bit_of(two.address, bit)) return false;
  return true;
}

// Read a range. Only the usual form counts, as in read_range of Python.
Range read_range(const std::string& text) {
  const std::runtime_error wrong("expected an address range such as 10.1.0.0/16, not " + text);
  const auto slash = text.find('/');
  if (slash == std::string::npos) throw wrong;
  const std::string address = text.substr(0, slash);
  Range result{address.find(':') == std::string::npos ? AF_INET : AF_INET6, {}, 0};
  const std::size_t longest = result.family == AF_INET ? 32 : 128;
  const char* const end = text.data() + text.size();
  const auto [after, error] = std::from_chars(text.data() + slash + 1, end, result.bits);
  if (error != std::errc() || after != end || result.bits > longest ||
      inet_pton(result.family, address.c_str(), result.address.data()) != 1)
    throw wrong;
  std::array<char, INET6_ADDRSTRLEN> usual;
  inet_ntop(result.family, result.address.data(), usual.data(), usual.size());
  if (text != std::string(usual.data()) + "/" + std::to_string(result.bits)) throw wrong;
  // The bits behind the fixed part must be 0
  for (std::size_t bit = result.bits; bit < longest; ++bit)
    if (bit_of(result.address, bit)) throw wrong;
  const Range ipv4{AF_INET6, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0}, 96};
  if (overlap(result, ipv4))
    throw std::runtime_error(text + " contains the IPv4 addresses, which need their own range");
  return result;
}

double amount_of(const AgentRequest& request, const ActionRule& rule) {
  return rule.amount.empty() ? 1 : std::get<double>(request.parameters.at(rule.amount));
}

std::string group_of(const AgentRequest& request, const ActionRule& rule) {
  return rule.group.empty() ? request.action : rule.group;
}

// Return whether a request has exactly the known parameters, or whether they are in range.
std::string values_problem(const AgentRequest& request, const ActionRule& rule) {
  if (request.parameters.size() != rule.numbers.size() + rule.choices.size())
    return "parameters_not_known";
  for (const auto& [name, value] : request.parameters)
    if (!rule.numbers.contains(name) && !rule.choices.contains(name))
      return "parameters_not_known";
  for (const auto& [name, range] : rule.numbers) {
    const double* value = std::get_if<double>(&request.parameters.at(name));
    if (!value || !(range.first <= *value && *value <= range.second))
      return "value_outside_its_limits";
  }
  for (const auto& [name, allowed] : rule.choices) {
    const std::string* value = std::get_if<std::string>(&request.parameters.at(name));
    if (!value || !allowed.contains(*value)) return "value_outside_its_limits";
  }
  return "";
}

}  // namespace

// --- Devices --------------------------------------------------------------------------------

DeviceStates::Snapshot DeviceStates::read(const Json& value) {
  Snapshot result;
  try {
    const Json& number = value.at("number");
    if (!number.is_array() || number.size() != 2 || !number[0].is_number_unsigned() ||
        !number[1].is_number_unsigned())
      throw BadInput("expected two whole numbers");
    result.number = {number[0].get<long long>(), number[1].get<long long>()};
    if (!value.at("lease_s").is_number()) throw BadInput("expected a lease");
    result.lease_s = value["lease_s"].get<double>();
    if (!(result.lease_s > 0 && result.lease_s <= kLongestLease))
      throw BadInput("the lease is not valid");
    if (!value.at("cleared").is_object() || !value.at("present").is_object())
      throw BadInput("expected objects");
    for (const auto& [device, clearance] : value["cleared"].items()) {
      if (!is_name(device) || !clearance.is_string() ||
          !is_name(clearance.get_ref<const std::string&>()))
        throw BadInput("expected a name");
      result.cleared[device] = clearance.get<std::string>();
    }
    if (!value.at("agent_devices").is_null())
      result.agent_devices = read_names(value["agent_devices"]);
    for (const auto& [site, devices] : value["present"].items())
      result.present[site] = read_names(devices);
    result.revoked = read_names(value.at("revoked"));
  } catch (const Json::exception&) {
    throw BadInput("the state of the devices is not complete");
  }
  return result;
}

bool DeviceStates::update(Snapshot snapshot, double now) {
  if (snapshot.number <= last_.number) return false;
  last_ = std::move(snapshot);
  until_ = now + last_.lease_s;
  std::set<std::string> known, still;
  for (const auto& [device, clearance] : last_.cleared) {
    if (ended_.contains(clearance)) still.insert(clearance);
    if (ended_.contains(clearance) && sent_back_.contains(device)) known.insert(device);
  }
  // The Hub no longer names the others with their old clearance, so it has acted
  ended_ = std::move(still);
  sent_back_ = std::move(known);
  return true;
}

std::optional<std::string> DeviceStates::clearance(const std::string& device, double now) const {
  const auto found = last_.cleared.find(device);
  if (now >= until_ || found == last_.cleared.end() || ended_.contains(found->second))
    return std::nullopt;
  return found->second;
}

bool DeviceStates::may_run_agents(const std::string& device) const {
  return !last_.agent_devices || last_.agent_devices->contains(device);
}

bool DeviceStates::is_cleared_for_agents(const std::string& device, double now) const {
  return clearance(device, now) && may_run_agents(device);
}

bool DeviceStates::is_present(const std::string& site, const std::string& device) const {
  const auto found = last_.present.find(site);
  return found != last_.present.end() && found->second.contains(device);
}

void DeviceStates::send_back(const std::string& device) {
  const auto found = last_.cleared.find(device);
  if (found == last_.cleared.end()) return;
  ended_.insert(found->second);
  sent_back_.insert(device);
}

// --- Rules ----------------------------------------------------------------------------------

void ActionRule::check() const {
  const auto need = [](bool good, const char* message) {
    if (!good) throw std::runtime_error(message);
  };
  need(!kinds.empty(), "a rule needs at least one kind of host");
  for (const auto& [name, range] : numbers) {
    need(!choices.contains(name), "a parameter is either a number or a choice");
    need(std::isfinite(range.first) && std::isfinite(range.second) &&
             range.first <= range.second, "the range of a number is not valid");
  }
  need(amount.empty() || (numbers.contains(amount) && numbers.at(amount).first >= 0),
       "the amount must be a number from 0");
  need(per_host > 0 && total > 0, "a limit must be above 0");
  need(std::isfinite(lasts_s) && lasts_s > 0, "a change must end after some time");
  need(std::isfinite(pause_s) && pause_s >= 0, "the pause must not be negative");
  need(!(only_reads && needs_approval), "an action that only reads needs no approval");
}

namespace {

HostKind read_kind(const Json& value) {
  if (value == "device") return HostKind::device;
  if (value == "edge") return HostKind::edge;
  throw BadInput("a host is a device or an edge");
}

}  // namespace

Agents read_agents(const Json& value, bool allow_secrets) {
  Agents result;
  if (!value.is_object()) throw BadInput("expected the agents");
  for (const auto& [name, item] : value.items()) {
    const auto slash = name.find('/');
    if (!is_name(name) || slash == 0 || slash == std::string::npos || slash + 1 == name.size() ||
        name.find('/', slash + 1) != std::string::npos)
      throw BadInput("the name of an agent must be host/agent");
    if (!item.is_object() || item.size() != 2 || !item.contains("kind") || !item.contains("key"))
      throw BadInput("an agent needs a kind and a key");
    result.emplace(name, EnrolledAgent{read_kind(item["kind"]),
                                       SealKey::read(item["key"], allow_secrets)});
  }
  return result;
}

std::map<std::string, ActionRule> read_rules(const Json& value) {
  std::map<std::string, ActionRule> result;
  if (!value.is_object()) throw std::runtime_error("the rules must be an object");
  for (const auto& [name, item] : value.items()) {
    const Settings settings(item, "rule " + name,
                            {"kinds", "numbers", "choices", "amount", "per_host", "total",
                             "group", "lasts_s", "pause_s", "needs_approval", "only_reads"});
    ActionRule rule;
    for (const auto& kind : settings.get<std::vector<Json>>("kinds"))
      rule.kinds.insert(read_kind(kind));
    rule.numbers = settings.get("numbers", rule.numbers);
    rule.choices = settings.get("choices", rule.choices);
    rule.amount = settings.get("amount", rule.amount);
    rule.per_host = settings.number("per_host", rule.per_host);
    rule.total = settings.number("total", rule.total);
    rule.group = settings.get("group", rule.group);
    rule.lasts_s = settings.number("lasts_s", rule.lasts_s);
    rule.pause_s = settings.number("pause_s", rule.pause_s);
    rule.needs_approval = settings.get("needs_approval", false);
    rule.only_reads = settings.get("only_reads", false);
    rule.check();
    result.emplace(name, std::move(rule));
  }
  return result;
}

Ranges read_networks(const Json& value) {
  Ranges result;
  std::vector<std::pair<std::string, Range>> seen;
  if (!value.is_object()) throw std::runtime_error("the networks must be an object");
  for (const auto& [name, texts] : value.items()) {
    if (!is_name(name) || !texts.is_array() || texts.empty())
      throw std::runtime_error(name + ": expected a list of address ranges");
    std::vector<Range> ranges;
    for (const auto& text : texts) {
      if (!text.is_string()) throw std::runtime_error(name + ": expected address ranges");
      ranges.push_back(read_range(text.get<std::string>()));
      result[name].insert(text.get<std::string>());
    }
    // Otherwise, an agent without a grant for one network could reach it through the other
    for (const auto& [other, known] : seen)
      for (const auto& range : ranges)
        if (overlap(range, known))
          throw std::runtime_error("the address ranges of " + name + " and " + other + " overlap");
    for (const auto& range : ranges) seen.emplace_back(name, range);
  }
  return result;
}

// --- The AI domain --------------------------------------------------------------------------

AiGate::AiGate(GatePolicy policy, DeviceStates& devices, Grants& grants, Guardrails& guardrails,
               AuditLog& audit, std::mutex& mutex, double now)
    : policy_(std::move(policy)), devices_(devices), grants_(grants), guardrails_(guardrails),
      audit_(audit), mutex_(mutex), started_(time_.at(now)) {
  for (const auto& name : policy_.translators)
    if (policy_.operators.contains(name))
      throw std::runtime_error("a translator cannot approve its own requests");
  for (const auto& [name, rule] : policy_.rules) rule.check();
}

void AiGate::record(const std::string& event, const std::string& subject,
                    const std::string& target, const std::string& outcome,
                    const std::string& reason) {
  audit_.write(event, subject, target, outcome, reason, kGateVersion);
}

GateDecision AiGate::refuse(const Stop& stop, const std::string& agent,
                            const std::string& target, double now) {
  if (stop.blame && !stop.counted) guardrails_.refused(agent, stop.reason, now);
  // The Hub takes only the first kind as a sign of an attack
  record(stop.blame ? "ai_action_misuse" : "ai_action", agent, target, "deny", stop.reason);
  return {GateOutcome::deny, stop.reason};
}

GateDecision AiGate::submit(const std::string& translator, const std::string& signed_text,
                            const std::string& grant, double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  std::string agent = "unknown", target = "unknown";
  try {
    if (!policy_.translators.contains(translator)) throw Stop{"translator_not_known", false};
    const auto request = read_request(signed_text, grant, [this](const std::string& name) {
      const auto found = agents_.find(name);
      return found == agents_.end() ? nullptr : &found->second.key;
    });
    // Anybody could have written this, so nobody is named for it
    if (!request) throw Stop{"request_not_authentic", false};
    agent = request->agent;
    target = request->target;
    use_once(*request, now);
    return decide(*request, grant, now);
  } catch (const Stop& stop) {
    return refuse(stop, agent, target, now);
  }
}

// A program in between can hold back a request or send it twice, so neither speaks against the
// agent.
void AiGate::use_once(const AgentRequest& request, double now) {
  if (!(now - policy_.valid_s <= request.created_at && request.created_at <= now + 1))
    throw Stop{"request_too_old_or_early", false};
  if (request.created_at <= started_ + 1) throw Stop{"request_from_before_the_start", false};
  auto& used = used_[request.agent];
  std::erase_if(used, [now](const auto& item) { return item.second < now; });
  if (used.contains(request.id)) throw Stop{"request_used_before", false};
  if (used.size() >= kRemembered) throw Stop{"too_many_requests"};
  used[request.id] = request.created_at + policy_.valid_s;
}

GateDecision AiGate::decide(const AgentRequest& request, const std::string& grant, double now) {
  std::vector<std::pair<std::string, std::string>> inputs = {{"action", request.action},
                                                             {"target", request.target}};
  for (const auto& [name, value] : request.parameters)
    if (const auto* text = std::get_if<std::string>(&value)) inputs.emplace_back(name, *text);
  if (const auto reason = guardrails_.before(request.agent, inputs, now); !reason.empty())
    throw Stop{reason, reason != "agent_stopped", true};
  const ActionRule& rule = check(request, grant, now);
  if (rule.only_reads) {
    record("ai_action", request.agent, request.target, "allow", "policy_allow");
    return {GateOutcome::allow, "policy_allow", "", nullptr, GateDecision::Next::read, request};
  }
  check_room(request, rule, now);
  if (rule.needs_approval) return ask_a_person(request, grant, now);
  return apply(request, grant, rule, "policy_allow", now);
}

// Check the agent, its host, its grant, the values, and the target. This is done again when a
// person approves, and every second while the change is in force.
const ActionRule& AiGate::check(const AgentRequest& request, const std::string& grant,
                                double now) {
  const auto agent = agents_.find(request.agent);
  if (agent == agents_.end()) throw Stop{"agent_not_enrolled", false};
  if (guardrails_.is_stopped(request.agent)) throw Stop{"agent_stopped", false};
  const std::string host = request.host();
  if (!devices_.is_cleared_for_agents(host, now)) throw Stop{"host_not_cleared", false};
  Principal principal;
  try {
    principal = grants_.verify(grant, kGateAudience, now);
  } catch (const DeadlineRefused&) {
    throw Stop{"grant_has_ended", false};
  } catch (const Refused&) {
    throw Stop{"grant_not_valid"};
  }
  if (principal.identity != request.agent) throw Stop{"grant_belongs_to_another_agent"};
  const auto reason = authorize(principal, policy_.issuer, policy_.capabilities, request.action,
                                request.target);
  if (reason != "policy_allow") throw Stop{reason};
  const auto rule = policy_.rules.find(request.action);
  if (rule == policy_.rules.end()) throw Stop{"action_not_known"};
  const HostKind kind = agent->second.kind;
  if (!rule->second.kinds.contains(kind)) throw Stop{"action_not_for_this_kind_of_agent"};
  if (kind == HostKind::device && request.target != host) throw Stop{"target_is_another_device"};
  if (const auto wrong = values_problem(request, rule->second); !wrong.empty()) throw Stop{wrong};
  if (!devices_.clearance(request.target, now)) throw Stop{"target_not_cleared", false};
  if (kind == HostKind::edge && !devices_.is_present(host, request.target))
    throw Stop{"target_not_at_this_site", false};
  return rule->second;
}

// Check the limits together with everything that is in force or not yet removed.
void AiGate::check_room(const AgentRequest& request, const ActionRule& rule, double now) {
  std::erase_if(pauses_, [now](const auto& item) { return item.second <= now; });
  const std::string group = group_of(request, rule), host = request.host();
  if (pauses_.contains({host, request.target, group})) throw Stop{"pause_not_over", false};
  double of_host = amount_of(request, rule), total = of_host;
  for (const auto& item : in_force_) {
    const ActionRule& other = policy_.rules.at(item.request.action);
    if (item.request.target == request.target && group_of(item.request, other) == group)
      throw Stop{"another_change_is_in_force", false};
    if (item.request.action == request.action) {
      const double amount = amount_of(item.request, other);
      total += amount;
      if (item.request.host() == host) of_host += amount;
    }
  }
  if (of_host > rule.per_host) throw Stop{"limit_of_the_host", false};
  if (total > rule.total) throw Stop{"limit_of_the_network", false};
}

AiGate::Clearances AiGate::clearances(const AgentRequest& request, double now) const {
  return {devices_.clearance(request.host(), now), devices_.clearance(request.target, now)};
}

// Record a change, and let the caller make it. It counts for the limits from now on.
GateDecision AiGate::apply(const AgentRequest& request, const std::string& grant,
                           const ActionRule& rule, const std::string& reason, double now) {
  const std::string reference = random_name();
  const double ends_at = now + rule.lasts_s;
  record("ai_action", request.agent, request.target, "allow", reason);
  in_force_.push_back({reference, request, grant, reason, ends_at, clearances(request, now)});
  return {GateOutcome::allow, reason, reference, nullptr, GateDecision::Next::apply, request,
          ends_at};
}

GateDecision AiGate::applied(const std::string& reference, bool confirmed, double) {
  const std::lock_guard lock(mutex_);
  const auto item = find(reference);
  if (item == in_force_.end()) return {GateOutcome::deny, "core_did_not_confirm"};
  item->applying = false;
  // Without a confirmation, the change may have been made all the same
  if (!confirmed && item->end.empty()) item->end = "core_did_not_confirm";
  if (!item->end.empty()) return {GateOutcome::deny, item->end};
  return {GateOutcome::allow, item->reason, reference};
}

GateDecision AiGate::read_done(const AgentRequest& request, const std::optional<Json>& result,
                               double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  if (!result) return refuse({"core_did_not_answer", false}, request.agent, request.target, now);
  if (const auto problem = output_problem(*result); !problem.empty()) {
    guardrails_.refused(request.agent, problem, now);
    return refuse({problem, false}, request.agent, request.target, now);
  }
  return {GateOutcome::allow, "policy_allow", "", *result};
}

std::string AiGate::why_end(const InForce& item, double now) {
  if (now >= item.ends_at) return "time_is_over";
  try {
    check(item.request, item.grant, now);
  } catch (const Stop& stop) {
    return stop.reason;
  }
  return clearances(item.request, now) == item.clearances ? "" : "clearance_was_lost";
}

std::vector<std::string> AiGate::maintain(double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  std::erase_if(waiting_, [now](const auto& item) { return item.second.until <= now; });
  std::vector<std::string> result;
  for (auto& item : in_force_) {
    if (item.end.empty()) item.end = why_end(item, now);
    // A removal must not overtake the change itself on its way to the core
    if (item.end.empty() || item.applying || item.removing) continue;
    item.removing = true;
    result.push_back(item.reference);
  }
  return result;
}

void AiGate::removed(const std::string& reference, bool confirmed, double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  const auto item = find(reference);
  if (item == in_force_.end()) return;
  item->removing = false;
  const bool first = !item->recorded;
  item->recorded = true;
  const AgentRequest request = item->request;
  const std::string reason = first ? item->end : "tried_again";
  if (confirmed) {
    const ActionRule& rule = policy_.rules.at(request.action);
    pauses_[{request.host(), request.target, group_of(request, rule)}] = now + rule.pause_s;
    in_force_.erase(item);
  }
  if (first || confirmed)
    record("ai_action_end", request.agent, request.target,
           confirmed ? "removed" : "not_confirmed", reason);
}

std::vector<std::string> AiGate::ending() {
  const std::lock_guard lock(mutex_);
  std::vector<std::string> result;
  for (const auto& item : in_force_)
    if (!item.end.empty()) result.push_back(item.reference);
  return result;
}

std::optional<std::set<std::string>> AiGate::update(DeviceStates::Snapshot snapshot,
                                                    Agents agents, double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  auto revoked = snapshot.revoked;
  if (!devices_.update(std::move(snapshot), now)) return std::nullopt;
  grants_.set_revoked(std::move(revoked));
  std::swap(agents_, agents);  // Now ``agents`` holds the earlier ones
  const auto changed = [&](const AgentRequest& request) {
    const auto before = agents.find(request.agent), after = agents_.find(request.agent);
    return before == agents.end() || after == agents_.end() || !(before->second == after->second);
  };
  std::erase_if(waiting_, [&](const auto& item) { return changed(item.second.request); });
  for (auto& item : in_force_)
    if (item.end.empty() && changed(item.request)) item.end = "enrollment_changed";
  return devices_.sent_back();
}

void AiGate::stop(const std::string& agent, const std::string& operator_name) {
  const std::lock_guard lock(mutex_);
  if (!policy_.operators.contains(operator_name)) throw Refused("only an operator can decide");
  guardrails_.stop(agent, operator_name);
}

void AiGate::resume(const std::string& agent, const std::string& operator_name) {
  const std::lock_guard lock(mutex_);
  if (!policy_.operators.contains(operator_name)) throw Refused("only an operator can decide");
  guardrails_.resume(agent, operator_name);
}

// Keep the exact request for a person. One host cannot bury a person in requests.
GateDecision AiGate::ask_a_person(const AgentRequest& request, const std::string& grant,
                                  double now) {
  const auto count = std::count_if(waiting_.begin(), waiting_.end(), [&](const auto& item) {
    return item.second.until > now && item.second.request.host() == request.host();
  });
  if (static_cast<std::size_t>(count) >= policy_.reviews_per_host) throw Stop{"too_many_reviews"};
  const std::string reference = random_name();
  record("ai_action", request.agent, request.target, text_of(GateOutcome::review),
         "a_person_decides");
  waiting_.insert_or_assign(
      reference, Waiting{request, grant, clearances(request, now), now + policy_.review_s});
  return {GateOutcome::review, "a_person_decides", reference};
}

std::map<std::string, AgentRequest> AiGate::reviews(double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  std::map<std::string, AgentRequest> result;
  for (const auto& [reference, item] : waiting_)
    if (item.until > now) result.emplace(reference, item.request);
  return result;
}

AiGate::Waiting AiGate::take(const std::string& reference, const std::string& operator_name,
                             double now) {
  if (!policy_.operators.contains(operator_name)) throw Refused("only an operator can decide");
  const auto found = waiting_.find(reference);
  if (found == waiting_.end()) throw Refused("nothing waits under this reference");
  Waiting result = std::move(found->second);
  waiting_.erase(found);
  if (result.until <= now) throw Refused("nothing waits under this reference");
  return result;
}

GateDecision AiGate::approve(const std::string& reference, const std::string& operator_name,
                             double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  const Waiting item = take(reference, operator_name, now);
  record("ai_action_review", operator_name, reference, "allow", "approved");
  try {
    // Much can have changed between the request and the approval
    const ActionRule& rule = check(item.request, item.grant, now);
    if (clearances(item.request, now) != item.clearances) throw Stop{"clearance_was_lost", false};
    check_room(item.request, rule, now);
    return apply(item.request, item.grant, rule, "approved_by_a_person", now);
  } catch (const Stop& stop) {
    record("ai_action", item.request.agent, item.request.target, "deny", stop.reason);
    return {GateOutcome::deny, stop.reason};
  }
}

void AiGate::reject(const std::string& reference, const std::string& operator_name, double at) {
  const std::lock_guard lock(mutex_);
  take(reference, operator_name, time_.at(at));
  record("ai_action_review", operator_name, reference, "deny", "rejected");
}

std::vector<AiGate::InForce>::iterator AiGate::find(const std::string& reference) {
  return std::find_if(in_force_.begin(), in_force_.end(),
                      [&](const auto& item) { return item.reference == reference; });
}

// --- Connections to the PS domain -----------------------------------------------------------

PsGateway::InUse& PsGateway::agents_of(const std::string& device, double now) {
  const auto clearance = devices_.clearance(device, now);
  auto& known = in_use_[device];
  if (known.first != clearance) known = {clearance, {}};  // Nothing older than the clearance
  return known.second;
}

std::string PsGateway::connect(const std::string& device, const std::string& agent,
                               const std::string& grant, const std::string& network, double at) {
  for (const auto* name : {&device, &agent})
    if (!is_name(*name) || name->find('/') != std::string::npos) throw BadInput("a wrong name");
  if (!is_name(network)) throw BadInput("a wrong name");
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  const std::string subject = device + "/" + agent;
  const std::string found = reason(device, subject, grant, network, now);
  if (found == kNoDeadline) devices_.send_back(device);  // Access ends before the record
  audit_.write("ps_domain_connect", subject, network, found == "policy_allow" ? "allow" : "deny",
               found, kPsVersion);
  if (found == "policy_allow") agents_of(device, now)[agent][network] = grant;
  return found;
}

std::string PsGateway::reason(const std::string& device, const std::string& subject,
                              const std::string& grant, const std::string& network, double now) {
  if (!devices_.may_run_agents(device)) return "device_not_enrolled_for_agents";
  if (!devices_.is_cleared_for_agents(device, now)) return "device_not_cleared";
  if (guardrails_.is_stopped(subject)) return "agent_stopped";
  try {
    const Principal principal = grants_.verify(grant, kPsAudience, now);
    if (principal.identity != subject) return "grant_belongs_to_another_agent";
    const std::string found = authorize(principal, issuer_, capabilities_, kConnect, network);
    // Without addresses, the filter on the device could not open anything
    if (found == "policy_allow" && !networks_.contains(network)) return "network_has_no_addresses";
    return found;
  } catch (const DeadlineRefused&) {
    return kNoDeadline;
  } catch (const Refused&) {
    return "grant_not_valid";
  }
}

std::optional<Ranges> PsGateway::cleared_agents(const std::string& device, double at) {
  const std::lock_guard lock(mutex_);
  const double now = time_.at(at);
  if (!devices_.is_cleared_for_agents(device, now)) {
    in_use_.erase(device);
    return std::nullopt;
  }
  auto& agents = agents_of(device, now);
  Ranges result;
  std::erase_if(agents, [&](auto& item) {
    auto& [name, uses] = item;
    const bool stopped = guardrails_.is_stopped(device + "/" + name);
    // A grant that no longer counts ends the access to its network, and to no other one
    std::erase_if(uses, [&](const auto& use) {
      try {
        if (!stopped) grants_.verify(use.second, kPsAudience, now);
        return stopped;
      } catch (const Refused&) {
        return true;
      }
    });
    for (const auto& [network, grant] : uses) {
      const auto& ranges = networks_.at(network);
      result[name].insert(ranges.begin(), ranges.end());
    }
    return uses.empty();
  });
  return result;
}

}  // namespace sba
