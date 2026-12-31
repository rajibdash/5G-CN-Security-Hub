// Author: Rajib Dash
// Description: Which network function may read the data of which subscriber, as a UDM decides.
#include "sba/subscribers.hpp"

#include <algorithm>
#include <cmath>

#include "sba/checks.hpp"

namespace sba {
namespace {

// What each type needs (TS 23.502 clauses 4.2.2.2.2 and 4.3.2.2.1)
const std::map<std::string, std::set<std::string>> kDataForType = {
    {"AMF", {"am-data", "nssai", "smf-select-data", "ue-context-in-smf-data"}},
    {"SMF", {"sm-data"}},
};
// For choosing another AMF (TS 23.502 clause 4.2.2.2.3)
constexpr const char* kBeforeRegistration = "nssai";

// One line of the file for each kind of change
Json confirmation_line(const std::pair<std::string, std::string>& key, double time_s,
                       const std::string& used_by, bool spent) {
  return {"confirmed", key.first, key.second, time_s, used_by, spent};
}

Json serving_line(const std::string& supi, const std::string& access,
                  const AmfRegistration& item) {
  return {"serves", supi, access, item.amf_id, item.guami.plmn, item.guami.number};
}

Json asked_line(const std::string& smf_id, const std::string& supi, double time_s) {
  return {"asked", smf_id, supi, time_s};
}

}  // namespace

std::string network_name(const std::string& plmn) {
  std::string network = plmn.substr(4);
  network.insert(0, 3 - network.size(), '0');
  return "5G:mnc" + network + ".mcc" + plmn.substr(0, 3) + ".3gppnetwork.org";
}

SubscriberRegister::SubscriberRegister(SubscriberPolicy policy, std::string path)
    : policy_(policy), journal_(std::move(path)) {
  if (policy_.confirmation_s < 1 || policy_.sessions_per_period < 1 || policy_.period_s < 1 ||
      policy_.maximum < 1)
    throw std::runtime_error("each limit for subscribers must be a whole number from 1");
  load();
}

void SubscriberRegister::load() {
  std::size_t number = 0;
  for (const auto& line : journal_.load()) {
    ++number;
    try {
      const auto kind = line.at(0).get<std::string>();
      const auto text = [&line](std::size_t place) { return line.at(place).get<std::string>(); };
      if (kind == "confirmed" && line.size() == 6) {
        confirmed_[{text(1), text(2)}] = {line.at(3).get<double>(), text(4),
                                          line.at(5).get<bool>()};
      } else if (kind == "serves" && line.size() == 6) {
        serving_[text(1)].insert_or_assign(text(2),
                                           AmfRegistration{text(3), {text(4), text(5)}});
      } else if (kind == "left" && line.size() == 3) {
        const auto place = serving_.find(text(1));
        if (place == serving_.end() || !place->second.erase(text(2)))
          throw BadInput("nobody served this subscriber");
        if (place->second.empty()) serving_.erase(place);
      } else if (kind == "asked" && line.size() == 4) {
        Asked& asked = asked_[text(1)];
        if (asked.names.insert(text(2)).second)
          asked.order.emplace_back(text(2), line.at(3).get<double>());
      } else {
        throw BadInput("unknown kind of line");
      }
    } catch (const std::exception&) {
      throw std::runtime_error("the file with the subscribers is damaged in line " +
                               std::to_string(number));
    }
  }
  journal_.rewrite(everything());
}

std::vector<Json> SubscriberRegister::everything() const {
  std::vector<Json> lines;
  for (const auto& [key, item] : confirmed_)
    lines.push_back(confirmation_line(key, item.time_s, item.used_by, item.spent));
  for (const auto& [supi, entries] : serving_)
    for (const auto& [access, item] : entries) lines.push_back(serving_line(supi, access, item));
  for (const auto& [smf_id, asked] : asked_)
    for (const auto& [supi, time_s] : asked.order)
      lines.push_back(asked_line(smf_id, supi, time_s));
  return lines;
}

// Save changes that the register does not have yet, so that nothing counts that a restart
// would forget. If the file has become too long or lacks something, everything is written.
void SubscriberRegister::save(const std::vector<Json>& changes) {
  if (!journal_.enabled()) return;
  if (journal_.full()) journal_.rewrite(everything());
  journal_.add(changes);
}

std::function<void()> SubscriberRegister::confirm(const std::string& supi,
                                                  const AuthEvent& event,
                                                  const Identity& consumer, double now) {
  if (consumer.type != "AUSF") throw Refused("consumer_type_not_allowed");
  if (event.ausf_id != consumer.id) throw Refused("event_of_another_function");
  if (!std::isfinite(event.time_s) || event.time_s > now + kClockSkew)
    throw Refused("event_time_not_valid");
  if (now - event.time_s > policy_.confirmation_s) throw Refused("event_too_old");
  const Key key(supi, event.network);
  const auto old = confirmed_.find(key);
  // Anybody with a radio can make an authentication fail, so a failure changes nothing. A
  // repeated or older event must not renew a confirmation
  if (!event.success || (old != confirmed_.end() && event.time_s <= old->second.time_s))
    return [] {};
  const auto maximum = static_cast<std::size_t>(policy_.maximum);
  if (old == confirmed_.end() && confirmed_.size() >= maximum) {
    // One that is too old has no effect any more
    std::erase_if(confirmed_, [&](const auto& item) {
      return now - item.second.time_s > policy_.confirmation_s;
    });
    if (confirmed_.size() >= maximum) throw Refused("no_room_for_subscribers");
  }
  return [this, key, time = event.time_s] {
    save({confirmation_line(key, time, "", false)});
    confirmed_[key] = Confirmation{time};
  };
}

std::function<bool()> SubscriberRegister::register_amf(const std::string& supi,
                                                       const std::string& access,
                                                       const AmfRegistration& claimed,
                                                       const Identity& consumer, double now) {
  if (consumer.type != "AMF") throw Refused("consumer_type_not_allowed");
  if (claimed.amf_id != consumer.id) throw Refused("registration_of_another_function");
  if (claimed.guami.plmn != consumer.plmn) throw Refused("guami_of_another_network");
  const auto found = serving_.find(supi);
  bool serves = false, taken = false, is_new = true;
  if (found != serving_.end())
    for (const auto& [name, item] : found->second) {
      serves |= item.amf_id == consumer.id;
      if (name != access) continue;
      is_new = false;
      taken = item.amf_id != consumer.id;
    }
  Confirmation* confirmation = usable(supi, consumer, now);
  // Whoever serves the subscriber already gains nothing by an update. But it must not push
  // out another AMF without a new authentication
  if (!confirmation && (!serves || taken)) throw Refused("reauthentication_required");
  if (found == serving_.end() && serving_.size() >= static_cast<std::size_t>(policy_.maximum))
    throw Refused("no_room_for_subscribers");
  // The change happens before anything else can run, so the pointer stays valid
  return [this, supi, access, claimed, confirmation, is_new, plmn = consumer.plmn] {
    std::vector<Json> lines = {serving_line(supi, access, claimed)};
    if (confirmation)
      lines.push_back(confirmation_line({supi, network_name(plmn)}, confirmation->time_s,
                                        claimed.amf_id, confirmation->spent));
    save(lines);
    if (confirmation) confirmation->used_by = claimed.amf_id;
    serving_[supi].insert_or_assign(access, claimed);
    return is_new;
  };
}

std::function<void()> SubscriberRegister::deregister(const std::string& supi,
                                                     const std::string& access,
                                                     const Guami& guami,
                                                     const Identity& consumer) {
  const AmfRegistration wanted{consumer.id, guami};
  const auto found = serving_.find(supi);
  // One answer for "nobody" and "somebody else", so that asking reveals nothing
  if (found == serving_.end() || !found->second.contains(access) ||
      found->second.at(access) != wanted)
    throw Refused("not_the_registered_amf");
  return [this, supi, access] {
    // Taking it away is the safe side, so it counts even if it cannot be saved
    save(drop(supi, access));
  };
}

void SubscriberRegister::read(const std::string& supi, const std::string& data,
                              const Identity& consumer, double now) {
  const auto needed = kDataForType.find(consumer.type);
  if (needed == kDataForType.end() || !needed->second.contains(data))
    throw Refused("data_not_allowed");
  const auto found = serving_.find(supi);
  if (consumer.type == "SMF") {
    if (found == serving_.end()) throw Refused("subscriber_not_served");
    count(supi, consumer.id, now);
    return;
  }
  if (found != serving_.end() &&
      std::any_of(found->second.begin(), found->second.end(), [&consumer](const auto& item) {
        return item.second.amf_id == consumer.id;
      }))
    return;
  if (data != kBeforeRegistration || !usable(supi, consumer, now))
    throw Refused("subscriber_not_served");
}

void SubscriberRegister::isolation_changed(const std::string& id, bool isolated) {
  if (!isolated) return;
  std::vector<std::pair<std::string, std::string>> gone;
  for (const auto& [supi, entries] : serving_)
    for (const auto& [access, item] : entries)
      if (item.amf_id == id) gone.emplace_back(supi, access);
  std::vector<Json> lines;
  for (const auto& [supi, access] : gone)
    for (auto& line : drop(supi, access)) lines.push_back(std::move(line));
  // Also without a change: an earlier attempt may have failed to save one
  if (!lines.empty() || journal_.full()) save(lines);
}

// Return the recent confirmation for this network, unless another AMF has used it.
SubscriberRegister::Confirmation* SubscriberRegister::usable(const std::string& supi,
                                                             const Identity& consumer,
                                                             double now) {
  const auto found = confirmed_.find({supi, network_name(consumer.plmn)});
  if (found == confirmed_.end()) return nullptr;
  Confirmation& item = found->second;
  const bool good = !item.spent && now - item.time_s <= policy_.confirmation_s &&
                    (item.used_by.empty() || item.used_by == consumer.id);
  return good ? &item : nullptr;
}

// End one registration, and return what has to be saved. The next one needs a new
// authentication.
std::vector<Json> SubscriberRegister::drop(const std::string& supi, const std::string& access) {
  const auto place = serving_.find(supi);
  const AmfRegistration gone = place->second.at(access);
  place->second.erase(access);
  if (place->second.empty()) serving_.erase(place);
  const auto found = confirmed_.find({supi, network_name(gone.guami.plmn)});
  std::vector<Json> lines = {{"left", supi, access}};
  if (found != confirmed_.end() && found->second.used_by == gone.amf_id) {
    found->second.spent = true;
    lines.push_back(confirmation_line(found->first, found->second.time_s, gone.amf_id, true));
  }
  return lines;
}

// Count a subscriber once in a period, and refuse one too many.
void SubscriberRegister::count(const std::string& supi, const std::string& smf_id,
                               double now) {
  Asked& asked = asked_[smf_id];
  while (!asked.order.empty() && now - asked.order.front().second >= policy_.period_s) {
    asked.names.erase(asked.order.front().first);
    asked.order.pop_front();
  }
  if (asked.names.contains(supi)) return;
  if (asked.names.size() >= static_cast<std::size_t>(policy_.sessions_per_period))
    throw Refused("too_many_subscribers");
  save({asked_line(smf_id, supi, now)});
  asked.names.insert(supi);
  asked.order.emplace_back(supi, now);
}

}  // namespace sba
