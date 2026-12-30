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

}  // namespace

std::string network_name(const std::string& plmn) {
  std::string network = plmn.substr(4);
  network.insert(0, 3 - network.size(), '0');
  return "5G:mnc" + network + ".mcc" + plmn.substr(0, 3) + ".3gppnetwork.org";
}

SubscriberRegister::SubscriberRegister(SubscriberPolicy policy) : policy_(policy) {
  if (policy_.confirmation_s < 1 || policy_.sessions_per_period < 1 || policy_.period_s < 1 ||
      policy_.maximum < 1)
    throw std::runtime_error("each limit for subscribers must be a whole number from 1");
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
  return [this, key, time = event.time_s] { confirmed_[key] = Confirmation{time}; };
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
  return [this, supi, access, claimed, confirmation, is_new] {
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
  return [this, supi, access] { drop(supi, access); };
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
  for (const auto& [supi, access] : gone) drop(supi, access);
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

// End one registration. The next one needs a new authentication.
void SubscriberRegister::drop(const std::string& supi, const std::string& access) {
  const auto place = serving_.find(supi);
  const AmfRegistration gone = place->second.at(access);
  place->second.erase(access);
  if (place->second.empty()) serving_.erase(place);
  const auto found = confirmed_.find({supi, network_name(gone.guami.plmn)});
  if (found != confirmed_.end() && found->second.used_by == gone.amf_id)
    found->second.spent = true;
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
  asked.names.insert(supi);
  asked.order.emplace_back(supi, now);
}

}  // namespace sba
