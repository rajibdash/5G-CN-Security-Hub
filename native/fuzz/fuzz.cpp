// Author: Rajib Dash
// Description: Give random input to every function that reads text from outside.
#include <openssl/pem.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>

#include "sba/gate.hpp"
#include "sba/services.hpp"

namespace {

using namespace sba;

constexpr const char* kId = "00000006-0000-4000-8000-000000000000";
constexpr const char* kAmf = "00000003-0000-4000-8000-000000000000";

// A policy with a key that nobody has, so that no input can be allowed.
struct Lab {
  Lab() {
    char name[] = "/tmp/sba-fuzz-XXXXXX";
    const int file = mkstemp(name);
    std::FILE* stream = file < 0 ? nullptr : fdopen(file, "w");
    PublicKey key(EVP_EC_gen("P-256"));
    const Certificate own(X509_new());
    X509_gmtime_adj(X509_getm_notBefore(own.get()), -60);
    X509_gmtime_adj(X509_getm_notAfter(own.get()), 86'400);
    X509_set_pubkey(own.get(), key.get());
    X509_sign(own.get(), key.get(), EVP_sha256());
    if (!stream || !PEM_write_X509(stream, own.get())) std::abort();
    std::fclose(stream);
    proofs = std::make_unique<ProofVerifier>(name, "");
    unlink(name);
    ProducerPolicy policy;
    policy.self = {kId, "UDM", "001-01"};
    policy.nrf_id = kId;
    PublicKey own_key(EVP_PKEY_dup(key.get()));
    policy.nrf_keys.emplace("nrf-key", std::move(key));
    policy.slices = {"1"};
    policy.services = {{"nudm-sdm", {"AMF"}}, {"nudm-uecm", {"AMF"}}, {"nudm-ueau", {"AUSF"}}};
    policy.proxies = {kId};
    producer = std::make_unique<ProducerCheck>(std::move(policy), *proofs);

    char folder[] = "/tmp/sba-fuzz-log-XXXXXX";
    if (!mkdtemp(folder)) std::abort();
    const std::string path = std::string(folder) + "/log";
    log = std::make_unique<AuditLog>(path, std::string(32, 'k'));
    udm = std::make_unique<UdmService>(*producer, subscribers, *log, UdmService::Contents());
    NrfPolicy rules;
    rules.self = {kId, "NRF", "001-01"};
    rules.key = std::move(own_key);
    rules.kid = "nrf-key";
    rules.profiles = {{{kAmf, "AMF", "001-01"}, {"1"}, {}}};
    nrf_check = std::make_unique<NrfCheck>(std::move(rules), *proofs);
    nrf = std::make_unique<NrfService>(*nrf_check, *log, kId, nullptr);

    // One agent whose key nobody has. Its host is cleared, so only the seals protect it
    const KeyRing keys = {{"", SealKey::shared(std::string(32, 'g'))}};
    grants = std::make_unique<Grants>("lab", keys, 300);
    guardrails = std::make_unique<Guardrails>([](const auto&, const auto&) {}, 30, 5, "");
    GatePolicy policy_of_gate;
    policy_of_gate.translators = {kAmf};
    policy_of_gate.operators = {"operator"};
    policy_of_gate.issuer = "lab";
    policy_of_gate.capabilities = {"rate.raise", "ps_domain.connect"};
    policy_of_gate.rules = {{"rate.raise", ActionRule{{HostKind::device}}}};
    gate = std::make_unique<AiGate>(policy_of_gate, devices, *grants, *guardrails, *log, mutex, 0);
    gateway = std::make_unique<PsGateway>("lab", policy_of_gate.capabilities,
                                          Ranges{{"internet", {"192.0.2.0/24"}}}, devices, *grants,
                                          *guardrails, *log, mutex);
    const Json agents = {{"phone/a", {{"kind", "device"}, {"key", {{"secret", std::string(32, 'a')}}}}}};
    DeviceStates::Snapshot state;
    state.number = {1, 1};
    state.lease_s = 60;
    state.cleared = {{"phone", "clearance"}};
    gate->update(state, read_agents(agents, true), 1'000);
  }
  std::unique_ptr<ProofVerifier> proofs;
  std::unique_ptr<ProducerCheck> producer;
  SubscriberRegister subscribers{{}};
  std::unique_ptr<AuditLog> log;
  std::unique_ptr<UdmService> udm;
  std::unique_ptr<NrfCheck> nrf_check;
  std::unique_ptr<NrfService> nrf;
  std::mutex mutex;
  DeviceStates devices;
  std::unique_ptr<Grants> grants;
  std::unique_ptr<Guardrails> guardrails;
  std::unique_ptr<AiGate> gate;
  std::unique_ptr<PsGateway> gateway;
};

// Take the next line of the input, so that one input can fill every part of a request.
std::string next_line(std::string& text) {
  const auto end = text.find('\n');
  std::string line = text.substr(0, end);
  text.erase(0, end == std::string::npos ? end : end + 1);
  return line;
}

// Run something that may refuse its input, but must not fail in another way.
template <class Action>
void attempt(Action action) {
  try {
    action();
  } catch (const BadInput&) {
  } catch (const Refused&) {
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, std::size_t size) {
  static Lab lab;
  if (size == 0) return 0;
  const std::string text(reinterpret_cast<const char*>(data) + 1, size - 1);
  switch (data[0] % 12) {
    case 0:
      attempt([&] { parse_json(text); });
      break;
    case 1:
      attempt([&] { parse_query(text); });
      break;
    case 2:
      attempt([&] { slice_claim(read_slice(text)); });
      break;
    case 3: {
      const unsigned char* place = data + 1;
      const Certificate certificate(d2i_X509(nullptr, &place, static_cast<long>(size - 1)));
      if (certificate) attempt([&] { read_identity(certificate.get()); });
      break;
    }
    case 4:
      attempt([&] {
        lab.proofs->verify(text);
        std::abort();  // Nobody can sign with the lab's key
      });
      break;
    case 5:
      attempt([&] { read_time(text); });
      attempt([&] { read_plmn(parse_json(text)); });
      break;
    case 6:
    case 7: {
      std::string rest = text;
      Request request{next_line(rest), next_line(rest)};
      request.headers["content-type"] = next_line(rest);
      if (std::string token = next_line(rest); !token.empty())
        request.headers["authorization"] = token;
      request.body = rest;
      const Identity caller{kAmf, "AMF", "001-01"};
      if (data[0] % 12 == 6) {
        // Nobody has a token, so nothing but a refusal may come back
        if (lab.udm->handle(caller, request, 1'000).status < 400) std::abort();
      } else if (lab.nrf->handle(caller, request, 1'000).body.find("access_token") !=
                 std::string::npos) {
        std::abort();  // The operator allows this function no service
      }
      break;
    }
    case 8: {
      // The body comes in plain form, so that the fuzzer finds its members
      std::string rest = text, seal = next_line(rest), hex;
      for (const char c : rest) {
        const auto byte = static_cast<unsigned char>(c);
        hex += "0123456789abcdef"[byte >> 4];
        hex += "0123456789abcdef"[byte & 15];
      }
      for (const std::string& grant : {hex + "." + seal, text}) {
        if (lab.gate->submit(kAmf, grant, grant, 1'000).outcome != GateOutcome::deny) std::abort();
        attempt([&] {
          if (lab.gateway->connect("phone", "a", grant, "internet", 1'000) == "policy_allow")
            std::abort();
        });
      }
      break;
    }
    case 9:
      attempt([&] {
        const Json value = parse_json(text);
        output_problem(value);
        DeviceStates::read(value);
      });
      attempt([&] { read_agents(parse_json(text), false); });
      break;
    case 10: {
      std::string rest = text;
      const std::string subject = next_line(rest);
      const SealKey anybody = SealKey::shared(std::string(32, 'a'));
      if (anybody.check(subject, rest, next_line(rest))) std::abort();
      break;
    }
    default:
      attempt([&] {
        lab.producer->check({{kId, "AMF", "001-01"}, text, "nudm-sdm", "1", text}, 1'000);
        std::abort();
      });
  }
  return 0;
}
