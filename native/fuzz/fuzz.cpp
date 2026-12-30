// Author: Rajib Dash
// Description: Give random input to every function that reads text from outside.
#include <openssl/pem.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>

#include "sba/checks.hpp"

namespace {

using namespace sba;

constexpr const char* kId = "00000006-0000-4000-8000-000000000000";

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
    policy.nrf_keys.emplace("nrf-key", std::move(key));
    policy.slices = {"1"};
    policy.services = {{"nudm-sdm", {"AMF"}}};
    policy.proxies = {kId};
    producer = std::make_unique<ProducerCheck>(std::move(policy), *proofs);
  }
  std::unique_ptr<ProofVerifier> proofs;
  std::unique_ptr<ProducerCheck> producer;
};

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
  switch (data[0] % 6) {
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
    default:
      attempt([&] {
        lab.producer->check({{kId, "AMF", "001-01"}, text, "nudm-sdm", "1", text}, 1'000);
        std::abort();
      });
  }
  return 0;
}
