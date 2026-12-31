// Author: Rajib Dash
// Description: Signed web tokens, certificates of network functions, and signed proofs.
#pragma once

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include "sba/text.hpp"

namespace sba {

template <auto Free>
struct Deleter {
  template <class T>
  void operator()(T* value) const { Free(value); }
};
using Certificate = std::unique_ptr<X509, Deleter<X509_free>>;
using RevocationList = std::unique_ptr<X509_CRL, Deleter<X509_CRL_free>>;
using PublicKey = std::unique_ptr<EVP_PKEY, Deleter<EVP_PKEY_free>>;
using PrivateKey = PublicKey;  // OpenSSL has one type for both

// A refused request. The text is the reason, as it appears in the audit log.
struct Refused : std::runtime_error {
  using std::runtime_error::runtime_error;
};

// What a verified certificate says about its holder.
struct Identity {
  std::string id;
  std::string type;
  std::string plmn;
  bool operator==(const Identity&) const = default;
};

// A token that was split and decoded. Its signature is NOT checked yet.
struct Token {
  Json header;
  Json claims;
  std::string message;
  std::string signature;
};

Token read_token(std::string_view text);

// Return whether the key has signed the token with ES256.
bool is_signed_by(const Token& token, EVP_PKEY* key);

// Return a token that the key has signed with ES256.
std::string sign_token(const Json& claims, EVP_PKEY* key, const std::string& kid);

// Return whether a key can be used with ES256.
bool is_p256(EVP_PKEY* key);

PublicKey load_public_key(const std::string& path);
PrivateKey load_private_key(const std::string& path);
Certificate load_certificate(const std::string& path);
std::string read_file(const std::string& path);

// Return what a certificate says. The caller has to verify the certificate first.
Identity read_identity(X509* certificate);

// Checks the certificate in a proof, then the signature with that certificate's key. Several
// threads may use it, also while one of them reads a new revocation list.
class ProofVerifier {
 public:
  ProofVerifier(const std::string& authority_path, std::string revoked_path);

  // Read the revocation list again. A list that is not valid refuses every proof.
  void reload();

  // Return who signed the proof, and its claims.
  std::pair<Identity, Json> verify(std::string_view proof) const;

  // Return whether the current list names the certificate.
  bool is_revoked(X509* certificate) const;

 private:
  using List = std::shared_ptr<X509_CRL>;

  void check(X509* certificate) const;
  List revoked() const;

  Certificate authority_;
  const std::string revoked_path_;
  mutable std::mutex mutex_;
  List revoked_;  // Never changed, only replaced
};

}  // namespace sba
