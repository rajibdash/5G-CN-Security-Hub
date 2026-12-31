// Author: Rajib Dash
// Description: Signed web tokens, certificates of network functions, and signed proofs.
#include "sba/crypto.hpp"

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <cstdio>
#include <set>
#include <sstream>
#include <vector>

namespace sba {
namespace {

constexpr std::size_t kMaximumLength = 16'384;
constexpr const char* kNfTypes = "1.3.6.1.5.5.7.1.34";  // RFC 9310
constexpr std::string_view kUrn = "urn:uuid:";

using Bio = std::unique_ptr<BIO, Deleter<BIO_free_all>>;
using Names = std::unique_ptr<GENERAL_NAMES, Deleter<GENERAL_NAMES_free>>;
using Object = std::unique_ptr<ASN1_OBJECT, Deleter<ASN1_OBJECT_free>>;
using Signature = std::unique_ptr<ECDSA_SIG, Deleter<ECDSA_SIG_free>>;
using Context = std::unique_ptr<EVP_MD_CTX, Deleter<EVP_MD_CTX_free>>;

Bio open_text(const std::string& text) {
  Bio bio(BIO_new_mem_buf(text.data(), static_cast<int>(text.size())));
  if (!bio) throw std::bad_alloc();
  return bio;
}

const unsigned char* bytes(const std::string& text) {
  return reinterpret_cast<const unsigned char*>(text.data());
}

std::string text_of(const ASN1_STRING* data) {
#if OPENSSL_VERSION_NUMBER >= 0x40100000L  // Later versions warn about the older function
  const std::size_t size = ASN1_STRING_get_length(data);
#else
  const auto size = static_cast<std::size_t>(ASN1_STRING_length(data));
#endif
  return {reinterpret_cast<const char*>(ASN1_STRING_get0_data(data)), size};
}

// Return -1 if a moment is over, 1 if it is still to come, and 0 if it cannot be read.
int compare_with_now(const ASN1_TIME* moment) {
  // RFC 5280 allows one form for each type: with seconds, and in UTC
  const std::string text = text_of(moment);
  if (text.size() != (ASN1_STRING_type(moment) == V_ASN1_UTCTIME ? 13u : 15u) ||
      text.back() != 'Z')
    return 0;
  int days = 0;
  int seconds = 0;
  if (ASN1_TIME_diff(&days, &seconds, nullptr, moment) != 1) return 0;
  return days > 0 || seconds > 0 ? 1 : -1;
}

Json read_object(std::string_view part) {
  Json value = parse_json(decode_base64url(part));
  if (!value.is_object()) throw BadInput("not a JSON object");
  return value;
}

bool all(std::string_view text, std::string_view allowed) {
  return !text.empty() && text.find_first_not_of(allowed) == std::string_view::npos;
}

// Return the network in a host name such as nf-1.amf.5gc.mnc001.mcc001.3gppnetwork.org.
std::string read_network(const std::string& name) {
  constexpr std::string_view digits = "0123456789";
  constexpr std::string_view letters = "abcdefghijklmnopqrstuvwxyz0123456789-";
  std::vector<std::string> parts;
  std::istringstream stream(name);
  for (std::string part; std::getline(stream, part, '.');) parts.push_back(part);
  if (name.ends_with('.') || parts.size() != 7 || !all(parts[0], letters) ||
      !all(parts[1], letters) || parts[2] != "5gc" || !parts[3].starts_with("mnc") ||
      !parts[4].starts_with("mcc") || parts[5] != "3gppnetwork" || parts[6] != "org")
    return "";
  std::string network = parts[3].substr(3);
  const std::string country = parts[4].substr(3);
  if (network.size() != 3 || country.size() != 3 || !all(network, digits) ||
      !all(country, digits))
    return "";
  // The host name does not tell 01 from 001
  if (network.front() == '0') network.erase(0, 1);
  return country + "-" + network;
}

// Read a sequence with exactly one short string, and nothing else.
std::string read_type(X509* certificate) {
  const Object wanted(OBJ_txt2obj(kNfTypes, 1));
  const int place = X509_get_ext_by_OBJ(certificate, wanted.get(), -1);
  if (place < 0 || X509_get_ext_by_OBJ(certificate, wanted.get(), place) >= 0)
    throw Refused("certificate_not_for_a_function");
  const ASN1_OCTET_STRING* data =
      X509_EXTENSION_get_data(X509_get_ext(certificate, place));
  const std::string value = text_of(data);
  if (value.size() < 5 || value.size() > 36 || value[0] != 0x30 ||
      static_cast<std::size_t>(value[1]) != value.size() - 2 || value[2] != 0x16 ||
      static_cast<std::size_t>(value[3]) != value.size() - 4)
    throw Refused("certificate_not_for_a_function");
  const std::string type = value.substr(4);
  if (!std::all_of(type.begin(), type.end(), [](char c) { return c > ' ' && c < 0x7f; }))
    throw Refused("certificate_not_for_a_function");
  return type;
}

// Clears errors that OpenSSL would otherwise report for a later, unrelated call.
struct ClearErrors {
  ClearErrors() = default;
  ClearErrors(const ClearErrors&) = delete;
  ClearErrors& operator=(const ClearErrors&) = delete;
  ~ClearErrors() { ERR_clear_error(); }
};

}  // namespace

Token read_token(std::string_view text) {
  if (text.size() > kMaximumLength || std::count(text.begin(), text.end(), '.') != 2)
    throw BadInput("not a signed token");
  const auto first = text.find('.');
  const auto second = text.find('.', first + 1);
  Token token{read_object(text.substr(0, first)),
              read_object(text.substr(first + 1, second - first - 1)),
              std::string(text.substr(0, second)), std::string(text.substr(second + 1))};
  // An embedded key would let the sender choose what the signature is checked with, and
  // an unknown critical parameter must not be ignored (RFC 7515 clause 4.1.11)
  if (token.header.contains("jwk") || token.header.contains("crit"))
    throw BadInput("the header has a parameter that is not allowed");
  return token;
}

bool is_signed_by(const Token& token, EVP_PKEY* key) {
  const ClearErrors clear;
  if (token.header.value("alg", Json()) != "ES256") return false;
  std::string raw;
  try {
    raw = decode_base64url(token.signature);
  } catch (const BadInput&) {
    return false;
  }
  if (raw.size() != 64) return false;  // Both numbers side by side, not in ASN.1
  Signature signature(ECDSA_SIG_new());
  BIGNUM* r = BN_bin2bn(bytes(raw), 32, nullptr);
  BIGNUM* s = BN_bin2bn(bytes(raw) + 32, 32, nullptr);
  if (!signature || !r || !s || !ECDSA_SIG_set0(signature.get(), r, s)) {
    BN_free(r);
    BN_free(s);
    throw std::bad_alloc();
  }
  unsigned char* der = nullptr;
  const int length = i2d_ECDSA_SIG(signature.get(), &der);
  if (length <= 0) return false;
  const Context context(EVP_MD_CTX_new());
  const bool good =
      context &&
      EVP_DigestVerifyInit(context.get(), nullptr, EVP_sha256(), nullptr, key) == 1 &&
      EVP_DigestVerify(context.get(), der, static_cast<std::size_t>(length),
                       bytes(token.message), token.message.size()) == 1;
  OPENSSL_free(der);
  return good;
}

std::string sign_token(const Json& claims, EVP_PKEY* key, const std::string& kid) {
  const ClearErrors clear;
  const Json header = {{"alg", "ES256"}, {"typ", "JWT"}, {"kid", kid}};
  const std::string message =
      encode_base64url(header.dump()) + "." + encode_base64url(claims.dump());
  const Context context(EVP_MD_CTX_new());
  std::size_t length = 0;
  if (!context ||
      EVP_DigestSignInit(context.get(), nullptr, EVP_sha256(), nullptr, key) != 1 ||
      EVP_DigestSign(context.get(), nullptr, &length, bytes(message), message.size()) != 1)
    throw std::runtime_error("cannot sign a token");
  std::vector<unsigned char> der(length);
  if (EVP_DigestSign(context.get(), der.data(), &length, bytes(message), message.size()) != 1)
    throw std::runtime_error("cannot sign a token");
  // A token has both numbers side by side with 32 bytes each, not in ASN.1
  const unsigned char* place = der.data();
  const Signature signature(d2i_ECDSA_SIG(nullptr, &place, static_cast<long>(length)));
  std::string raw(64, '\0');
  auto* output = reinterpret_cast<unsigned char*>(raw.data());
  if (!signature || BN_bn2binpad(ECDSA_SIG_get0_r(signature.get()), output, 32) != 32 ||
      BN_bn2binpad(ECDSA_SIG_get0_s(signature.get()), output + 32, 32) != 32)
    throw std::runtime_error("cannot sign a token");
  return message + "." + encode_base64url(raw);
}

bool is_p256(EVP_PKEY* key) {
  char name[32] = {};
  std::size_t length = 0;
  return key && EVP_PKEY_get_base_id(key) == EVP_PKEY_EC &&
         EVP_PKEY_get_group_name(key, name, sizeof name, &length) == 1 &&
         std::string_view(name) == "prime256v1";
}

std::string read_file(const std::string& path) {
  // Not a C++ stream: it would hide a read error and make a damaged file look empty
  const std::unique_ptr<std::FILE, Deleter<std::fclose>> file(std::fopen(path.c_str(), "rb"));
  if (!file) throw std::runtime_error("cannot read " + path);
  std::string text;
  char part[4'096];
  while (const std::size_t count = std::fread(part, 1, sizeof part, file.get()))
    text.append(part, count);
  if (std::ferror(file.get())) throw std::runtime_error("cannot read " + path);
  return text;
}

PublicKey load_public_key(const std::string& path) {
  const std::string text = read_file(path);
  PublicKey key(PEM_read_bio_PUBKEY(open_text(text).get(), nullptr, nullptr, nullptr));
  if (!is_p256(key.get())) throw std::runtime_error(path + ": ES256 needs a P-256 key");
  return key;
}

PrivateKey load_private_key(const std::string& path) {
  const ClearErrors clear;
  const std::string text = read_file(path);
  // An empty password, so that OpenSSL never waits for somebody to type one
  char none[] = "";
  PrivateKey key(PEM_read_bio_PrivateKey(open_text(text).get(), nullptr, nullptr, none));
  if (!is_p256(key.get())) throw std::runtime_error(path + ": ES256 needs a P-256 key");
  return key;
}

Certificate load_certificate(const std::string& path) {
  const std::string text = read_file(path);
  Certificate result(PEM_read_bio_X509(open_text(text).get(), nullptr, nullptr, nullptr));
  if (!result) throw std::runtime_error(path + ": holds no certificate");
  return result;
}

Identity read_identity(X509* certificate) {
  const ClearErrors clear;
  // OpenSSL returns nothing if the extension is missing, repeated, or malformed
  const Names names(static_cast<GENERAL_NAMES*>(
      X509_get_ext_d2i(certificate, NID_subject_alt_name, nullptr, nullptr)));
  std::vector<std::string> ids;
  std::set<std::string> networks;
  for (int i = 0; names && i < sk_GENERAL_NAME_num(names.get()); ++i) {
    const GENERAL_NAME* name = sk_GENERAL_NAME_value(names.get(), i);
    if (name->type != GEN_URI && name->type != GEN_DNS) continue;
    const ASN1_IA5STRING* data = name->type == GEN_URI ? name->d.uniformResourceIdentifier
                                                       : name->d.dNSName;
    const std::string text = text_of(data);
    if (name->type == GEN_URI && text.starts_with(kUrn)) ids.push_back(text.substr(kUrn.size()));
    if (name->type == GEN_DNS)
      if (std::string network = read_network(text); !network.empty()) networks.insert(network);
  }
  // More than one value would leave open which function is asking
  if (ids.size() != 1 || networks.size() != 1 || !is_uuid4(ids.front()))
    throw Refused("certificate_not_for_a_function");
  return {ids.front(), read_type(certificate), *networks.begin()};
}

ProofVerifier::ProofVerifier(const std::string& authority_path, std::string revoked_path)
    : authority_(load_certificate(authority_path)), revoked_path_(std::move(revoked_path)) {
  const ClearErrors clear;
  // OpenSSL reads some parts of a certificate only when they are needed first, and stores them
  // in it. All threads share this one, so that has to happen before they start
  if (X509_check_purpose(authority_.get(), -1, 0) != 1)
    throw std::runtime_error("cannot read the extensions of the authority");
  X509_check_issued(authority_.get(), authority_.get());
  reload();
}

void ProofVerifier::reload() {
  const ClearErrors clear;
  if (revoked_path_.empty()) return;
  List fresh;
  try {
    const std::string text = read_file(revoked_path_);
    RevocationList list(
        PEM_read_bio_X509_CRL(open_text(text).get(), nullptr, nullptr, nullptr));
    if (list && X509_CRL_verify(list.get(), X509_get0_pubkey(authority_.get())) == 1 &&
        X509_NAME_cmp(X509_CRL_get_issuer(list.get()),
                      X509_get_subject_name(authority_.get())) == 0) {
      // The first search sorts the list. No other thread may see it before that
      X509_REVOKED* entry = nullptr;
      X509_CRL_get0_by_cert(list.get(), &entry, authority_.get());
      fresh = std::move(list);
    }
  } catch (const std::runtime_error&) {
    // Without a list, every proof is refused until a valid one is there
  }
  const std::lock_guard lock(mutex_);
  revoked_ = std::move(fresh);
}

ProofVerifier::List ProofVerifier::revoked() const {
  const std::lock_guard lock(mutex_);
  return revoked_;
}

bool ProofVerifier::is_revoked(X509* certificate) const {
  X509_REVOKED* entry = nullptr;
  const List list = revoked();
  return list && X509_CRL_get0_by_cert(list.get(), &entry, certificate) != 0;
}

std::pair<Identity, Json> ProofVerifier::verify(std::string_view proof) const {
  const ClearErrors clear;
  Token token;
  Certificate certificate;
  try {
    token = read_token(proof);
    const Json chain = token.header.value("x5c", Json());
    // Only certificates directly below the authority are accepted. An address of a
    // certificate (x5u) is refused: fetching it would let a caller choose where this
    // program connects to.
    if (token.header.value("alg", Json()) != "ES256" || !chain.is_array() || chain.size() != 1)
      throw Refused("proof_without_certificate");
    if (!chain[0].is_string()) throw Refused("proof_not_authentic");
    const std::string der = decode_base64(chain[0].get<std::string>());
    const unsigned char* place = bytes(der);
    certificate.reset(d2i_X509(nullptr, &place, static_cast<long>(der.size())));
    if (!certificate || place != bytes(der) + der.size()) throw Refused("proof_not_authentic");
  } catch (const BadInput&) {
    throw Refused("proof_not_authentic");
  }
  check(certificate.get());
  EVP_PKEY* key = X509_get0_pubkey(certificate.get());
  if (!is_p256(key) || !is_signed_by(token, key)) throw Refused("proof_not_authentic");
  return {read_identity(certificate.get()), std::move(token.claims)};
}

void ProofVerifier::check(X509* certificate) const {
  if (X509_check_issued(authority_.get(), certificate) != X509_V_OK ||
      X509_verify(certificate, X509_get0_pubkey(authority_.get())) != 1)
    throw Refused("proof_not_authentic");
  for (const X509* item : {static_cast<const X509*>(certificate),
                           static_cast<const X509*>(authority_.get())})
    // Zero means that the time cannot be read
    if (compare_with_now(X509_get0_notBefore(item)) >= 0 ||
        compare_with_now(X509_get0_notAfter(item)) <= 0)
      throw Refused("proof_certificate_expired");
  const uint32_t flags = X509_get_extension_flags(certificate);
  if (!(flags & EXFLAG_KUSAGE) || flags & (EXFLAG_INVALID | EXFLAG_CRITICAL))
    throw Refused("proof_not_authentic");
  const uint32_t usage = X509_get_key_usage(certificate);
  if (!(usage & KU_DIGITAL_SIGNATURE) || usage & KU_KEY_CERT_SIGN)
    throw Refused("proof_certificate_not_for_signing");
  if (revoked_path_.empty()) return;
  const List list = revoked();
  const ASN1_TIME* next = list ? X509_CRL_get0_nextUpdate(list.get()) : nullptr;
  if (!next || compare_with_now(next) <= 0)
    throw Refused("proof_revocation_list_not_valid");
  if (is_revoked(certificate)) throw Refused("proof_certificate_revoked");
}

}  // namespace sba
