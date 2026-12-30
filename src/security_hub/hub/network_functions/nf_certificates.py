#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Certificates and signed proofs of network functions (clearance extra).

The certificate says who a function is: its instance id, its type, and its network. TLS proves
it for the direct neighbor. Behind a proxy the producer sees only the proxy, so the consumer
signs a short proof with the same key and sends its certificate along. ``ProofVerifier``
checks such a proof as strictly as TLS checks a connection: issuer, time, purpose, and
revocation.
"""

from __future__ import annotations

import base64
import re
import time
from collections.abc import Callable, Collection
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from security_hub.clearance.certificates import LabCertificateAuthority

from . import jws
from .sba import NfIdentity, SbaError, sign_proof

# RFC 9310: the types of a network function, as a sequence of IA5String
NF_TYPES = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.34")
_URN = "urn:uuid:"
_DOMAIN = re.compile(
    r"[a-z0-9-]+\.[a-z0-9-]+\.5gc\.mnc([0-9]{3})\.mcc([0-9]{3})\.3gppnetwork\.org"
)


def issue_nf_certificate(
    authority: LabCertificateAuthority,
    identity: NfIdentity,
    public_key_pem: bytes,
    lifetime: timedelta = timedelta(hours=1),
    *,
    local: bool = True,
) -> bytes:
    """Return a certificate in the form of TS 33.310 clause 6.1.3c.

    It holds the instance id as a URN, the type as RFC 9310 says, and a host name that
    states the network. ``local`` adds this computer's name, for the lab.
    """
    country, network = identity.plmn.split("-")
    if len(network) == 3 and network[0] == "0":
        raise ValueError("write a network code that starts with 0 with two digits")
    names: list[x509.GeneralName] = [
        x509.UniformResourceIdentifier(_URN + identity.instance_id),
        x509.DNSName(
            f"nf-{identity.instance_id[:8]}.{identity.nf_type.lower().replace('_', '-')}.5gc."
            f"mnc{network:0>3}.mcc{country}.3gppnetwork.org"
        ),
    ]
    if local:
        names.append(x509.DNSName("localhost"))
    return authority.issue_function(
        identity.instance_id, identity.nf_type, public_key_pem, names,
        [x509.UnrecognizedExtension(NF_TYPES, _encode_types([identity.nf_type]))], lifetime,
    )


def read_nf_identity(certificate: x509.Certificate) -> NfIdentity:
    """Return what a certificate says. The caller has to verify the certificate first.

    A network code of three digits that starts with 0 is read as one of two digits,
    because the host name does not tell them apart.
    """
    try:
        names = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        types: Any = certificate.extensions.get_extension_for_oid(NF_TYPES).value
        found = _decode_types(types.value)
    except (x509.DuplicateExtension, x509.ExtensionNotFound, ValueError):
        raise SbaError("certificate_not_for_a_function") from None
    ids = [
        uri.removeprefix(_URN)
        for uri in names.get_values_for_type(x509.UniformResourceIdentifier)
        if uri.startswith(_URN)
    ]
    networks = {
        f"{match[2]}-{match[1].removeprefix('0')}"
        for name in names.get_values_for_type(x509.DNSName)
        if (match := _DOMAIN.fullmatch(name))
    }
    # More than one value would leave open which function is asking
    if len(ids) != 1 or len(networks) != 1 or len(found) != 1:
        raise SbaError("certificate_not_for_a_function")
    try:
        return NfIdentity(ids[0], found[0], networks.pop())
    except ValueError:
        raise SbaError("certificate_not_for_a_function") from None


def peer_identity(der: bytes | None) -> NfIdentity:
    """Return the identity in a certificate that TLS has already verified."""
    if not der:
        raise SbaError("certificate_missing")
    return read_nf_identity(x509.load_der_x509_certificate(der))


def sign_with_certificate(
    key: jws.Es256Key,
    certificate_pem: bytes,
    consumer: NfIdentity,
    audience: Collection[str],
    *,
    lifetime_s: int = 5,
    clock: Callable[[], float] = time.time,
) -> str:
    """Return a proof that carries its certificate, so the receiver needs only the authority."""
    der = x509.load_pem_x509_certificate(certificate_pem).public_bytes(
        serialization.Encoding.DER
    )
    return sign_proof(
        key, consumer, audience, lifetime_s=lifetime_s, clock=clock,
        x5c=[base64.b64encode(der).decode()],
    )


class ProofVerifier:
    """Check the certificate in a proof, then the signature with that certificate's key.

    ``revoked`` returns the authority's newest revocation list as PEM. Once that list has
    expired, every proof is refused, as TLS does with the same list.
    """

    def __init__(
        self, authority_pem: bytes, revoked: Callable[[], bytes] | None = None
    ) -> None:
        self._authority = x509.load_pem_x509_certificate(authority_pem)
        self._revoked = revoked

    def __call__(self, proof: str) -> tuple[NfIdentity, dict[str, Any]]:
        """Return who signed the proof, and its claims."""
        try:
            head, claims = jws.read(proof)
            chain = head.get("x5c")
            # Only certificates directly below the authority are accepted. An address of
            # a certificate (x5u) is refused: fetching it would let a caller choose
            # where this function connects to.
            if head.get("alg") != "ES256" or not isinstance(chain, list) or len(chain) != 1:
                raise SbaError("proof_without_certificate")
            certificate = x509.load_der_x509_certificate(
                base64.b64decode(chain[0], validate=True)
            )
            self._check(certificate)
            jws.check(proof, jws.Es256PublicKey(certificate.public_key(), "x5c"))
        except SbaError:
            raise
        except (
            InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError,
            x509.DuplicateExtension, x509.ExtensionNotFound,
        ):
            raise SbaError("proof_not_authentic") from None
        return read_nf_identity(certificate), claims

    def _check(self, certificate: x509.Certificate) -> None:
        """Check the issuer, the time, the purpose, and the revocation."""
        # The signature of the authority comes first: before that, no field can be trusted
        certificate.verify_directly_issued_by(self._authority)
        now = datetime.now(timezone.utc)
        for item in (certificate, self._authority):
            if not item.not_valid_before_utc <= now < item.not_valid_after_utc:
                raise SbaError("proof_certificate_expired")
        if any(
            item.critical and isinstance(item.value, x509.UnrecognizedExtension)
            for item in certificate.extensions
        ):  # RFC 5280 clause 4.2: what is critical must not be ignored
            raise SbaError("proof_not_authentic")
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        if not usage.digital_signature or usage.key_cert_sign:
            raise SbaError("proof_certificate_not_for_signing")
        if self._revoked is None:
            return
        revoked = x509.load_pem_x509_crl(self._revoked())
        key: Any = self._authority.public_key()
        if not revoked.is_signature_valid(key) or revoked.issuer != self._authority.subject:
            raise SbaError("proof_revocation_list_not_valid")
        if revoked.next_update_utc is None or now >= revoked.next_update_utc:
            raise SbaError("proof_revocation_list_not_valid")
        if revoked.get_revoked_certificate_by_serial_number(certificate.serial_number):
            raise SbaError("proof_certificate_revoked")


def _encode_types(types: Collection[str]) -> bytes:
    """Return NF types as ASN.1: a sequence of short strings."""
    items = b""
    for name in types:
        text = name.encode("ascii")
        if not 1 <= len(text) <= 32:
            raise ValueError("an NF type has 1 to 32 characters")
        items += bytes([0x16, len(text)]) + text
    if not 0 < len(items) < 128:
        raise ValueError("expected a few NF types")
    return bytes([0x30, len(items)]) + items


def _decode_types(value: bytes) -> list[str]:
    """Read the sequence that ``_encode_types`` writes, and nothing else."""
    if len(value) < 2 or value[0] != 0x30 or value[1] != len(value) - 2 or value[1] > 127:
        raise ValueError("not a sequence")
    result, rest = [], value[2:]
    while rest:
        if len(rest) < 3 or rest[0] != 0x16 or not 1 <= rest[1] <= min(32, len(rest) - 2):
            raise ValueError("not an NF type")
        result.append(rest[2 : 2 + rest[1]].decode("ascii"))
        rest = rest[2 + rest[1]:]
    return result
