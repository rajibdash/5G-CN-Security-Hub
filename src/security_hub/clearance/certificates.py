#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab certificate authority for devices and Hub clients.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from security_hub.checks import require_name

DEVICE_ROLE = "device"
_CLOCK_SKEW = timedelta(seconds=5)


def new_key() -> tuple[bytes, bytes]:
    """Return a P-256 private key and its public key, both as PEM."""
    key = ec.generate_private_key(ec.SECP256R1())
    return (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
        key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ),
    )


class LabCertificateAuthority:
    """Issue short-lived certificates that state one name and one role.

    The key exists only in memory. An operator would use its own authority, and
    check that the requested key is held in the device's secure hardware (Q3).
    """

    def __init__(self, name: str = "Security Hub lab authority") -> None:
        self._key = ec.generate_private_key(ec.SECP256R1())
        self._subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        now = datetime.now(timezone.utc)
        self._certificate = (
            _builder(self._subject, self._subject, self._key.public_key(), self._key)
            .not_valid_before(now - _CLOCK_SKEW)
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_usage(signs_certificates=True), critical=True)
            .sign(self._key, hashes.SHA256())
        )
        self.certificate_pem = self._certificate.public_bytes(serialization.Encoding.PEM)

    def issue(
        self,
        name: str,
        role: str,
        public_key_pem: bytes,
        lifetime: timedelta = timedelta(hours=1),
        *,
        server: bool = False,
    ) -> bytes:
        """Issue a certificate for a client, or for a server on this computer.

        It never outlasts the authority's own certificate.
        """
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, require_name(name, "name")),
                x509.NameAttribute(
                    NameOID.ORGANIZATIONAL_UNIT_NAME, require_name(role, "role")
                ),
            ]
        )
        public_key = serialization.load_pem_public_key(public_key_pem)
        now = datetime.now(timezone.utc)
        usage = (
            ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
        )
        builder = (
            _builder(subject, self._subject, public_key, self._key)
            .not_valid_before(now - _CLOCK_SKEW)
            .not_valid_after(min(now + lifetime, self._certificate.not_valid_after_utc))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_usage(signs_certificates=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        )
        if server:
            names = [
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]
            builder = builder.add_extension(
                x509.SubjectAlternativeName(names), critical=False
            )
        return builder.sign(self._key, hashes.SHA256()).public_bytes(
            serialization.Encoding.PEM
        )


def read_device_certificate(
    certificate_pem: bytes, authority_pem: bytes
) -> tuple[str, bytes, datetime]:
    """Return the device id, public key, and expiry of a valid device certificate."""
    certificate = x509.load_pem_x509_certificate(certificate_pem)
    authority = x509.load_pem_x509_certificate(authority_pem)
    try:
        certificate.verify_directly_issued_by(authority)
    except (InvalidSignature, TypeError, ValueError):
        raise ValueError("the certificate has another issuer") from None
    now = datetime.now(timezone.utc)
    for item in (certificate, authority):
        if not item.not_valid_before_utc <= now < item.not_valid_after_utc:
            raise ValueError("the certificate is not valid at this time")
    names = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    roles = certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
    if len(names) != 1 or [role.value for role in roles] != [DEVICE_ROLE]:
        raise ValueError("the certificate is not for a device")
    public_key = certificate.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return str(names[0].value), public_key, certificate.not_valid_after_utc


def _builder(subject, issuer, public_key, issuer_key) -> x509.CertificateBuilder:
    """Fill in the fields that every certificate has."""
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )


def _usage(*, signs_certificates: bool) -> x509.KeyUsage:
    """Allow a key either to sign certificates or to prove an identity, not both."""
    return x509.KeyUsage(
        digital_signature=not signs_certificates,
        key_cert_sign=signs_certificates,
        crl_sign=signs_certificates,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )
