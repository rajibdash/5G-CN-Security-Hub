#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Measure the size and time of the Hub's algorithms on this computer (clearance extra).
"""

import platform
import ssl
import statistics
import tempfile
import time
from functools import partial
from collections.abc import Callable
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, x25519

from security_hub.clearance.certificates import LabCertificateAuthority, new_key
from security_hub.hub.service import HYBRID_GROUP, tls_context
from security_hub.simulation.ota.nr_aes import nea2, nia2

MESSAGE = bytes(1400)  # About one full data packet


def milliseconds(action: Callable[[], object], rounds: int = 300) -> float:
    """Return the median time of an action."""
    times = []
    for _ in range(rounds):
        start = time.perf_counter()
        action()
        times.append(time.perf_counter() - start)
    return statistics.median(times) * 1000


def signatures() -> None:
    """Compare the signature algorithms."""
    print("\n| Signature | Public key | Signature size | Sign | Verify |")
    print("| --- | --- | --- | --- | --- |")
    p256, edwards = ec.generate_private_key(ec.SECP256R1()), ed25519.Ed25519PrivateKey.generate()
    lattice = mldsa.MLDSA65PrivateKey.generate()
    ecdsa = ec.ECDSA(hashes.SHA256())
    for name, key_size, sign, verify in (
        ("ECDSA P-256", 65, lambda: p256.sign(MESSAGE, ecdsa),
         lambda s: p256.public_key().verify(s, MESSAGE, ecdsa)),
        ("Ed25519", 32, lambda: edwards.sign(MESSAGE),
         lambda s: edwards.public_key().verify(s, MESSAGE)),
        ("ML-DSA-65", len(lattice.public_key().public_bytes_raw()),
         lambda: lattice.sign(MESSAGE), lambda s: lattice.public_key().verify(s, MESSAGE)),
    ):
        signature = sign()
        print(
            f"| {name} | {key_size:,} bytes | {len(signature):,} bytes | "
            f"{milliseconds(sign):.3f} ms | {milliseconds(partial(verify, signature)):.3f} ms |"
        )


def key_exchanges() -> None:
    """Compare the two halves of the hybrid key exchange."""
    print("\n| Key exchange | Device sends | Hub sends | Create key | Hub's step | Device's step |")
    print("| --- | --- | --- | --- | --- | --- |")
    mine, peer = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    agree = milliseconds(lambda: mine.exchange(peer.public_key()))
    create = milliseconds(x25519.X25519PrivateKey.generate)
    print(f"| X25519 | 32 bytes | 32 bytes | {create:.3f} ms | {agree:.3f} ms | {agree:.3f} ms |")
    lattice = mlkem.MLKEM768PrivateKey.generate()
    public = lattice.public_key()
    _, sealed = public.encapsulate()
    print(
        f"| ML-KEM-768 | {len(public.public_bytes_raw()):,} bytes | {len(sealed):,} bytes | "
        f"{milliseconds(mlkem.MLKEM768PrivateKey.generate):.3f} ms | "
        f"{milliseconds(public.encapsulate):.3f} ms | "
        f"{milliseconds(lambda: lattice.decapsulate(sealed)):.3f} ms |"
    )


def handshake(client: ssl.SSLContext, server: ssl.SSLContext) -> tuple[str, int, int]:
    """Complete one TLS handshake in memory; return its group and the bytes each side sent."""
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    sides = (
        client.wrap_bio(to_client, to_server, server_hostname="127.0.0.1"),
        server.wrap_bio(to_server, to_client, server_side=True),
    )
    sent, finished = [0, 0], [False, False]
    while not all(finished):
        for index, output in enumerate((to_server, to_client)):
            before = output.pending
            try:
                if not finished[index]:
                    sides[index].do_handshake()
                    finished[index] = True
            except ssl.SSLWantReadError:
                pass
            sent[index] += output.pending - before
    return getattr(sides[0], "group")(), sent[0], sent[1]


def tls() -> None:
    """Compare complete handshakes with certificates on both sides."""
    if not hasattr(ssl.SSLContext, "set_groups"):
        print("\nTLS handshakes were not measured: they need Python 3.15.")
        return
    print("\n| TLS 1.3 handshake, both sides with a certificate | Device sends | Hub sends | Time |")
    print("| --- | --- | --- | --- |")
    tls_rows(post_quantum=False)
    try:
        tls_rows(post_quantum=True)
    except ValueError as error:
        print(f"\nPost-quantum certificates were not measured: {error}")


def tls_rows(post_quantum: bool) -> None:
    """Print one row for each key exchange, with one kind of certificate."""
    kind = "ML-DSA-65" if post_quantum else "ECDSA P-256"
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory)
        authority = LabCertificateAuthority(post_quantum=post_quantum)
        (folder / "ca.pem").write_bytes(authority.certificate_pem)

        def context(name: str, server: bool) -> ssl.SSLContext:
            private, public = new_key(post_quantum=post_quantum)
            key, certificate = folder / f"{name}.key", folder / f"{name}.pem"
            key.write_bytes(private)
            certificate.write_bytes(authority.issue(name, name, public, server=server))
            return tls_context(certificate, key, folder / "ca.pem", server=server)

        client, server = context("device", False), context("hub", True)
        for wanted in ("X25519", HYBRID_GROUP):
            for side in (client, server):
                getattr(side, "set_groups")(wanted)
            group, device_bytes, hub_bytes = handshake(client, server)
            if group.lower() != wanted.lower():
                raise RuntimeError(f"expected {wanted}, but TLS chose {group}")
            duration = milliseconds(lambda: handshake(client, server), 100)
            print(
                f"| {wanted}, {kind} certificates | {device_bytes:,} bytes | "
                f"{hub_bytes:,} bytes | {duration:.2f} ms |"
            )


def packets() -> None:
    """Measure the 5G radio algorithms on one packet."""
    print(f"\n| 5G algorithm, one packet of {len(MESSAGE):,} bytes | Added bytes | Time |")
    print("| --- | --- | --- |")
    for name, added, function in (("128-NEA2", 0, nea2), ("128-NIA2", 4, nia2)):
        duration = milliseconds(partial(function, bytes(16), 1, 0, 0, MESSAGE), 2000)
        print(f"| {name} | {added} | {duration * 1000:.0f} microseconds |")


def main() -> None:
    """Print every table as Markdown."""
    print(f"Python {platform.python_version()}, {ssl.OPENSSL_VERSION}, {platform.machine()}")
    signatures()
    key_exchanges()
    tls()
    packets()


if __name__ == "__main__":
    main()
