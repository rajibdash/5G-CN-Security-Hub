#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Zero trust between network functions: tokens, a proxy, and an isolation.
"""

import secrets
import tempfile
import uuid
from collections.abc import Callable
from pathlib import Path

from security_hub.hub import (
    AuditLog,
    CallerCheck,
    LabNrf,
    LabProducer,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
    SbaError,
    verify_audit_log,
)
from security_hub.hub.network_functions.jws import HmacKey
from security_hub.hub.network_functions.sba import known_keys, sign_proof

HOME, SERVICE, SLICE = "001-01", "nudm-sdm", "1"
NRF, AMF_1, AMF_2, UDM, SCP = (
    NfIdentity(str(uuid.uuid4()), kind, HOME) for kind in ("NRF", "AMF", "AMF", "UDM", "SCP")
)
NAMES = {AMF_1.instance_id: "AMF 1", AMF_2.instance_id: "AMF 2", UDM.instance_id: "UDM"}


def show(label: str, request: Callable[[], object]) -> None:
    """Print whether a request was allowed, or why not."""
    try:
        request()
        print(f"{label}: allowed")
    except SbaError as error:
        print(f"{label}: refused ({error})")


def pairs(nrf: LabNrf) -> str:
    """Return which function may connect to which."""
    return ", ".join(sorted(f"{NAMES[a]} to {NAMES[b]}" for a, b in nrf.segments())) or "none"


def main() -> None:
    """Send good and bad requests between lab functions and print each decision."""
    # Shared keys keep the demo free of other packages. A real NRF signs with a private
    # key, so that a producer can check tokens but not create them.
    nrf_key, amf_key = (HmacKey(secrets.token_bytes(32), kid) for kid in ("nrf", "amf-1"))
    audit_key = secrets.token_bytes(32)
    proofs = known_keys({"amf-1": (AMF_1, amf_key)})
    slices = frozenset({SLICE})
    udm_profile = NfProfile(UDM, slices, {SERVICE: frozenset({"AMF"})})
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "audit.jsonl"
        audit = AuditLog(path, audit_key)
        nrf = LabNrf(
            NRF, nrf_key, audit,
            [NfProfile(AMF_1, slices), NfProfile(AMF_2, slices), NfProfile(SCP, slices),
             udm_profile],
            callers=CallerCheck("NRF", proxies={SCP.instance_id}, verify_proof=proofs),
        )
        udm = LabProducer(
            udm_profile, NRF.instance_id, {nrf_key.kid: nrf_key}, audit,
            callers=CallerCheck("UDM", proxies={SCP.instance_id}, verify_proof=proofs),
        )
        nrf.subscribe(udm.isolation_changed)
        for item in (AMF_1, AMF_2, SCP, UDM):
            nrf.register(item)

        token = nrf.request_token(AMF_1, "UDM", SERVICE, SLICE)
        show("AMF 1 with its own token", lambda: udm.handle(AMF_1, token, SERVICE, SLICE))
        show("AMF 2 with the token of AMF 1", lambda: udm.handle(AMF_2, token, SERVICE, SLICE))
        show(
            "AMF 1 asks for another service",
            lambda: nrf.request_token(AMF_1, "UDM", "nudm-uecm", SLICE),
        )
        show(
            "The proxy without proof from AMF 1",
            lambda: udm.handle(SCP, token, SERVICE, SLICE),
        )
        proof = sign_proof(amf_key, AMF_1, {"UDM"})
        show(
            "The proxy with proof from AMF 1",
            lambda: udm.handle(SCP, token, SERVICE, SLICE, proof=proof),
        )

        print(f"Allowed pairs: {pairs(nrf)}")
        hub = NfTrustController(
            nrf, audit, NfTrustPolicy(automatic_types=frozenset({"AMF"}))
        )
        for number in (1, 2):
            print(f"Bad report {number} about AMF 1: {hub.report(AMF_1, 0.4, 0.8).value}")
        show(
            "AMF 1 with a token that has not expired",
            lambda: udm.handle(AMF_1, token, SERVICE, SLICE),
        )
        show("AMF 1 asks for a new token",
             lambda: nrf.request_token(AMF_1, "UDM", SERVICE, SLICE))
        for number in (1, 2):
            print(f"Bad report {number} about AMF 2: {hub.report(AMF_2, 0.4, 0.8).value}")
        print(f"Allowed pairs: {pairs(nrf)}")
        print(f"Audit records verified: {verify_audit_log(path, audit_key)[0]}")


if __name__ == "__main__":
    main()
