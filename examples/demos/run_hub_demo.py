#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab demo of quarantine, on-device agent access, grants, and the audit log.
"""

import hashlib
import secrets
import tempfile
from dataclasses import replace
from pathlib import Path

from security_hub.agents import GovernanceAgent, GrantAuthority, GrantError
from security_hub.hub import (
    AccessContext,
    AccessPolicy,
    AuditLog,
    BootstrapAgent,
    PsDomainGateway,
    QuarantineController,
    agent_subject,
    verify_audit_log,
)


def main() -> None:
    """Walk one device through quarantine, access, loss of trust, and revocation."""
    key = secrets.token_bytes(32)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "audit.jsonl"
        audit = AuditLog(path, key)
        hub = QuarantineController(AccessPolicy(), audit)
        good = AccessContext(
            device_id="sensor-7",
            requested_slice="production-ps",
            allowed_slices=frozenset({"production-ps"}),
            identity_verified=True,
            attestation_verified=True,
            trust_score=0.95,
            risk_score=0.1,
            evidence_age_s=2.0,
        )

        # One approved agent runs on the device next to the bootstrap agent
        code = b"telemetry agent, version 1"
        authority = GrantAuthority("lab-issuer", key)
        gateway = PsDomainGateway(
            hub,
            authority,
            GovernanceAgent({"lab-issuer"}, {"ps_domain.connect"}),
            audit,
            {"enterprise-ps": ["10.1.0.0/16"]},
        )
        bootstrap = BootstrapAgent(
            "sensor-7", {"telemetry": hashlib.sha256(code).hexdigest()}, gateway
        )
        grant = authority.issue(
            subject=agent_subject("sensor-7", "telemetry"),
            audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"],
            targets=["enterprise-ps"],
        )

        def show(label: str, name: str, agent_code: bytes, network: str) -> None:
            result = bootstrap.connect(name, agent_code, grant, network)
            print(f"{label}: {result.outcome.value} ({result.reason})")

        print("--- Quarantine ---")
        nonce = hub.admit("sensor-7")
        print(f"New device: {hub.state('sensor-7').value}")
        decision = hub.submit_evidence(
            "sensor-7", nonce, replace(good, attestation_verified=False)
        )
        print(f"No attestation: {hub.state('sensor-7').value} ({decision.reason})")
        show("On-device agent before clearance", "telemetry", code, "enterprise-ps")
        decision = hub.submit_evidence("sensor-7", hub.next_nonce("sensor-7"), good)
        print(f"Good evidence: {hub.state('sensor-7').value} ({decision.reason})")

        print("\n--- On-device agents reach the PS domain ---")
        show("Approved agent", "telemetry", code, "enterprise-ps")
        show("Same agent, another network", "telemetry", code, "internet")
        show("Changed agent code", "telemetry", b"modified", "enterprise-ps")
        show("Unknown agent", "miner", code, "enterprise-ps")
        decision = hub.recheck(replace(good, trust_score=0.4))
        print(f"Trust drops later: {hub.state('sensor-7').value} ({decision.reason})")
        show("Approved agent afterwards", "telemetry", code, "enterprise-ps")

        print("\n--- Agent grants ---")
        governance = GovernanceAgent({"lab-issuer"}, {"telemetry.read"})
        parent = authority.issue(
            subject="coordinator",
            audience="hub",
            capabilities=["telemetry.read"],
            targets=["amf-a", "smf-a"],
        )
        child = authority.delegate(
            parent,
            subject="worker",
            audience="hub",
            capabilities=["telemetry.read"],
            targets=["amf-a"],
        )
        worker = authority.verify(child, "hub")
        for target in ("amf-a", "smf-a"):
            result = governance.authorize(worker, "telemetry.read", target)
            print(f"Worker reads {target}: {result.outcome.value} ({result.reason})")
        authority.revoke(parent)
        try:
            authority.verify(child, "hub")
        except GrantError as error:
            print(f"After the parent is revoked: {error}")

        print("\n--- Audit log ---")
        print(f"Verified records: {verify_audit_log(path, key)[0]}")
        path.write_text(path.read_text().replace("trust_too_low", "policy_allow"))
        try:
            verify_audit_log(path, key)
        except ValueError as error:
            print(f"After an edit: {error}")


if __name__ == "__main__":
    main()
