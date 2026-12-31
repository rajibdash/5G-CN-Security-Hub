#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: A device passes through the lab Hub over mutual TLS (clearance extra).
"""

import hashlib
import tempfile
import threading
from pathlib import Path

from security_hub.agents import GovernanceAgent, GrantAuthority
from security_hub.agents.identity.revocations import SharedRevocations
from security_hub.clearance.certificates import LabCertificateAuthority, new_key
from security_hub.hub import (
    AccessPolicy,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    PsDomainGateway,
    QuarantineController,
    agent_subject,
    export_siem,
    verify_audit_log,
)
from security_hub.hub.service import HubClient, HubServer, HubService, tls_context
from security_hub.keys import PrivateKey
from security_hub.ml.monitor import TrustMonitor
from security_hub.ml.train import Sample, load_jsonl, train_validated
from security_hub.simulation.ota.reporting import LocalJsonlSink

SOFTWARE = hashlib.sha256(b"device software, version 1").hexdigest()


def main() -> None:
    """Run the demo in a temporary folder that is deleted afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder))


def run(folder: Path) -> None:
    """Start the Hub, then act as a device, a monitor, and a grant issuer."""
    authority = LabCertificateAuthority()
    (folder / "authority.pem").write_bytes(authority.certificate_pem)

    def context(name: str, role: str, server: bool = False):
        private, public = new_key()
        key, certificate = folder / f"{name}.key", folder / f"{name}.pem"
        key.touch(mode=0o600)
        key.write_bytes(private)
        certificate.write_bytes(authority.issue(name, role, public, server=server))
        return tls_context(certificate, key, folder / "authority.pem", server=server)

    # The Hub receives only the public halves of these two keys
    attestation_key, grant_key = PrivateKey(), PrivateKey()
    revocations = SharedRevocations(folder / "revoked.db")
    issuer = GrantAuthority("lab-issuer", grant_key, revocations=revocations)
    attestation = AttestationService("lab-verifier", attestation_key)

    audit_key = b"lab audit key that is 32 bytes.."
    audit = AuditLog(folder / "audit.jsonl", audit_key)
    devices = QuarantineController(
        AccessPolicy.load(Path(__file__).parents[1] / "data/access_policy.json"),
        audit,
        attestation=AttestationPolicy(
            "lab-verifier", attestation_key.public, {SOFTWARE}
        ),
    )
    gateway = PsDomainGateway(
        devices,
        GrantAuthority("lab-issuer", grant_key.public, revocations=revocations),
        GovernanceAgent({"lab-issuer"}, {"ps_domain.connect"}),
        audit,
    )
    service = HubService(
        devices, gateway, {"sensor-7": ["production-ps"]},
        LocalJsonlSink(folder / "events.jsonl"),
    )
    server = HubServer(service, context("hub", "hub", server=True))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        device = HubClient("127.0.0.1", port, context("sensor-7", "device"))
        monitor = HubClient("127.0.0.1", port, context("monitor-1", "monitor"))
        grant = issuer.issue(
            subject=agent_subject("sensor-7", "telemetry"),
            audience="ps-domain-gateway",
            capabilities=["ps_domain.connect"],
            targets=["enterprise-ps"],
        )
        request = {"agent": "telemetry", "grant": grant, "network": "enterprise-ps"}

        # The monitor learns normal telemetry and measures the scores itself
        examples = Path(__file__).parents[1] / "data"
        scores = TrustMonitor(
            train_validated(load_jsonl(examples / "normal_telemetry.jsonl"))
        )
        normal, *_, attack = load_jsonl(examples / "mixed_telemetry.jsonl")

        def assess(sample: Sample) -> None:
            report = scores.assess("sensor-7", sample.metrics, sample.when)
            answer = monitor.post("/v1/assessment", report)
            print(
                f"Monitor measures trust {report['trust_score']}: "
                f"device is {answer['state']}"
            )

        def show(label: str, answer: dict) -> None:
            print(f"{label}: {answer['outcome']} ({answer['reason']})")

        assess(normal)
        nonce = device.post("/v1/admit", {})["nonce"]
        show("Agent before clearance", device.post("/v1/connect", request))
        evidence = {
            "nonce": nonce,
            "attestation": attestation.attest("sensor-7", nonce, SOFTWARE),
            "slice": "production-ps",
        }
        show("Device sends its evidence", device.post("/v1/evidence", evidence))
        show("Agent after clearance", device.post("/v1/connect", request))
        try:
            device.post(
                "/v1/assessment",
                {"device_id": "sensor-7", "trust_score": 1.0, "risk_score": 0.0},
            )
        except PermissionError as error:
            print(f"Device rates itself: refused ({error})")
        issuer.revoke(grant)
        show("Agent after its grant is revoked", device.post("/v1/connect", request))
        assess(attack)
        show("Agent after trust drops", device.post("/v1/connect", request))
    finally:
        server.shutdown()
        server.server_close()
    count = export_siem(folder / "audit.jsonl", audit_key, folder / "siem.log")
    verified = verify_audit_log(folder / "audit.jsonl", audit_key)[0]
    print(f"Audit records verified: {verified}; exported for a SIEM: {count}")


if __name__ == "__main__":
    main()
