#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: One running Hub with all its parts, over mutual TLS (clearance extra).

A phone is cleared. It makes a call, and an AI agent on it changes a rate. Then a monitor sees
an attack, and both end in the same request. An emergency call goes on, also after the Hub is
stopped. The core is a model in this program.
"""

import hashlib
import tempfile
import threading
import time
from pathlib import Path

from security_hub.agents import GovernanceAgent, GrantAuthority, IncidentAgent
from security_hub.agents.identity.guardrails import Guardrails
from security_hub.agents.analysis.incidents import Action
from security_hub.clearance.certificates import LabCertificateAuthority, new_key
from security_hub.hub import (
    AccessPolicy,
    ActionRule,
    AgentRequest,
    AiDomainGate,
    AttestationPolicy,
    AttestationService,
    AuditLog,
    EnrolledAgent,
    HostKind,
    HubParts,
    Media,
    PsDomainGateway,
    QuarantineController,
    SpeechBaseline,
    Subscribers,
    VoiceGuard,
    VoiceProxy,
    sign_request,
)
from security_hub.hub.response.desk import AUDIENCE, IncidentDesk
from security_hub.hub.service import HubClient, HubServer, HubService, tls_context
from security_hub.keys import PrivateKey, SharedKey
from security_hub.simulation.ota.reporting import LocalJsonlSink

SOFTWARE = hashlib.sha256(b"phone software, version 1").hexdigest()
PHONE, IMSI, ADDRESS, NUMBER = "phone-1", "imsi-001010000000001", "2001:db8::a", "+4910000001"
AGENT, RAISE = "phone-1/helper", "rate.raise"
GATEWAY = ("2001:db8:1::1", 40_000)


class Core:
    """Stands for the network functions that carry out what the Hub decides."""

    def __init__(self) -> None:
        self.flows: dict[str, bool] = {}
        self.changes: set[str] = set()

    def subscriber_at(self, address: str) -> str | None:
        """Return who has an address."""
        return IMSI if address == ADDRESS else None

    def open(self, flow: object) -> None:
        """Open a voice flow."""
        self.flows[getattr(flow, "flow_id")] = getattr(flow, "emergency")

    def close(self, flow_id: str) -> None:
        """Close a voice flow."""
        self.flows.pop(flow_id, None)

    def is_emergency(self, flow_id: str) -> bool:
        """Return whether a flow belongs to an emergency call."""
        return self.flows.get(flow_id, False)

    def apply(self, effect: object) -> None:
        """Make a change for an AI agent."""
        self.changes.add(getattr(effect, "effect_id"))

    def remove(self, effect_id: str) -> None:
        """Take a change back."""
        self.changes.discard(effect_id)

    def remove_all(self) -> None:
        """Take every change back."""
        self.changes.clear()

    def read(self, request: object) -> object:
        """Read nothing in this demo."""
        return None

    def show(self) -> str:
        """Say what is in force."""
        return f"voice flows {sorted(self.flows)}, changes of agents {len(self.changes)}"


def main() -> None:
    """Run the demo in a temporary folder that is deleted afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        run(Path(folder))


def run(folder: Path) -> None:
    """Start the Hub, then act as each of its clients."""
    authority = LabCertificateAuthority()
    (folder / "authority.pem").write_bytes(authority.certificate_pem)

    def context(name: str, role: str, server: bool = False):
        private, public = new_key()
        key, certificate = folder / f"{name}.key", folder / f"{name}.pem"
        key.touch(mode=0o600)
        key.write_bytes(private)
        certificate.write_bytes(authority.issue(name, role, public, server=server))
        return tls_context(certificate, key, folder / "authority.pem", server=server)

    core, agent_key, attestation_key = Core(), SharedKey(b"key of the helper on phone-1...."), PrivateKey()
    grants = GrantAuthority("lab-issuer", PrivateKey())
    audit = AuditLog(folder / "audit.jsonl", b"lab audit key that is 32 bytes..")
    devices = QuarantineController(
        AccessPolicy(), audit,
        attestation=AttestationPolicy("lab-verifier", attestation_key.public, {SOFTWARE}))
    gateway = PsDomainGateway(
        devices, grants, GovernanceAgent({"lab-issuer"}, {"ps_domain.connect"}), audit)
    subscribers = Subscribers(devices, {IMSI: PHONE})
    gate = AiDomainGate(
        translators={"translator-1"}, operators={"alice"}, devices=devices, gateway=gateway,
        rules={RAISE: ActionRule(frozenset({HostKind.DEVICE}), numbers={"mbps": (1, 50)},
                                 amount="mbps", per_host=60, total=100)},
        grants=grants, governance=GovernanceAgent({"lab-issuer"}, {RAISE}),
        guardrails=Guardrails(lambda *_: None), core=core, audit=audit, present=lambda *_: True)
    gate.enroll({AGENT: EnrolledAgent(HostKind.DEVICE, agent_key)})
    parts = HubParts(
        # The limits are those of docs/evidence/raw/voice.txt
        voice=VoiceGuard(proxies={"p-cscf-1"}, core=core, cleared=subscribers.cleared,
                         audit=audit, speech=SpeechBaseline(1.47, 0.71)),
        subscribers=subscribers, ai_domain=gate,
        incidents=IncidentDesk(
            IncidentAgent(), grants, GovernanceAgent({"lab-issuer"}, {"incident.block_device"}),
            audit, ["alice"], devices=subscribers, device_of=subscribers.device_of))
    service = HubService(devices, gateway, {PHONE: ["production-ps"]},
                         LocalJsonlSink(folder / "events.jsonl"), parts=parts)
    server = HubServer(service, context("hub", "hub", server=True))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        def client(name: str, role: str, timeout_s: float = 10.0) -> HubClient:
            return HubClient("127.0.0.1", server.server_address[1], context(name, role), timeout_s=timeout_s)

        phone, monitor, alice = client(PHONE, "device"), client("m", "monitor"), client("alice", "operator")
        translator, ims = client("translator-1", "translator"), client("p-cscf-1", "proxy", 1.0)
        proxy = VoiceProxy(ims, core)

        def assess(trust: float) -> str:
            return str(monitor.post("/v1/assessment", {
                "device_id": PHONE, "trust_score": trust, "risk_score": 0.1})["state"])

        assess(0.97)
        nonce = phone.post("/v1/admit", {})["nonce"]
        state = phone.post("/v1/evidence", {
            "nonce": nonce, "slice": "production-ps",
            "attestation": AttestationService("lab-verifier", attestation_key).attest(
                PHONE, nonce, SOFTWARE)})["state"]
        print(f"The phone shows its evidence: {state}")

        ims.post("/v1/voice/register", {"supi": IMSI, "address": ADDRESS, "numbers": [NUMBER],
                                        "lasts_s": 3600, "protected": True})
        proxy.start_call("call-1", ADDRESS, NUMBER, "+4910000002")
        proxy.open_flow("call-1", Media.AUDIO, GATEWAY, 49_000)
        proxy.start_call("sos-1", ADDRESS, NUMBER, "112", emergency=True)
        proxy.open_flow("sos-1", Media.AUDIO, GATEWAY, 49_000)
        time.sleep(1.1)  # The gate accepts nothing from the first second after its start
        grant = grants.issue(subject=AGENT, audience="ai-domain-gate", capabilities=[RAISE], targets=[PHONE])
        request = AgentRequest("r-1", AGENT, RAISE, PHONE, time.time(), {"mbps": 10})
        translator.post("/v1/agent/request", {
            "request": sign_request(request, grant, agent_key), "grant": grant})
        print(f"In force: {core.show()}")

        print(f"\nThe monitor sees an attack: {assess(0.80)}")
        print(f"In force: {core.show()}")
        try:
            proxy.start_call("call-2", ADDRESS, "+4919999999", "+4910000002")
        except ValueError as error:
            print(f"The phone calls again: refused ({error})")

        while not (found := alice.post("/v1/incidents", {})["incidents"]):
            time.sleep(0.2)  # The Hub reads its log once a second
        incident = found[0]
        print(f"Incident for a person: {incident['subject']}, signs {incident['signs']}")
        decision = grants.issue(subject="alice", audience=AUDIENCE, targets=[PHONE],
                                capabilities=[f"incident.{Action.BLOCK_DEVICE.value}"])
        alice.post("/v1/incident/decide", {"incident_id": incident["incident_id"],
                                           "action": Action.BLOCK_DEVICE.value, "grant": decision})
        print(f"Alice blocks the phone: {assess(0.97)}")
        print(f"In force: {core.show()}")
    finally:
        server.shutdown()
        server.server_close()

    print("\nThe Hub is stopped")
    try:
        proxy.start_call("call-3", ADDRESS, NUMBER, "+4910000002")
    except OSError:
        print("A normal call: refused, because nobody can decide")
    proxy.start_call("sos-2", ADDRESS, NUMBER, "112", emergency=True)
    proxy.open_flow("sos-2", Media.AUDIO, GATEWAY, 49_000)
    print(f"In force: {core.show()}")
    for call in ("sos-1", "sos-2"):
        proxy.end_call(call)
    print(f"After the emergency calls: {core.show()}")
    print(f"Reports that wait for the Hub: {proxy.report_late()}")


if __name__ == "__main__":
    main()
