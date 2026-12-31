#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Print every message between the Hub, the RAN, and the core (sba extra).

An NRF, an AMF, an SMF, an NWDAF, an NSSAAF, and a gNB run as servers of this program, over
HTTP/2 or RADIUS with mutual TLS. They are models: what happens on the radio, on N2, and on
N4 is a method call here. Each line that is printed was a real message, with its real content.
The three NAS messages of slice authentication (N1) have their real bytes too.
"""

import base64
import json
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from security_hub.agents.analysis.incidents import IncidentAgent
from security_hub.clearance.certificates import LabCertificateAuthority, new_key
from security_hub.hub import (
    AccessContext, AccessPolicy, AuditLog, LabCore, LabNrf, LabProducer, NfIdentity, NfProfile,
    QuarantineController, Subscribers,
)
from security_hub.hub.core_network import aaa, eap, events, lab_core, nas
from security_hub.hub.core_network.slice_authentication import SliceAuthenticator
from security_hub.hub.service import tls_context
from security_hub.hub.network_functions import jws, nf_certificates, sba_service
from security_hub.hub.network_functions.http2 import (
    Http2Client, Http2Server, Request, Response, function_context,
)

NRF, HUB, AMF, SMF, NWDAF, NSSAAF, GNB = (
    NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", kind, "001-01")
    for number, kind in enumerate(("NRF", "HUB", "AMF", "SMF", "NWDAF", "NSSAAF", "GNB"), 1))
SLICE, SUPI, GPSI = "1-0000a1", "imsi-001010000000001", "msisdn-491700000001"
GNB_NAME = "SubNetwork=lab,ManagedElement=gnb-1"
_PRINTING = threading.Lock()


def short(body: bytes) -> str:
    """Return a body on one line. A token request holds nothing secret, but a token does."""
    if not body:
        return ""
    try:
        value = json.loads(body)
    except ValueError:
        return body.decode()[:150]
    if isinstance(value, dict) and "access_token" in value:
        value["access_token"] = "..."
    for name in ("eapIdRsp", "eapMessage"):
        if isinstance(value, dict) and name in value:
            value[name] = f"<{explain(base64.b64decode(value[name]))}>"
    return json.dumps(value)


def explain(data: bytes) -> str:
    """Return what an EAP packet is."""
    packet = eap.read_packet(data)
    code = {1: "Request", 2: "Response", 3: "Success", 4: "Failure"}[packet.code]
    if packet.kind is None:
        return f"EAP {code}"
    if packet.kind == eap.IDENTITY:
        return f"EAP {code} Identity {packet.data.decode()}".strip()
    content = len(packet.data) - (5 if packet.data[0] & 0x80 else 1)
    what = "start" if packet.data[0] & 0x20 else f"{content} bytes" if content else "empty"
    return f"EAP {code} EAP-TLS, {what}"


def show(sender: str, receiver: str, what: str, body: str = "") -> None:
    """Print one message."""
    with _PRINTING:
        print(f"  {sender} -> {receiver}: {what}")
        if body:
            print(f"      {body}")


class Network:
    """The functions of the lab, each with its own certificate."""

    def __init__(self, folder: Path) -> None:
        self._folder, self._authority = folder, LabCertificateAuthority()
        (folder / "ca.pem").write_bytes(self._authority.certificate_pem)
        self._files: dict[str, tuple[Path, Path]] = {}
        self._servers: dict[str, Http2Server] = {}
        self.open: list[Any] = []

    def context(self, who: NfIdentity, server: bool) -> Any:
        """Return the TLS settings of one function."""
        if who.instance_id not in self._files:
            key, public = new_key()
            paths = self._folder / f"{who.nf_type}.pem", self._folder / f"{who.nf_type}.key"
            paths[0].write_bytes(
                nf_certificates.issue_nf_certificate(self._authority, who, public))
            paths[1].write_bytes(key)
            self._files[who.instance_id] = paths
        return function_context(
            *self._files[who.instance_id], self._folder / "ca.pem", server=server)

    def eap_context(self, name: str, role: str, server: bool) -> Any:
        """Return the TLS settings for one side of EAP-TLS."""
        key, public = new_key()
        paths = self._folder / f"{role}-eap.pem", self._folder / f"{role}-eap.key"
        paths[0].write_bytes(self._authority.issue(name, role, public, server=server))
        paths[1].write_bytes(key)
        return tls_context(*paths, self._folder / "ca.pem", server=server)

    def serve(self, who: NfIdentity, handler: Any) -> None:
        """Start a function that prints what it receives."""
        def printing(caller: NfIdentity, request: Request) -> Response:
            show(caller.nf_type, who.nf_type, f"{request.method} {request.path}",
                 short(request.body))
            answer = handler(caller, request)
            # A new subscription comes back as it was sent, so its body is left out
            text = "" if answer.status == 201 else short(answer.body)
            show(who.nf_type, caller.nf_type, f"{answer.status}", text)
            return answer
        server = Http2Server(printing, self.context(who, True)).start()
        self._servers[who.instance_id] = server
        self.open.append(server)

    def client(self, who: NfIdentity, target: NfIdentity) -> Http2Client:
        """Return a connection from one function to another."""
        client = Http2Client("127.0.0.1", self._servers[target.instance_id].port,
                             self.context(who, False), target.instance_id)
        self.open.append(client)
        return client


def printing_authenticator(authenticator: SliceAuthenticator) -> Callable[[NfIdentity, bytes], bytes]:
    """Return the RADIUS side of the Hub, which prints what it receives and sends."""
    def authenticate(caller: NfIdentity, packet: bytes) -> bytes:
        """Pass the request on, and print both messages."""
        request = aaa.read_access(packet)
        show(caller.nf_type, "HUB", "RADIUS Access-Request (1) over TLS",
             f"Calling-Station-Id={GPSI.removeprefix('msisdn-')}, 3GPP-S-NSSAI={request.s_nssai}, "
             f"State={'yes' if request.state else 'none'}, EAP-Message=<{explain(request.eap)}>")
        sent = authenticator.answer(caller, packet)
        read = aaa.read_access_answer(sent, packet)
        names = {11: "Access-Challenge (11)", 2: "Access-Accept (2)", 3: "Access-Reject (3)"}
        show("HUB", caller.nf_type, f"RADIUS {names[read.code]}", f"EAP-Message=<{explain(read.eap)}>")
        return sent

    return authenticate


def printing_device(phone: lab_core.LabDevice) -> Callable[[bytes], bytes | None]:
    """Return the NAS side of the phone, which prints what it receives and sends."""
    def device(message: bytes) -> bytes | None:
        """Pass the message on, and print both directions."""
        names = {0x50: "COMMAND", 0x51: "COMPLETE", 0x52: "RESULT"}
        sent = nas.read_message(message)
        show("AMF", "UE", f"NAS NETWORK SLICE-SPECIFIC AUTHENTICATION {names[sent.kind]} (N1)",
             f"S-NSSAI={sent.s_nssai}, EAP=<{explain(sent.eap)}>")
        answer = phone.receive(message)
        if answer:
            back = nas.read_message(answer)
            show("UE", "AMF", f"NAS NETWORK SLICE-SPECIFIC AUTHENTICATION {names[back.kind]} (N1)",
                 f"S-NSSAI={back.s_nssai}, EAP=<{explain(back.eap)}>")
        return answer

    return device


def printing_withdrawal(nssaaf: lab_core.LabNssaaf) -> Callable[[NfIdentity, str, str], int | None]:
    """Return the NSSAAF's side of a withdrawal, which prints both messages."""
    def withdraw(caller: NfIdentity, gpsi: str, s_nssai: str) -> int | None:
        """Pass the withdrawal on, and print both messages."""
        show(caller.nf_type, "NSSAAF", "RADIUS Disconnect-Request (code 40) over TLS",
             f"Calling-Station-Id={gpsi.removeprefix('msisdn-')}, 3GPP-S-NSSAI={s_nssai}")
        error = nssaaf.withdraw(caller, gpsi, s_nssai)
        show("NSSAAF", caller.nf_type,
             "Disconnect-ACK (41)" if error is None else f"Disconnect-NAK (42), Error-Cause {error}")
        return error

    return withdraw


def main() -> None:
    """Run the demo in a temporary folder that is deleted afterwards."""
    with tempfile.TemporaryDirectory() as folder:
        network = Network(Path(folder))
        try:
            run(Path(folder), network)
        finally:
            for item in reversed(network.open):
                item.close()


def run(folder: Path, network: Network) -> None:
    """Clear a device, then let the radio, the core, and a gNB report."""
    audit = AuditLog(folder / "audit.jsonl", b"lab audit key that is 32 bytes..")
    key, slices, hub = jws.Es256Key(new_key()[0], "nrf-key"), frozenset({SLICE}), frozenset({"HUB"})
    profiles = {
        HUB: NfProfile(HUB, slices), AMF: NfProfile(AMF, slices, {"namf-evts": hub}),
        SMF: NfProfile(SMF, slices, {"nsmf-event-exposure": hub}),
        NWDAF: NfProfile(NWDAF, slices, {"nnwdaf-eventssubscription": hub}),
        NSSAAF: NfProfile(NSSAAF, slices, {"nnssaaf-nssaa": frozenset({"AMF"})}),
    }
    nrf = LabNrf(NRF, key, audit, list(profiles.values()))
    for who in profiles:
        nrf.register(who)

    # The core: who has which slice, and the functions around it
    core = LabCore()
    core.register(SUPI)
    network.serve(NRF, sba_service.NrfService(nrf, HUB.instance_id).handle)
    service = events.CoreEventService(
        lambda event: core_events.take(event), audit, {GNB.instance_id: GNB_NAME})
    network.serve(HUB, service.handle)

    def producer(who: NfIdentity) -> LabProducer:
        return LabProducer(profiles[who], NRF.instance_id, {"nrf-key": key.public}, audit)

    def to_hub(who: NfIdentity) -> dict[str, Http2Client]:
        return {HUB.instance_id: network.client(who, HUB)}

    amf = lab_core.LabAmf(producer(AMF), to_hub(AMF), core, NSSAAF.instance_id, {GPSI: SUPI})
    smf = lab_core.LabSmf(producer(SMF), to_hub(SMF))
    nwdaf = lab_core.LabNwdaf(producer(NWDAF), to_hub(NWDAF))
    functions = {AMF: amf, SMF: smf, NWDAF: nwdaf}
    for who, function in functions.items():
        network.serve(who, function.handle)
        network.open.append(function.events)
    authenticator = SliceAuthenticator(
        network.eap_context("hub", "hub", True), {SUPI: GPSI}, {SLICE}, {NSSAAF.instance_id}, audit)

    hub_aaa = aaa.AaaServer(
        printing_authenticator(authenticator), network.context(HUB, True)).start()
    access = aaa.AccessLink(
        "127.0.0.1", hub_aaa.port, network.context(NSSAAF, False), HUB.instance_id)
    network.open += [hub_aaa, access]
    nssaaf = lab_core.LabNssaaf(
        {SLICE: frozenset({HUB.instance_id})}, lambda _: AMF.instance_id,
        {AMF.instance_id: network.client(NSSAAF, AMF)}, own_id=NSSAAF.instance_id,
        producer=producer(NSSAAF), hub=access)
    network.serve(NSSAAF, nssaaf.handle)
    nssaa = lab_core.SliceAuthentication(
        AMF, NSSAAF, network.client(AMF, NRF), network.client(AMF, NSSAAF))
    device = printing_device(lab_core.LabDevice(network.eap_context(SUPI, "device", False)))

    aaa_server = aaa.AaaServer(
        aaa.Withdrawals(printing_withdrawal(nssaaf)).answer, network.context(NSSAAF, True)).start()
    link = aaa.AaaLink("127.0.0.1", aaa_server.port, network.context(HUB, False), NSSAAF.instance_id)
    network.open += [aaa_server, link]

    # The Hub
    control = aaa.AaaSlices(link, authenticator, {SUPI: GPSI}, {SLICE})
    devices = QuarantineController(AccessPolicy(), audit, slices=control)
    incidents = IncidentAgent()
    core_events = events.CoreEvents(
        Subscribers(devices, {SUPI: SUPI}), incidents, audit, slices,
        withdraw=lambda device, reason: devices.withdraw([device], reason), revoke=control.revoke)

    def clear() -> None:
        nonce = (devices.next_nonce if SUPI in cleared else devices.admit)(SUPI)
        devices.submit_evidence(SUPI, nonce, AccessContext(
            SUPI, SLICE, slices, True, True, 0.95, 0.1, 1.0))
        cleared.add(SUPI)

    def deliver() -> None:
        for function in functions.values():
            function.events.wait()

    def state() -> None:
        devices.renew_slices()
        known = devices.state(SUPI).value if SUPI in cleared else "not known"
        print(f"  The Hub: device {known}. The core allows: {sorted(core.allowed(SUPI))}")

    cleared: set[str] = set()
    print("1. The Hub subscribes to events of the core")
    for who in functions:
        events.CoreSubscription(HUB, who, network.client(HUB, NRF), network.client(HUB, who),
                                service, "https://hub.example", SLICE).maintain()

    print("\n2. The device asks for the protected slice, but has shown no evidence yet")
    amf.authenticate_slice(GPSI, SLICE, device, nssaa)
    state()

    print("\n3. The Hub accepts its evidence. It asks again, and opens a session")
    clear()
    amf.authenticate_slice(GPSI, SLICE, device, nssaa)
    core.open_session(SUPI, SLICE)
    smf.session_established(SUPI, SLICE)
    deliver()
    state()

    print("\n4. The device leaves the network, so the Hub takes the slice back")
    amf.deregistered(SUPI)
    deliver()
    state()

    print("\n5. A wrong setting in the core allows the slice without the Hub")
    core.authorize(SUPI, SLICE)
    core.open_session(SUPI, SLICE)
    smf.session_established(SUPI, SLICE)
    deliver()
    state()

    print("\n6. The radio link breaks five times (N2 cause 21), and the NWDAF finds a flood")
    for _ in range(5):
        amf.context_released(SUPI, "radio-connection-with-ue-lost")
    nwdaf.found(SUPI, "SUSPICION_OF_DDOS_ATTACK", 80)
    deliver()

    print("\n7. The gNB reports directly to the Hub: a flood of RRC requests, and a security alarm")
    gnb = lab_core.LabGnb(GNB_NAME, network.client(GNB, HUB))
    gnb.threshold_crossed(events.THRESHOLD_PATH, 1, "RRC.ConnEstabAtt.mo-Signalling", 5200, 3000)
    gnb.alarm(events.ALARM_PATH, "INTEGRITY_VIOLATION", "INDETERMINATE")

    print("\nWhat a person sees:")
    for incident in incidents.incidents():
        signs = ", ".join(sorted({f"{sign.source.value}:{sign.kind.value}" for sign in incident.signals}))
        print(f"  {incident.subject}\n      {signs}\n      proposal: {incident.proposal.action.value}"
              f" ({incident.proposal.reason})")


if __name__ == "__main__":
    main()
