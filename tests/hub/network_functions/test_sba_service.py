#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for the NRF, producer, and proxy over real HTTP/2 connections with mutual TLS.
"""

import base64
import importlib.util
import json
import socket
import ssl
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, cast
from unittest import SkipTest, TestCase
from unittest.mock import patch
from urllib.parse import parse_qs

from security_hub.hub import (
    AuditLog,
    CallerCheck,
    LabNrf,
    LabProducer,
    LabScp,
    NfAddress,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
    SbaError,
    SignalingBaseline,
    SignalingWatch,
    SubscriberPolicy,
    SubscriberRegister,
)
from security_hub.hub.network_functions.sba_proxy import RateLimit

from security_hub.storage import IsolationStore

if not all(importlib.util.find_spec(name) for name in ("cryptography", "h2")):
    raise SkipTest("requires the sba extra")

import h2.config  # noqa: E402
import h2.connection  # noqa: E402
import h2.events  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from security_hub.clearance.certificates import LabCertificateAuthority, new_key  # noqa: E402
from security_hub.hub.network_functions import (  # noqa: E402
    http2,
    jws,
    nf_certificates,
    sba_service,
    udm_service,
)
from security_hub.hub.network_functions.http2 import Http2Client, Http2Server, Request, Response  # noqa: E402

HOME, SDM, UECM, UEAU = "001-01", "nudm-sdm", "nudm-uecm", "nudm-ueau"
NRF, HUB, AMF, AMF_2, SMF, UDM, SCP, AUSF = (
    NfIdentity(f"{number:08x}-0000-4000-8000-000000000000", kind, HOME)
    for number, kind in enumerate(("NRF", "HUB", "AMF", "AMF", "SMF", "UDM", "SCP", "AUSF"), 1)
)
PS = frozenset({"1-0000a1"})
SNSSAI = '{"sst":1,"sd":"0000A1"}'
SUPI, SUPI_2, NOBODY = (f"imsi-00101000000000{number}" for number in (1, 2, 9))
NETWORK = "5G:mnc001.mcc001.3gppnetwork.org"
QUERY = "?single-nssai=%7B%22sst%22%3A1%2C%22sd%22%3A%220000a1%22%7D"
PATH = f"/nudm-sdm/v2/{SUPI}/am-data"
SESSION_PATH = f"/nudm-sdm/v2/{SUPI}/sm-data{QUERY}"
# What each function may read. The second AMF serves another subscriber
OWN_PATH = {
    AMF.instance_id: PATH, SMF.instance_id: SESSION_PATH, AMF_2.instance_id: PATH.replace(SUPI, SUPI_2),
}
REGISTRATION_PATH = f"/nudm-uecm/v1/{SUPI}/registrations/amf-3gpp-access"
CONTENTS: dict[str, Any] = {
    "am-data": {"subscribedUeAmbr": {"uplink": "1 Gbps", "downlink": "2 Gbps"}},
    "nssai": {"defaultSingleNssais": [{"sst": 1, "sd": "0000a1"}]},
    "sm-data": [{"singleNssai": {"sst": 1, "sd": "0000a1"}}],
}
UDM_PROFILE = NfProfile(UDM, PS, {
    SDM: frozenset({"AMF", "SMF"}), UECM: frozenset({"AMF"}), UEAU: frozenset({"AUSF"}),
}, address=NfAddress("udm.example", 8443, {SDM: "2.3.0"}))
PROFILES = [NfProfile(who, PS) for who in (AMF, AMF_2, SMF, SCP, AUSF)] + [UDM_PROFILE]
ROOT = "https://udm.example"
PROOF, TARGET = "3gpp-sbi-client-credentials", "3gpp-sbi-target-apiroot"


def guami(who: NfIdentity) -> dict[str, Any]:
    """Return the name of an AMF as its registration has it."""
    mcc, mnc = who.plmn.split("-")
    return {"plmnId": {"mcc": mcc, "mnc": mnc}, "amfId": who.instance_id[2:8]}


class Holder:
    """A function with its key, its certificate, and the files that TLS needs."""

    def __init__(self, folder: Path, authority: Any, who: NfIdentity, **options: Any) -> None:
        self.who, self._folder = who, folder
        key, public = new_key()
        self.certificate = nf_certificates.issue_nf_certificate(authority, who, public, **options)
        self.key = jws.Es256Key(key, "own")
        stem = f"{len(list(folder.iterdir()))}"
        self.paths = folder / f"{stem}.pem", folder / f"{stem}.key"
        self.paths[0].write_bytes(self.certificate)
        self.paths[1].write_bytes(key)

    def context(self, *, server: bool, revoked: Path | None = None) -> ssl.SSLContext:
        return http2.function_context(
            *self.paths, self._folder / "ca.pem", server=server, revoked=revoked
        )

    def proof(self, *audience: str, **options: Any) -> str:
        return nf_certificates.sign_with_certificate(
            self.key, self.certificate, self.who, audience, **options
        )


class NetworkTestCase(TestCase):
    """An NRF, a Hub, a UDM, and a proxy, each behind its own server on this computer."""

    limit: RateLimit | None = None
    policy = SubscriberPolicy()

    def setUp(self) -> None:
        self.tokens: dict[tuple[NfIdentity, str], str] = {}
        self.links: dict[tuple[NfIdentity | Holder, int], Any] = {}
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.authority = LabCertificateAuthority()
        (self.folder / "ca.pem").write_bytes(self.authority.certificate_pem)
        self.revoked = self.folder / "revoked.pem"
        self.revoked.write_bytes(self.authority.revocation_list())
        self.holders = {
            who.instance_id: Holder(self.folder, self.authority, who)
            for who in (NRF, HUB, AMF, AMF_2, SMF, UDM, SCP, AUSF)
        }
        self.audit = AuditLog(self.folder / "audit.jsonl", b"k" * 32)
        self.nrf_pem = new_key()[0]
        self.nrf_key = jws.Es256Key(self.nrf_pem, "nrf-key")
        self.start_producer()
        self.start_nrf()
        for who in (AMF, AMF_2, SMF, UDM, SCP, AUSF):
            self.assertEqual(self.register(who).status, 201)
        self.attach(AMF, SUPI)
        self.attach(AMF_2, SUPI_2)
        self.hub = NfTrustController(
            sba_service.RemoteNrf(self.client(HUB, NRF)), self.audit,
            NfTrustPolicy(automatic_types=frozenset({"AMF"})),
        )
        self.baseline = SignalingBaseline.learn([10] * 20, [0] * 20, {("UDM", SDM)})
        self.start_proxy()

    def start_nrf(self, port: int = 0) -> None:
        """Start the NRF. The tests of the C++ version start another program here."""
        self.nrf = LabNrf(
            NRF, self.nrf_key, self.audit, PROFILES, callers=self.callers("NRF"),
            store=IsolationStore(self.folder / "isolated.db"),
        )
        self.notifier = sba_service.StatusNotifier({UDM.instance_id: self.client(NRF, UDM)}, 0.05)
        self.addCleanup(self.notifier.close)
        self.nrf_server = self.serve(NRF, sba_service.NrfService(
            self.nrf, HUB.instance_id,
            lambda name: self.notifier.resend(name, self.nrf.isolated),
        ).handle, port=port)

    def nrf_log(self) -> Path:
        """Return the file with the NRF's decisions."""
        return self.folder / "audit.jsonl"

    def start_producer(self, port: int = 0) -> None:
        """Start the UDM. The tests of the C++ version start another program here."""
        self.producer = LabProducer(
            UDM_PROFILE, NRF.instance_id, {self.nrf_key.kid: self.nrf_key.public}, self.audit,
            callers=self.callers("UDM"),
        )
        self.udm_server = self.serve(UDM, udm_service.UdmService(
            self.producer, NRF.instance_id, SubscriberRegister(self.policy), CONTENTS,
        ).handle, port=port)

    def start_proxy(self) -> None:
        """Start the proxy in front of the UDM and the NRF."""
        self.scp = LabScp(
            SCP, SignalingWatch({"AMF": self.baseline, "SMF": self.baseline}),
            self.hub.report, self.limit,
        )
        service = sba_service.ScpService(self.scp, NRF.instance_id, {
            ROOT: ("UDM", lambda: self.client(SCP, UDM)),
            "https://nrf.example": ("NRF", lambda: self.client(SCP, NRF)),
        })
        self.addCleanup(service.close)
        self.scp_server = self.serve(SCP, service.handle)

    def callers(self, own_type: str) -> CallerCheck:
        return CallerCheck(
            own_type, proxies={SCP.instance_id}, verify_proof=nf_certificates.ProofVerifier(
                self.authority.certificate_pem, self.revoked.read_bytes
            ),
        )

    def serve(self, who: NfIdentity, handler: Any, **options: Any) -> Any:
        context = self.holders[who.instance_id].context(server=True, revoked=self.revoked)
        server = Http2Server(handler, context, **options).start()
        self.addCleanup(server.close)
        return server

    def client(self, who: NfIdentity | Holder, target: NfIdentity, **options: Any) -> Any:
        server = {
            NRF.instance_id: lambda: self.nrf_server, UDM.instance_id: lambda: self.udm_server,
            SCP.instance_id: lambda: self.scp_server,
        }[target.instance_id]()
        return self.connect(who, server.port, target.instance_id, **options)

    def connect(
        self, who: NfIdentity | Holder, port: int, server_id: str, **options: Any
    ) -> Any:
        holder = who if isinstance(who, Holder) else self.holders[who.instance_id]
        client = Http2Client(
            "127.0.0.1", port, holder.context(server=False), server_id, **options
        )
        self.addCleanup(client.close)
        return client

    def raw(self, who: NfIdentity, port: int) -> tuple[ssl.SSLSocket, Any]:
        """Return a connection that lets a test break the rules."""
        context = self.holders[who.instance_id].context(server=False)
        link = context.wrap_socket(
            socket.create_connection(("127.0.0.1", port), 5), server_hostname="localhost"
        )
        self.addCleanup(link.close)
        link.settimeout(5)
        state = h2.connection.H2Connection(h2.config.H2Configuration(header_encoding="utf-8"))
        state.initiate_connection()
        link.sendall(state.data_to_send())
        return link, state

    def register(self, who: NfIdentity, **changes: Any) -> Any:
        profile = {
            "nfInstanceId": who.instance_id, "nfType": who.nf_type, "nfStatus": "REGISTERED",
            **changes,
        }
        return self.link(who, NRF).request(
            "PUT", f"/nnrf-nfm/v1/nf-instances/{who.instance_id}", {}, json.dumps(profile).encode()
        )

    def ask(self, who: NfIdentity = AMF, scope: str = SDM, **changes: Any) -> Any:
        """Ask the NRF for a token."""
        request = sba_service.token_request(who, "UDM", scope, "1-0000a1", **changes)
        return self.link(who, NRF).request(*request)

    def token(self, who: NfIdentity = AMF, scope: str = SDM) -> str:
        answer = self.ask(who, scope)
        self.assertEqual(answer.status, 200, answer.body)
        return json.loads(answer.body)["access_token"]

    def call(
        self, who: NfIdentity, method: str, path: str, body: Any = None,
        kind: str = "application/json", token: str | None = None,
    ) -> Any:
        """Send a request to the UDM, with a fresh token for the service in the path."""
        service = path.split("/")[1]
        if token is None:
            token = self.tokens.get((who, service)) or self.token(who, service)
            self.tokens[who, service] = token
        headers = {"authorization": f"Bearer {token}"}
        if body is not None:
            headers["content-type"] = kind
        data = body if isinstance(body, bytes) else b"" if body is None else json.dumps(body).encode()
        return self.link(who).request(method, path, headers, data)

    def link(self, who: NfIdentity | Holder, target: NfIdentity = UDM) -> Any:
        """Return an open connection. A new one each time would reach the limit."""
        key = who, (self.udm_server if target == UDM else self.nrf_server).port
        if key not in self.links:
            self.links[key] = self.client(who, target)
        return self.links[key]

    def event(self, age_s: float = 0.0, who: NfIdentity = AUSF, **changes: Any) -> dict[str, Any]:
        """Return the result of an authentication, as an AUSF reports it."""
        moment = datetime.fromtimestamp(time.time() - age_s, timezone.utc)
        return {
            "nfInstanceId": who.instance_id, "success": True, "authType": "5G_AKA",
            "timeStamp": moment.isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "servingNetworkName": NETWORK, **changes,
        }

    def authenticate(self, supi: str = SUPI, **changes: Any) -> Any:
        return self.call(AUSF, "POST", f"/nudm-ueau/v1/{supi}/auth-events", self.event(**changes))

    def claim(self, who: NfIdentity, supi: str = SUPI, access: str = "amf-3gpp-access", **changes: Any) -> Any:
        """Register an AMF as the one that serves a subscriber."""
        path = f"/nudm-uecm/v1/{supi}/registrations/{access}"
        return self.call(who, "PUT", path, {
            "amfInstanceId": who.instance_id, "guami": guami(who), "ratType": "NR",
            "deregCallbackUri": "https://amf.example/callback", "imsVoPs": "NON_HOMOGENEOUS_OR_UNKNOWN",
            **changes,
        })

    def purge(self, who: NfIdentity, supi: str = SUPI, access: str = "amf-3gpp-access", **changes: Any) -> Any:
        return self.call(
            who, "PATCH", f"/nudm-uecm/v1/{supi}/registrations/{access}",
            {"guami": guami(who), "purgeFlag": True, **changes}, "application/merge-patch+json",
        )

    def attach(self, who: NfIdentity, supi: str = SUPI) -> None:
        """A device authenticates, and an AMF then serves it."""
        self.assertEqual(self.authenticate(supi).status, 201)
        self.assertIn(self.claim(who, supi).status, (200, 201))

    def get(self, who: NfIdentity | Holder, token: str | None, path: str | None = None) -> Any:
        path = path or OWN_PATH.get(getattr(who, "instance_id", ""), PATH)
        headers = {} if token is None else {"authorization": f"Bearer {token}"}
        return self.link(who).request("GET", path, headers)

    def through_proxy(
        self, who: NfIdentity, token: str, proof: str | None, path: str | None = None, **more: str
    ) -> Any:
        path = path or OWN_PATH.get(who.instance_id, PATH)
        headers = {TARGET: ROOT, "authorization": f"Bearer {token}", **more}
        if proof is not None:
            headers[PROOF] = proof
        return self.client(who, SCP).request("GET", path, headers)

    def proof(self, who: NfIdentity, *audience: str, **options: Any) -> str:
        return self.holders[who.instance_id].proof(*audience, **options)

    def expect(self, answer: Any, status: int, cause: str | None = None) -> None:
        self.assertEqual(answer.status, status, answer.body)
        self.assertEqual(json.loads(answer.body).get("cause"), cause)
        self.assertEqual(answer.headers["content-type"], "application/problem+json")

    def producer_log(self) -> Path:
        """Return the file with the producer's decisions."""
        return self.folder / "audit.jsonl"

    def failure_is_reported(self) -> AbstractContextManager[object]:
        """A fault inside the producer must leave a trace for its operator."""
        return self.assertLogs("security_hub.hub.network_functions.http2", "ERROR")

    def last_reason(self) -> str:
        """Return the newest reason in the producer's log."""
        last = self.producer_log().read_text().splitlines()[-1]
        return str(json.loads(last)["reason"])


class NrfTests(NetworkTestCase):
    def test_a_token_has_the_fields_of_the_specification(self) -> None:
        answer = self.ask()
        self.assertEqual(answer.headers["cache-control"], "no-store")
        self.assertEqual(answer.headers["pragma"], "no-cache")
        body = json.loads(answer.body)
        self.assertEqual(
            {name: body[name] for name in ("token_type", "expires_in", "scope")},
            {"token_type": "Bearer", "expires_in": 120, "scope": SDM},
        )
        head, claims = jws.read(body["access_token"])
        self.assertEqual(head, {"alg": "ES256", "typ": "JWT", "kid": "nrf-key"})
        self.assertEqual(claims.pop("exp") - claims.pop("iat"), 120)
        self.assertEqual(claims, {
            "iss": NRF.instance_id, "sub": AMF.instance_id, "aud": "UDM", "scope": SDM,
            "consumerPlmnId": {"mcc": "001", "mnc": "01"},
            "producerPlmnId": {"mcc": "001", "mnc": "01"},
            "producerSnssaiList": [{"sst": 1, "sd": "0000a1"}],
        })

    def test_the_form_has_the_encoding_of_the_specification(self) -> None:
        _, _, headers, body = sba_service.token_request(AMF, "UDM", SDM, "1-0000a1")
        self.assertEqual(headers, {"content-type": "application/x-www-form-urlencoded"})
        fields = parse_qs(body.decode())
        self.assertEqual(json.loads(fields["targetSnssaiList"][0]), [{"sst": 1, "sd": "0000a1"}])

    def test_wrong_token_requests_get_the_errors_of_the_specification(self) -> None:
        for changes, error in list[Any]([
            ({"grant_type": "password"}, "unsupported_grant_type"),
            ({"nfInstanceId": SMF.instance_id}, "invalid_client"),
            ({"scope": UECM + " other"}, "invalid_scope"),
            ({"scope": "a  b"}, "invalid_request"),
            ({"targetSnssaiList": "[]"}, "invalid_request"),
            ({"targetSnssaiList": '[{"sst":true}]'}, "invalid_request"),
            ({"targetSnssaiList": '[{"sst":2}]'}, "invalid_scope"),
            ({"targetPlmn": '{"mcc":"999","mnc":"99"}'}, "unauthorized_client"),
            ({"targetPlmn": "5"}, "invalid_request"),
            ({"targetNfInstanceId": SMF.instance_id}, "invalid_scope"),
        ]):
            with self.subTest(changes=changes):
                answer = self.ask(**changes)
                self.assertEqual((answer.status, json.loads(answer.body)), (400, {"error": error}))
                self.assertEqual(answer.headers["cache-control"], "no-store")
        client, path = self.client(AMF, NRF), "/oauth2/token"
        form = {"content-type": "application/x-www-form-urlencoded"}
        for body in (b"", b"\xff", b"grant_type=client_credentials",
                     sba_service.token_request(AMF, "UDM", SDM, "1-0000a1")[3] + b"&scope=" + UECM.encode()):
            answer = client.request("POST", path, form, body)
            self.assertEqual(json.loads(answer.body), {"error": "invalid_request"})
        self.expect(client.request("POST", path, {"content-type": "application/json"}, b"{}"), 415)

    def test_the_producer_type_may_be_left_out_for_one_producer(self) -> None:
        method, path, headers, body = sba_service.token_request(
            AMF, "UDM", f"{SDM} {UECM}", "1-0000a1", targetNfInstanceId=UDM.instance_id
        )
        body = body.replace(b"&targetNfType=UDM", b"")
        answer = self.client(AMF, NRF).request(method, path, headers, body)
        token = json.loads(answer.body)["access_token"]
        self.assertEqual(jws.read(token)[1]["aud"], [UDM.instance_id])
        self.assertEqual(self.get(AMF, token).status, 200)

    def test_discovery(self) -> None:
        def discover(**changes: str) -> Any:
            fields = {"target-nf-type": "UDM", "requester-nf-type": "AMF", "service-names": SDM,
                      "snssais": f"[{SNSSAI}]", **changes}
            query = sba_service.urlencode({k: v for k, v in fields.items() if v})
            return self.client(AMF, NRF).request("GET", f"/nnrf-disc/v1/nf-instances?{query}")

        found = json.loads(discover().body)
        self.assertEqual([item["nfInstanceId"] for item in found["nfInstances"]], [UDM.instance_id])
        self.assertEqual(found["validityPeriod"], 120)
        self.assertEqual(json.loads(discover(**{"target-nf-type": "PCF"}).body)["nfInstances"], [])
        for missing in ("requester-nf-type", "target-nf-type"):
            self.expect(discover(**{missing: ""}), 400, "MANDATORY_IE_INCORRECT")
        # Without a slice, any slice of the consumer counts. A wrong one is still refused
        self.assertEqual(json.loads(discover(snssais="").body), found)
        self.expect(discover(snssais="[]"), 400, "MANDATORY_IE_INCORRECT")
        self.expect(discover(snssais='[{"sst":2}]'), 403, "ACCESS_TOKEN_CLAIM_MISMATCH")

    def test_a_found_function_can_be_reached(self) -> None:
        """TS 29.510 table 6.1.6.2.2-1: a profile has an address, and a name for https."""
        def find(services: str) -> Any:
            query = sba_service.urlencode({
                "target-nf-type": "UDM", "requester-nf-type": "AMF", "service-names": services,
            })
            answer = self.client(AMF, NRF).request("GET", f"/nnrf-disc/v1/nf-instances?{query}")
            return json.loads(answer.body)["nfInstances"]

        found, = find(f"{SDM} {UECM} {SDM}")
        self.assertEqual(found["fqdn"], "udm.example")
        self.assertEqual([
            (item["serviceName"], item["scheme"], item["fqdn"], item["ipEndPoints"], item["versions"])
            for item in found["nfServices"]
        ], [
            (name, "https", "udm.example", [{"port": 8443}],
             [{"apiVersionInUri": uri, "apiFullVersion": full}])
            for name, uri, full in ((SDM, "v2", "2.3.0"), (UECM, "v1", "1.0.0"))
        ])
        self.assertEqual(find(UEAU), [])  # Its address is not told to a type that may not use it

    def test_a_token_without_a_slice_holds_only_the_shared_ones(self) -> None:
        def ask(who: NfIdentity, service: str, **more: str) -> Any:
            method, path, headers, body = sba_service.token_request(who, "UDM", service, "1-0000a1", **more)
            start, end = body.split(b"&targetSnssaiList=")
            return self.client(who, NRF).request(
                method, path, headers, start + b"".join(b"&" + x for x in end.split(b"&")[1:]))

        token = json.loads(ask(AMF, SDM).body)["access_token"]
        self.assertEqual(jws.read(token)[1]["producerSnssaiList"], [{"sst": 1, "sd": "0000a1"}])
        self.assertEqual(self.get(AMF, token).status, 200)
        self.expect(self.get(SMF, token), 403, "ACCESS_TOKEN_CLAIM_MISMATCH")
        # The other rules stay as they are
        self.assertEqual(json.loads(ask(SMF, UECM).body), {"error": "invalid_scope"})
        self.assertEqual(
            json.loads(ask(AMF, SDM, targetPlmn='{"mcc":"999","mnc":"99"}').body), {"error": "unauthorized_client"})

    def test_a_token_for_the_nrf_itself(self) -> None:
        def ask(who: NfIdentity = AMF, scope: str = "nnrf-disc", target: str = NRF.instance_id) -> Any:
            return self.client(who, NRF).request("POST", "/oauth2/token", self.FORM, sba_service.urlencode({
                "grant_type": "client_credentials", "nfInstanceId": who.instance_id,
                "nfType": who.nf_type, "targetNfType": "NRF", "scope": scope, "targetNfInstanceId": target,
            }).encode())

        for scope in ("nnrf-disc", "nnrf-nfm", "nnrf-nfm nnrf-disc"):
            token = json.loads(ask(scope=scope).body)["access_token"]
            claims = jws.read(token)[1]
            self.assertEqual((claims["aud"], claims["scope"]), ([NRF.instance_id], scope))
            self.assertNotIn("producerSnssaiList", claims)
            # It has no use at another function
            self.expect(self.get(AMF, token), 403, "ACCESS_TOKEN_CLAIM_MISMATCH")
        for wrong in (ask(scope=SDM), ask(scope=f"nnrf-disc {SDM}"), ask(target=UDM.instance_id)):
            self.assertEqual(json.loads(wrong.body), {"error": "invalid_scope"})
        self.assertEqual(json.loads(ask(HUB).body), {"error": "unauthorized_client"})
        self.control("PUT", AMF_2.instance_id)
        self.assertEqual(json.loads(ask(AMF_2).body), {"error": "unauthorized_client"})

    def test_a_function_manages_only_itself(self) -> None:
        client, base = self.client(SMF, NRF), "/nnrf-nfm/v1/nf-instances/"
        self.expect(client.request("DELETE", base + AMF.instance_id), 403)
        self.expect(client.request("PUT", base + AMF.instance_id, {}, b"{}"), 403)
        self.expect(self.register(SMF, nfType="AMF"), 400, "MANDATORY_IE_INCORRECT")
        self.assertEqual(client.request("DELETE", base + SMF.instance_id).status, 204)
        self.assertEqual(json.loads(self.ask(SMF).body), {"error": "unauthorized_client"})
        self.expect(client.request("GET", "/other"), 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    FORM = {"content-type": "application/x-www-form-urlencoded"}

    def last_nrf_reason(self) -> str:
        return str(json.loads(self.nrf_log().read_text().splitlines()[-1])["reason"])

    def control(self, method: str, name: str, query: str = "", who: NfIdentity = HUB) -> Any:
        """Isolate a function or release it."""
        return self.client(who, NRF).request(method, f"/lab-isolation/v1/functions/{name}{query}")

    def test_what_a_function_says_about_itself_must_fit_its_certificate(self) -> None:
        """TS 33.501 clause 13.4.1.1.2: the NRF shall verify type and network."""
        wrong: Any = ({"nfType": "SMF"}, {"nfType": "amf"}, {"requesterPlmn": '{"mcc":"002","mnc":"02"}'})
        for changes in wrong:
            with self.subTest(changes=changes):
                answer = self.ask(**changes)
                self.assertEqual((answer.status, json.loads(answer.body)), (400, {"error": "invalid_client"}))
                self.assertEqual(self.last_nrf_reason(), "claims_do_not_match_certificate")
        self.assertEqual(self.ask(requesterPlmn='{"mcc":"001","mnc":"01"}').status, 200)
        for bad in ("5", '{"mcc":"001"}', '{"mcc":"1","mnc":"01"}', '{"mcc":1,"mnc":1}',
                    '{"mcc":"001","mnc":"01","x":1}', '{"mcc":"\u0660\u0660\u0661","mnc":"01"}'):
            for name in ("requesterPlmn", "targetPlmn"):
                self.assertEqual(json.loads(self.ask(AMF, **{name: bad}).body), {"error": "invalid_request"})
        query = sba_service.urlencode({
            "target-nf-type": "UDM", "requester-nf-type": "SMF", "service-names": SDM, "snssais": SNSSAI,
        })
        self.expect(self.client(AMF, NRF).request("GET", f"/nnrf-disc/v1/nf-instances?{query}"), 403)

    def test_registering_again_and_wrong_profiles(self) -> None:
        self.assertEqual(self.register(AMF).status, 200)
        self.client(AMF, NRF).request("DELETE", f"/nnrf-nfm/v1/nf-instances/{AMF.instance_id}")
        self.assertEqual(json.loads(self.ask().body), {"error": "unauthorized_client"})
        answer = self.register(AMF)
        self.assertEqual(answer.status, 201)
        self.assertEqual(answer.headers["location"], f"/nnrf-nfm/v1/nf-instances/{AMF.instance_id}")
        for changes in list[Any]([
            {"nfInstanceId": SMF.instance_id}, {"nfType": None}, {"nfStatus": "SUSPENDED"}, {"nfStatus": True},
        ]):
            self.expect(self.register(AMF, **changes), 400, "MANDATORY_IE_INCORRECT")
        client, path = self.client(AMF, NRF), f"/nnrf-nfm/v1/nf-instances/{AMF.instance_id}"
        for body in (b"", b"[]", b"5", b"\xff", b'{"nfType":"AMF","nfType":"AMF"}', b"\xef\xbb\xbf{}"):
            self.expect(client.request("PUT", path, {}, body), 400, "MANDATORY_IE_INCORRECT")
        self.expect(client.request("GET", path), 405)
        # A valid certificate alone does not make a function known to the operator
        self.expect(self.register(HUB), 403)
        self.assertEqual(self.last_nrf_reason(), "function_not_enrolled")
        self.expect(self.client(HUB, NRF).request(
            "DELETE", f"/nnrf-nfm/v1/nf-instances/{HUB.instance_id}"), 403)

    def test_a_function_cannot_raise_its_rights_when_it_registers(self) -> None:
        self.assertEqual(self.register(
            SMF, sNssais=[{"sst": 2}], nfServices=[{"serviceName": UECM}], allowedNfTypes=["SMF"],
        ).status, 200)
        self.assertEqual(json.loads(self.ask(SMF, UECM).body), {"error": "invalid_scope"})
        self.assertEqual(json.loads(self.ask(SMF, targetSnssaiList='[{"sst":2}]').body), {"error": "invalid_scope"})

    def test_paths_and_methods_that_do_not_exist(self) -> None:
        client, name = self.client(AMF, NRF), AMF.instance_id
        for method, path in (
            ("GET", "/oauth2/token"), ("POST", "/oauth2/token/"), ("POST", "/x/../oauth2/token"),
            ("POST", "//x/oauth2/token"), ("POST", "/oauth2/token#x"), ("PUT", "/nnrf-disc/v1/nf-instances"),
            ("PUT", f"/nnrf-nfm/v1/nf-instances/{name.upper().replace('0', 'A')}"), ("PUT", "/nnrf-nfm/v1/nf-instances/"),
            ("PUT", f"/nnrf-nfm/v1/nf-instances/{name}/x"), ("PUT", f"/nnrf-nfm/v1/nf-instances/{name[:-1]}"),
            ("PUT", f"/nnrf-nfm/v2/nf-instances/{name}"), ("PUT", "/lab-isolation/v1/functions/x"),
        ):
            with self.subTest(path=path):
                self.expect(client.request(method, path, self.FORM), 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    def test_forms_that_can_be_read_in_two_ways(self) -> None:
        good = sba_service.token_request(AMF, "UDM", SDM, "1-0000a1")[3]
        client = self.client(AMF, NRF)
        self.assertEqual(client.request("POST", "/oauth2/token", self.FORM, good).status, 200)
        for body in (
            good + b"&x", good + b"&x=", good + b"&=1", good + b"&", b"&" + good, good + b"&x=%zz",
            good + b"&x=%4", good + b"&x=%ff", good + b"&nfType=AMF", good + b"&%6efType=SMF",
            good.replace(b"targetNfType=UDM", b"targetNfType=U%0ADM"),
            good.replace(b"targetNfType=UDM", b"targetNfType=" + b"U" * 65),
            good.replace(b"scope=nudm-sdm", b"scope=+nudm-sdm"), good.replace(b"scope=nudm-sdm", b"scope=a%0Ab"),
            good.replace(b"0000a1", b"0000a"), good.replace(b"sst%22%3A+1", b"sst%22%3A+256"),
            good.replace(b"sst%22%3A+1", b"sst%22%3A+1.0"), good.replace(b"sst%22%3A+1", b"sst%22%3A+-1"),
        ):
            with self.subTest(body=body):
                answer = client.request("POST", "/oauth2/token", self.FORM, body)
                self.assertEqual((answer.status, json.loads(answer.body)), (400, {"error": "invalid_request"}))

    def test_a_proxy_asks_for_a_consumer(self) -> None:
        def ask(who: NfIdentity, proof: str | None, consumer: NfIdentity = AMF) -> Any:
            method, path, headers, body = sba_service.token_request(consumer, "UDM", SDM, "1-0000a1")
            more = {} if proof is None else {PROOF: proof}
            return self.client(who, NRF).request(method, path, {**headers, **more}, body)

        answer = ask(SCP, self.proof(AMF, "NRF"))
        self.assertEqual(answer.status, 200, answer.body)
        self.assertEqual(jws.read(json.loads(answer.body)["access_token"])[1]["sub"], AMF.instance_id)
        self.expect(ask(SCP, None, SCP), 403, "CCA_VERIFICATION_FAILURE")
        self.assertEqual(self.last_nrf_reason(), "proof_missing")
        self.expect(ask(SCP, self.proof(AMF, "UDM")), 403, "CCA_VERIFICATION_FAILURE")
        self.assertEqual(self.last_nrf_reason(), "proof_for_another_audience")
        self.expect(ask(SCP, self.proof(AMF, "NRF", clock=lambda: time.time() - 60)), 403, "CCA_VERIFICATION_FAILURE")
        self.assertEqual(self.last_nrf_reason(), "proof_expired")
        for who, proof, code in (
            (AMF, self.proof(AMF, "NRF"), "unauthorized_client"),  # Only a proxy may forward
            (SCP, self.proof(SMF, "NRF"), "invalid_client"), (SCP, "x", "invalid_client"),
        ):
            self.assertEqual(json.loads(ask(who, proof).body), {"error": code})

    def test_isolation_and_its_limits(self) -> None:
        amf, amf_2, smf = AMF.instance_id, AMF_2.instance_id, SMF.instance_id

        def isolated(name: str, query: str = "") -> bool:
            answer = self.control("PUT", name, query)
            self.assertEqual(answer.status, 200, answer.body)
            return bool(json.loads(answer.body)["isolated"])

        self.assertFalse(isolated(smf))  # The last one of its type
        self.assertEqual(self.last_nrf_reason(), "limit_for_automatic_isolation")
        self.assertTrue(isolated(amf))
        self.assertTrue(isolated(amf))  # Again
        self.assertFalse(isolated(amf_2))  # Only one at a time without an operator
        self.assertTrue(isolated(amf_2, "?operator=true"))
        self.assertEqual(json.loads(self.ask().body), {"error": "unauthorized_client"})
        self.expect(self.register(AMF), 403)
        self.assertEqual(self.last_nrf_reason(), "function_isolated")
        self.assertEqual(self.control("DELETE", amf).status, 204)
        self.assertEqual(json.loads(self.ask().body), {"error": "unauthorized_client"})
        self.assertEqual(self.last_nrf_reason(), "function_not_registered")
        self.assertEqual(self.register(AMF).status, 201)
        self.token()
        unknown = "0000000f-0000-4000-8000-000000000000"
        for method in ("PUT", "DELETE"):
            self.expect(self.control(method, unknown), 400, "MANDATORY_IE_INCORRECT")
            self.expect(self.control(method, amf, "?operator=yes"), 400, "MANDATORY_IE_INCORRECT")
        self.expect(self.control("GET", amf), 405)
        self.token()

    def test_an_isolation_survives_a_restart(self) -> None:
        self.assertEqual(self.control("PUT", AMF.instance_id).status, 200)
        self.nrf_server.close()
        self.start_nrf()
        self.expect(self.register(AMF), 403)
        self.assertEqual(self.last_nrf_reason(), "function_isolated")
        self.assertEqual(self.control("DELETE", AMF.instance_id).status, 204)
        self.nrf_server.close()
        self.start_nrf()
        self.assertEqual(self.register(AMF).status, 201)

    def test_a_restarted_receiver_hears_of_isolations_again(self) -> None:
        """It has forgotten them, and a token from before would work again."""
        token = self.token()
        self.assertEqual(self.control("PUT", AMF.instance_id).status, 200)
        self.udm_server.close()
        self.start_producer(self.udm_server.port)
        self.assertIn(self.register(UDM).status, (200, 201))
        for _ in range(200):
            self.get(AMF, token)
            if self.last_reason() == "function_isolated":
                return
            time.sleep(0.02)
        self.fail("the UDM was not told")

    def test_no_token_without_an_audit_record(self) -> None:
        log = self.nrf_log()
        with log.open("a") as stream:
            stream.write("changed\n")
        answer = self.ask()
        self.assertEqual((answer.status, answer.body), (500, b""))

    def test_only_the_hub_isolates(self) -> None:
        path = f"/lab-isolation/v1/functions/{AMF.instance_id}"
        for who in (AMF, SMF, SCP):
            for method in ("PUT", "DELETE"):
                self.expect(self.client(who, NRF).request(method, path), 403)
                self.assertEqual(self.last_nrf_reason(), "not_the_hub")
        # The proxy shows its own certificate, so nobody can use it to look like the Hub
        answer = self.client(HUB, SCP).request("PUT", path, {TARGET: "https://nrf.example"})
        self.expect(answer, 403)
        self.token()


class ProducerTests(NetworkTestCase):
    def test_a_good_request_gets_the_data(self) -> None:
        answer = self.get(AMF, self.token())
        self.assertEqual((answer.status, json.loads(answer.body)), (200, CONTENTS["am-data"]))

    def test_refusals_have_the_form_of_the_specification(self) -> None:
        good = self.token()
        head, claims, signature = good.split(".")
        realm = f'Bearer realm="/{SDM}"'
        for token in (None, ""):
            answer = self.get(AMF, token)
            self.expect(answer, 401)
            self.assertEqual(answer.headers["www-authenticate"], realm)
        for bad in (f"{head}.{claims}.{signature[::-1]}", "x", f"{head}.{claims}."):
            answer = self.get(AMF, bad)
            self.expect(answer, 401)
            self.assertEqual(
                answer.headers["www-authenticate"], f'{realm}, error="invalid_token"'
            )
        self.expect(self.get(SMF, good), 403, "ACCESS_TOKEN_CLAIM_MISMATCH")
        self.assertEqual(self.last_reason(), "token_of_another_function")
        answer = self.get(AMF, good, REGISTRATION_PATH)
        self.expect(answer, 403)
        self.assertEqual(
            answer.headers["www-authenticate"],
            f'Bearer realm="/{UECM}", error="insufficient_scope", scope="{UECM}"',
        )
        session = self.token(SMF)
        for query in ("", "?", "?single-nssai=", "?single-nssai=1", QUERY + "&" + QUERY[1:],
                      "?single-nssai=%7B%22sst%22%3A256%7D", "?single-nssai=%zz", "?x"):
            answer = self.get(SMF, session, SESSION_PATH.split("?")[0] + query)
            self.expect(answer, 400, "MANDATORY_QUERY_PARAM_INCORRECT")
        self.expect(self.get(SMF, session, SESSION_PATH.replace("0000a1", "0000a2")), 403,
                    "ACCESS_TOKEN_CLAIM_MISMATCH")
        self.expect(self.get(AMF, good, PATH.replace("am-data", "smf-select-data")), 404, "DATA_NOT_FOUND")
        self.expect(self.get(AMF, good, "/npcf/v1"), 404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")

    def test_nothing_is_served_without_an_audit_record(self) -> None:
        token = self.token()
        with self.producer_log().open("a") as stream:
            stream.write("changed\n")
        with self.failure_is_reported():
            answer = self.get(AMF, token)
        self.assertEqual((answer.status, answer.body), (500, b""))


class ProxyTests(NetworkTestCase):
    def test_a_request_through_the_proxy_with_the_consumers_proof(self) -> None:
        proof = self.proof(AMF, "NRF", "UDM")
        method, path, headers, body = sba_service.token_request(AMF, "UDM", SDM, "1-0000a1")
        answer = self.client(AMF, SCP).request(
            method, path, {**headers, TARGET: "https://nrf.example", PROOF: proof}, body
        )
        self.assertEqual(answer.status, 200, answer.body)
        token = json.loads(answer.body)["access_token"]
        answer = self.through_proxy(AMF, token, proof)
        self.assertEqual((answer.status, json.loads(answer.body)), (200, CONTENTS["am-data"]))
        self.expect(self.through_proxy(AMF, token, None), 403, "CCA_VERIFICATION_FAILURE")

    def test_the_caller_cannot_choose_any_other_target(self) -> None:
        for target in ("https://127.0.0.1:22", ROOT + ":1", ROOT + "@other", "", "file:///etc"):
            answer = self.through_proxy(AMF, "", None, **{TARGET: target})
            self.expect(answer, 400, "MANDATORY_IE_INCORRECT")

    def test_stolen_and_forged_proofs_are_refused(self) -> None:
        token, stolen = self.token(), self.proof(AMF, "UDM")
        self.expect(self.through_proxy(SMF, token, stolen), 403, "CCA_VERIFICATION_FAILURE")
        # Its own proof with the token of another function
        self.expect(
            self.through_proxy(SMF, token, self.proof(SMF, "UDM")), 403, "TOKEN_CCA_MISMATCH"
        )
        stranger = LabCertificateAuthority()
        amf = self.holders[AMF.instance_id]
        smf = self.holders[SMF.instance_id]
        now = int(time.time())
        claims = {"sub": AMF.instance_id, "iat": now, "exp": now + 5, "aud": ["UDM"]}
        der = base64.b64encode(ssl.PEM_cert_to_DER_cert(amf.certificate.decode())).decode()
        for proof, reason in (
            (self.proof(AMF, "SMF"), "proof_for_another_audience"),
            (self.proof(AMF, "UDM", lifetime_s=60), "proof_lasts_too_long"),
            (self.proof(AMF, "UDM", clock=lambda: time.time() - 60), "proof_expired"),
            (Holder(self.folder, stranger, AMF).proof("UDM"), "proof_not_authentic"),
            # The name of one function with the certificate of another
            (nf_certificates.sign_with_certificate(smf.key, smf.certificate, AMF, {"UDM"}),
             "proof_for_another_function"),
            (jws.sign(claims, smf.key, x5c=[der]), "proof_not_authentic"),
            (jws.sign(claims, amf.key), "proof_without_certificate"),
            (jws.sign(claims, amf.key, x5u="https://127.0.0.1/"), "proof_without_certificate"),
            (jws.sign(claims, amf.key, x5c=[der, der]), "proof_without_certificate"),
            (jws.sign(claims, amf.key, x5c=["AAAA"]), "proof_not_authentic"),
            (jws.sign(claims, amf.key, x5c=[5]), "proof_not_authentic"),
        ):
            with self.subTest(reason=reason):
                self.expect(self.through_proxy(AMF, token, proof), 403, "CCA_VERIFICATION_FAILURE")
                self.assertEqual(self.last_reason(), reason)

    def verify(self, proof: str, revoked: bytes | None = None) -> None:
        nf_certificates.ProofVerifier(
            self.authority.certificate_pem, None if revoked is None else lambda: revoked
        )(proof)

    def test_the_certificate_in_a_proof_must_be_valid_and_for_signing(self) -> None:
        good = self.proof(AMF, "UDM")
        self.verify(good, self.authority.revocation_list())
        old = Holder(self.folder, self.authority, AMF, lifetime=timedelta(seconds=-2))
        with self.assertRaisesRegex(SbaError, "proof_certificate_expired"):
            self.verify(old.proof("UDM"))
        # The authority's own certificate is signed by the authority too
        key = self.authority._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        own = nf_certificates.sign_with_certificate(
            jws.Es256Key(key, "own"), self.authority.certificate_pem, AMF, {"UDM"}
        )
        with self.assertRaisesRegex(SbaError, "proof_certificate_not_for_signing"):
            self.verify(own)
        # An empty list from somebody with the same name must not hide a revocation
        forged = LabCertificateAuthority().revocation_list()
        with self.assertRaisesRegex(SbaError, "proof_revocation_list_not_valid"):
            self.verify(good, forged)

    def test_a_revoked_certificate_ends_both_ways_in(self) -> None:
        token, proof = self.token(), self.proof(AMF, "UDM")
        self.assertEqual(self.through_proxy(AMF, token, proof).status, 200)
        self.revoked.write_bytes(
            self.authority.revoke(self.holders[AMF.instance_id].certificate)
        )
        self.expect(self.through_proxy(AMF, token, proof), 403, "CCA_VERIFICATION_FAILURE")
        self.assertEqual(self.last_reason(), "proof_certificate_revoked")
        late = self.serve(UDM, lambda *_: Response(200))  # Loads the new list
        with self.assertRaises(OSError):
            self.connect(AMF, late.port, UDM.instance_id).request("GET", "/")
        self.assertEqual(
            self.connect(SMF, late.port, UDM.instance_id).request("GET", "/").status, 200
        )
        self.revoked.write_bytes(self.authority.revocation_list(timedelta(seconds=-4)))
        self.through_proxy(SMF, self.token(SMF), self.proof(SMF, "UDM"))
        self.assertEqual(self.last_reason(), "proof_revocation_list_not_valid")

    def test_forbidden_attempts_isolate_a_function_everywhere(self) -> None:
        """The whole way: proxy counts, Hub decides, NRF tells, producer refuses."""
        notifier = sba_service.StatusNotifier(
            {"udm": self.client(NRF, UDM), "scp": self.client(NRF, SCP)}
        )
        self.addCleanup(notifier.close)
        self.nrf.subscribe(notifier.isolation_changed)
        token, client = self.token(), self.client(AMF, SCP)
        for expected in ("review", "isolate"):
            for _ in range(6):
                answer = client.request("GET", REGISTRATION_PATH, {
                    TARGET: ROOT, "authorization": f"Bearer {token}",
                    PROOF: self.proof(AMF, "UDM"),
                })
                self.assertEqual(answer.status, 403)
            self.assertEqual(self.scp.finish_window()[AMF.instance_id][0].value, expected)
        self.assertTrue(notifier.wait())
        self.expect(self.get(AMF, token), 403)
        self.assertEqual(self.last_reason(), "function_isolated")
        self.expect(self.through_proxy(AMF, token, self.proof(AMF, "UDM")), 403)
        self.assertEqual(json.loads(self.ask().body), {"error": "unauthorized_client"})
        self.expect(self.register(AMF), 403)
        self.assertEqual(self.get(AMF_2, self.token(AMF_2)).status, 200)
        self.hub.release(AMF.instance_id, "alice")
        self.assertTrue(notifier.wait())
        self.assertEqual(self.register(AMF).status, 201)
        # It got its rights back, but not its subscribers
        self.expect(self.get(AMF, self.token()), 403)
        self.assertEqual(self.last_reason(), "subscriber_not_served")
        self.attach(AMF)
        self.assertEqual(self.get(AMF, self.token()).status, 200)

    def test_the_proxy_itself_stops_an_isolated_function(self) -> None:
        """The producer is not told, and gets no request."""
        notifier = sba_service.StatusNotifier({"scp": self.client(NRF, SCP)})
        self.addCleanup(notifier.close)
        token = self.token()
        self.assertEqual(
            self.through_proxy(AMF, token, self.proof(AMF, "UDM")).status, 200
        )
        before = self.producer_log().read_text().count(UDM.instance_id)
        notifier.isolation_changed(AMF.instance_id, True)
        self.assertTrue(notifier.wait())
        self.expect(self.through_proxy(AMF, token, self.proof(AMF, "UDM")), 403)
        self.assertEqual(self.producer_log().read_text().count(UDM.instance_id), before)
        self.assertEqual(self.get(AMF, token).status, 200)

    def test_the_proxy_passes_on_only_known_headers(self) -> None:
        seen: list[Any] = []

        def record(_caller: Any, request: Any) -> Response:
            seen.append(request.headers)
            return Response(200)

        self.scp_server.close()
        self.udm_server = self.serve(UDM, record)
        self.start_proxy()
        made_up = {"forwarded": "for=x", "x-forwarded-for": "x", "x-nf-id": AMF_2.instance_id}
        proof = self.proof(AMF, "UDM")
        self.assertEqual(self.through_proxy(AMF, "x", proof, PATH, **made_up).status, 200)
        self.assertEqual((seen[0][PROOF], seen[0]["authorization"]), (proof, "Bearer x"))
        self.assertFalse(set(made_up) & set(seen[0]))

    def test_only_the_nrf_can_send_notices(self) -> None:
        body = json.dumps({
            "event": "NF_DEREGISTERED",
            "nfInstanceUri": f"/nnrf-nfm/v1/nf-instances/{AMF_2.instance_id}",
        }).encode()
        path = "/lab-callback/v1/nf-status"
        for target in (UDM, SCP):
            self.expect(self.client(SMF, target).request("POST", path, {}, body), 403)
            for bad in (b"", b"[]", b'{"event":"x"}', body.replace(b"/nnrf", b"/x")):
                answer = self.client(NRF, target).request("POST", path, {}, bad)
                self.expect(answer, 400, "MANDATORY_IE_INCORRECT")
        self.assertEqual(self.get(AMF_2, self.token(AMF_2)).status, 200)

    def test_a_receiver_that_is_away_gets_the_newest_state_later(self) -> None:
        self.udm_server.close()
        notifier = sba_service.StatusNotifier(
            {"udm": self.client(NRF, UDM), "scp": self.client(NRF, SCP)}, retry_s=0.05
        )
        self.addCleanup(notifier.close)
        notifier.isolation_changed(AMF.instance_id, False)
        notifier.isolation_changed(AMF.instance_id, True)
        self.assertFalse(notifier.wait(0.3))
        token = self.token()
        self.start_producer(self.udm_server.port)
        self.assertTrue(notifier.wait())
        self.expect(self.get(AMF, token), 403)

    def test_a_change_during_a_notice_is_not_lost(self) -> None:
        """A release while the isolation is still on its way must follow it."""
        port, seen = self.udm_server.port, []
        self.udm_server.close()
        if notifier := getattr(self, "notifier", None):  # The C++ NRF has its own inside
            self.nrf.subscribe(notifier.isolation_changed)
        arrived, go_on = threading.Event(), threading.Event()
        self.addCleanup(go_on.set)

        def slow(_caller: Any, request: Any) -> Any:
            notice = json.loads(request.body)
            if notice["nfInstanceUri"].endswith(AMF.instance_id):
                seen.append(notice["event"])
                if notice["event"] == "NF_DEREGISTERED":
                    arrived.set()
                    go_on.wait(5)
            return Response(204)

        self.udm_server = self.serve(UDM, slow, port=port)
        self.hub.isolate(AMF.instance_id, "alice")
        self.assertTrue(arrived.wait(5))
        self.hub.release(AMF.instance_id, "alice")
        go_on.set()
        for _ in range(200):
            if seen[-1] == "NF_REGISTERED":
                break
            time.sleep(0.02)
        self.assertEqual(seen[-2:], ["NF_DEREGISTERED", "NF_REGISTERED"])

    def test_an_unreachable_producer_is_no_refusal(self) -> None:
        token = self.token()
        self.udm_server.close()
        for _ in range(3):
            answer = self.through_proxy(AMF, token, self.proof(AMF, "UDM"))
            self.expect(answer, 504, "TARGET_NF_NOT_REACHABLE")
        self.assertEqual(self.scp.finish_window()[AMF.instance_id][1], ())


class RateTests(NetworkTestCase):
    limit = RateLimit(0.001, 2)

    def test_a_flood_gets_429_and_others_go_on(self) -> None:
        for _ in range(2):
            answer = self.through_proxy(AMF, self.token(), self.proof(AMF, "UDM"))
            self.assertEqual(answer.status, 200)
        answer = self.through_proxy(AMF, self.token(), self.proof(AMF, "UDM"))
        self.expect(answer, 429, "NF_CONGESTION_RISK")
        self.assertEqual(answer.headers["retry-after"], "1")
        self.assertEqual(self.through_proxy(SMF, self.token(SMF), self.proof(SMF, "UDM")).status, 200)


class CertificateTests(NetworkTestCase):
    def test_a_certificate_has_the_form_of_the_specification(self) -> None:
        certificate = x509.load_pem_x509_certificate(self.holders[AMF.instance_id].certificate)
        names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        self.assertEqual(
            names.get_values_for_type(x509.UniformResourceIdentifier),
            [f"urn:uuid:{AMF.instance_id}"],
        )
        self.assertIn(
            "nf-00000003.amf.5gc.mnc001.mcc001.3gppnetwork.org",
            names.get_values_for_type(x509.DNSName),
        )
        types = certificate.extensions.get_extension_for_oid(nf_certificates.NF_TYPES)
        self.assertFalse(types.critical)
        # Written by hand: a sequence of 5 bytes with the IA5String "AMF"
        self.assertEqual(getattr(types.value, "value"), b"\x30\x05\x16\x03AMF")
        self.assertEqual(nf_certificates.read_nf_identity(certificate), AMF)

    def test_networks_with_two_and_three_digits(self) -> None:
        for plmn in ("001-01", "310-410", "310-00"):
            who = NfIdentity(AMF.instance_id, "AMF", plmn)
            holder = Holder(self.folder, self.authority, who)
            certificate = x509.load_pem_x509_certificate(holder.certificate)
            self.assertEqual(nf_certificates.read_nf_identity(certificate), who)
        with self.assertRaises(ValueError):
            Holder(self.folder, self.authority, NfIdentity(AMF.instance_id, "AMF", "310-012"))

    def test_other_certificates_of_the_same_authority_are_refused(self) -> None:
        key, public = new_key()
        urn = x509.UniformResourceIdentifier(f"urn:uuid:{AMF.instance_id}")
        host = x509.DNSName("a.amf.5gc.mnc001.mcc001.3gppnetwork.org")
        other = x509.DNSName("a.amf.5gc.mnc002.mcc002.3gppnetwork.org")

        def types(value: bytes) -> list[Any]:
            return [x509.UnrecognizedExtension(nf_certificates.NF_TYPES, value)]

        good = types(b"\x30\x05\x16\x03AMF")
        for names, extensions in list[Any]([
            ([urn, host], []), ([host], good), ([urn], good), ([urn, urn, host], good),
            ([urn, host, other], good), ([x509.UniformResourceIdentifier("urn:uuid:x"), host], good),
            ([urn, host], types(b"")), ([urn, host], types(b"\x30\x00")),
            ([urn, host], types(b"\x30\x05\x16\x04AMF")), ([urn, host], types(b"\x30\x05\x0c\x03AMF")),
            ([urn, host], types(b"\x30\x0a\x16\x03AMF\x16\x03SMF")),
        ]):
            pem = self.authority.issue_function("x", "x", public, names, extensions)
            with self.subTest(names=names, extensions=extensions):
                with self.assertRaisesRegex(SbaError, "certificate_not_for_a_function"):
                    nf_certificates.read_nf_identity(x509.load_pem_x509_certificate(pem))
        # A device of the same authority passes TLS, but it is no network function
        device = self.holders[SMF.instance_id]
        device.paths[0].write_bytes(self.authority.issue("device-1", "device", public))
        device.paths[1].write_bytes(key)
        with self.assertRaises(OSError):
            self.get(device, "")


class ListenerTests(TestCase):
    """A closed server must never take a connection of the one that follows it."""

    def test_the_next_server_gets_every_connection(self) -> None:
        port = 0
        for number in range(200):
            taken: list[int] = []
            listener = http2.Listener("127.0.0.1", port)
            port = listener.port

            def serve(raw: socket.socket, number: int = number, taken: list[int] = taken) -> None:
                taken.append(number)
                raw.sendall(b"%d" % number)
                raw.close()

            listener.start(serve)
            with socket.create_connection(("127.0.0.1", port), 5) as link:
                self.assertEqual(link.recv(9), b"%d" % number)
            listener.close()
            thread = listener._thread
            assert thread
            self.assertFalse(thread.is_alive())
            self.assertEqual(taken, [number])

    def test_after_the_end_nobody_can_connect(self) -> None:
        listener = http2.Listener("127.0.0.1", 0)
        listener.start(lambda raw: raw.close())
        listener.close()
        listener.close()
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", listener.port), 1)
        http2.Listener("127.0.0.1", 0).close()  # Never started

    def test_a_failed_accept_does_not_end_the_server(self) -> None:
        """For example, the process has too many open files for a moment."""
        listener = http2.Listener("127.0.0.1", 0)
        self.addCleanup(listener.close)
        real, failures = listener._socket, [OSError(24, "too many open files")] * 3

        class Failing:
            def fileno(self) -> int:
                return real.fileno()

            def accept(self) -> Any:
                if failures:
                    raise failures.pop()
                return real.accept()

            def close(self) -> None:
                real.close()

        listener._socket = cast(Any, Failing())
        listener.start(lambda raw: (raw.sendall(b"x"), raw.close())[1])
        with socket.create_connection(("127.0.0.1", listener.port), 5) as link:
            self.assertEqual(link.recv(1), b"x")
        self.assertEqual(failures, [])


class Http2Tests(NetworkTestCase):
    """What a function may do to a server, and a server to a client."""

    def echo(self, _caller: NfIdentity, request: Any) -> Any:
        return Response(200, {}, request.body)

    def test_large_bodies_pass_in_both_directions(self) -> None:
        server = self.serve(UDM, self.echo)
        client = self.connect(AMF, server.port, UDM.instance_id)
        for size in (1, 16_384, 65_535, 65_536, 65_536, 65_536):
            body = bytes(range(256)) * (size // 256) + b"x" * (size % 256)
            self.assertEqual(client.request("POST", "/", {}, body), Response(
                200, {"content-length": str(size)}, body
            ))
        self.assertEqual(client.request("POST", "/", {}, b"x" * 65_537).status, 413)
        self.assertEqual(client.request("POST", "/", {}, b"x").body, b"x")

    def test_the_client_checks_who_answers(self) -> None:
        server = self.serve(SMF, self.echo)
        with self.assertRaisesRegex(OSError, "another function answered"):
            self.connect(AMF, server.port, UDM.instance_id).request("GET", "/")

    def test_connections_without_a_valid_certificate_are_refused(self) -> None:
        seen: list[object] = []
        server = self.serve(UDM, lambda *call: seen.append(call) or Response(200))
        stranger = Holder(self.folder, LabCertificateAuthority(), AMF)
        with self.assertRaises(OSError):
            self.connect(stranger, server.port, UDM.instance_id).request("GET", "/")
        without = ssl.create_default_context(cafile=str(self.folder / "ca.pem"))
        without.minimum_version = ssl.TLSVersion.TLSv1_3
        without.set_alpn_protocols(["h2"])
        with self.assertRaises(OSError), without.wrap_socket(
            socket.create_connection(("127.0.0.1", server.port), 5), server_hostname="localhost"
        ) as link:
            while link.recv(100):
                pass
            raise OSError("closed without an answer")
        self.assertEqual(seen, [])
        loose = self.holders[UDM.instance_id].context(server=True)
        loose.verify_mode = ssl.CERT_OPTIONAL
        with self.assertRaises(ValueError):
            Http2Server(self.echo, loose)

    def test_one_function_cannot_take_every_connection(self) -> None:
        server = self.serve(UDM, self.echo)
        clients = [
            self.connect(AMF, server.port, UDM.instance_id)
            for _ in range(http2.MAXIMUM_FOR_ONE + 1)
        ]
        for client in clients[:-1]:
            self.assertEqual(client.request("GET", "/").status, 200)
        with self.assertRaises(OSError):
            clients[-1].request("GET", "/")
        other = self.connect(SMF, server.port, UDM.instance_id)
        self.assertEqual(other.request("GET", "/").status, 200)
        clients[0].close()
        self.eventually(lambda: clients[-1].request("GET", "/").status == 200)

    def eventually(self, check: Callable[[], bool]) -> None:
        """The other side notices the end of a connection a moment later."""
        for _ in range(100):
            try:
                if check():
                    return
            except OSError:
                pass
            time.sleep(0.02)
        self.fail("it did not happen")

    def test_many_cancelled_requests_end_the_connection(self) -> None:
        calls: list[object] = []
        server = self.serve(UDM, lambda *call: calls.append(call) or Response(200))
        link, state = self.raw(AMF, server.port)
        start = time.monotonic()
        with self.assertRaises(OSError):
            for _ in range(500):
                stream = state.get_next_available_stream_id()
                state.send_headers(stream, [
                    (":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", "/"),
                ])
                state.reset_stream(stream)
                link.sendall(state.data_to_send())
                time.sleep(0.001)
            while link.recv(65_536):
                pass
            raise OSError("ended")
        self.assertLess(time.monotonic() - start, 4)  # Not only by a timeout
        self.assertEqual(calls, [])
        self.assertEqual(self.connect(SMF, server.port, UDM.instance_id).request("GET", "/").status, 200)

    def test_too_many_open_requests_end_the_connection(self) -> None:
        server = self.serve(UDM, self.echo)
        for count, survives in ((32, True), (33, False)):
            link, state = self.raw(AMF, server.port)
            for _ in range(count):  # They are begun and never finished
                state.send_headers(state.get_next_available_stream_id(), [
                    (":method", "POST"), (":scheme", "https"), (":authority", "x"), (":path", "/"),
                ])
            state.ping(b"12345678")
            link.sendall(state.data_to_send())
            answered = False
            while not answered and (data := link.recv(65_536)):
                answered = any(
                    isinstance(event, h2.events.PingAckReceived)
                    for event in state.receive_data(data)
                )
            self.assertEqual(answered, survives)

    def test_broken_input_does_not_stop_the_server(self) -> None:
        server = self.serve(UDM, self.echo)
        for data in (b"\0" * 100, b"\xff" * 100, b"GET / HTTP/1.1\r\n\r\n"):
            sent = time.monotonic()
            link, _ = self.raw(AMF, server.port)
            with self.assertRaises(OSError):  # It has to close the connection
                for _ in range(100):
                    link.sendall(data * 100)
                    time.sleep(0.001)
                while link.recv(65_536):
                    pass
                raise OSError("closed")
            self.assertLess(time.monotonic() - sent, 4)  # Not only by a timeout
        client = self.connect(AMF, server.port, UDM.instance_id)
        self.assertEqual(client.request("GET", "/").status, 200)
        with self.assertRaises(OSError):
            client.request("GET", "/", {"x": "y" * 40_000})
        self.assertEqual(client.request("GET", "/").status, 200)

    def test_an_idle_connection_ends_and_the_client_opens_a_new_one(self) -> None:
        server = self.serve(UDM, self.echo, idle_s=0.1)
        client = self.connect(AMF, server.port, UDM.instance_id)
        for _ in range(2):
            self.assertEqual(client.request("GET", "/").status, 200)
            time.sleep(0.3)

    def test_a_request_has_one_deadline_and_is_never_repeated(self) -> None:
        calls: list[object] = []
        release = threading.Event()
        self.addCleanup(release.set)

        def slow(*call: object) -> Any:
            calls.append(call)
            release.wait(5)
            return Response(200)

        server = self.serve(UDM, slow)
        client = self.connect(AMF, server.port, UDM.instance_id, timeout_s=0.3)
        start = time.monotonic()
        with self.assertRaises(OSError):
            client.request("GET", "/")
        self.assertLess(time.monotonic() - start, 2)
        self.assertEqual(len(calls), 1)

    def test_a_server_that_sends_too_much_or_too_slowly(self) -> None:
        server = self.serve(UDM, lambda *_: Response(200, {}, b"x" * 65_537))
        with self.assertRaisesRegex(OSError, "too long"):
            self.connect(AMF, server.port, UDM.instance_id).request("GET", "/")
        # This one keeps the connection busy and never answers
        listener = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(listener.close)
        context = self.holders[UDM.instance_id].context(server=True)

        def drip() -> None:
            with context.wrap_socket(listener.accept()[0], server_side=True) as link:
                state = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False))
                state.initiate_connection()
                for _ in range(40):
                    state.ping(b"12345678")
                    try:
                        link.sendall(state.data_to_send())
                    except OSError:
                        return
                    time.sleep(0.05)

        thread = threading.Thread(target=drip)
        thread.start()
        port, start = listener.getsockname()[1], time.monotonic()
        with self.assertRaises(OSError):
            self.connect(AMF, port, UDM.instance_id, timeout_s=0.3).request("GET", "/")
        self.assertLess(time.monotonic() - start, 1.5)
        thread.join()

    def test_a_connection_that_does_not_ask_for_http2_is_closed(self) -> None:
        server = self.serve(UDM, self.echo)
        holder = self.holders[AMF.instance_id]
        context = ssl.create_default_context(cafile=str(self.folder / "ca.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(*holder.paths)
        with context.wrap_socket(
            socket.create_connection(("127.0.0.1", server.port), 5), server_hostname="localhost"
        ) as link:
            self.assertEqual(link.recv(100), b"")

    def test_a_handler_sees_the_whole_request(self) -> None:
        seen: list[Any] = []
        server = self.serve(UDM, lambda *call: seen.append(call) or Response(204))
        self.connect(AMF, server.port, UDM.instance_id).request("POST", "/a?b", {"x-y": "z"}, b"c")
        (caller, request), = seen
        self.assertEqual(caller, AMF)
        self.assertEqual((request.method, request.path, request.body), ("POST", "/a?b", b"c"))
        self.assertEqual(request.headers["x-y"], "z")
        self.assertIsInstance(request, Request)

    def test_a_full_server_refuses_more_connections(self) -> None:
        with patch.object(http2, "MAXIMUM_CONNECTIONS", 1):
            server = self.serve(UDM, self.echo)
        first = self.connect(AMF, server.port, UDM.instance_id)
        self.assertEqual(first.request("GET", "/").status, 200)
        with self.assertRaises(OSError):
            self.connect(SMF, server.port, UDM.instance_id).request("GET", "/")
