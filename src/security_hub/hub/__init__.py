#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Lab versions of the Hub's policy engine, audit log, quarantine, and PS access.

``service.py`` receives every request and joins the folders:

- ``access``: quarantine, policy, and slices of a device.
- ``device``: AI agents on a device, and the kernel filter.
- ``satellite``: checks of ground and satellite paths.
- ``network_functions``: zero trust between the functions of the core.
- ``audit``: the record of all decisions.
- ``ai_domain``: AI agents that act on the PS domain through the 6G AI domain.
- ``response``: incidents, and the decision of a person about them.

``from security_hub.hub import ...`` offers the classes that a program normally needs.
"""

# The service is not imported here, so that nothing else pulls in network code.
# TODO: N4 - Add adapters for the NSSAAF, SMF, PCF, NRF, and NEF once Q1 is answered.
from .access.attestation import AttestationError, AttestationPolicy, AttestationService
from .ai_domain.gate import ActionRule, AiDomainGate, EnrolledAgent, HostKind
from .ai_domain.requests import AgentRequest, sign_request
from .audit.audit_log import (
    AuditLog,
    delete_archives,
    export_siem,
    verify_archives,
    verify_audit_log,
)
from .satellite.ntn import AccessPath, AccessPathMonitor, NtnPolicy, PathDecision
from .device.on_device import BootstrapAgent, PsDomainGateway, agent_subject
from .access.policy import AccessContext, AccessDecision, AccessOutcome, AccessPolicy
from .access.quarantine import DeviceState, QuarantineController
from .network_functions.sba import (
    CallerCheck,
    LabNrf,
    LabProducer,
    LabSepp,
    NfIdentity,
    NfProfile,
    NfTrustController,
    NfTrustPolicy,
    SbaError,
)
from .network_functions.sba_proxy import LabScp, SignalingBaseline, SignalingWatch
from .network_functions.subscribers import SubscriberPolicy, SubscriberRegister
from .access.slices import LabCore, RemoteSlices, SeveralWatchdogs, SliceControl, SliceWatchdog
from .audit.witness import AuditWitness, RemoteWitness

__all__ = [
    "AccessContext",
    "AccessDecision",
    "AccessOutcome",
    "AccessPath",
    "AccessPathMonitor",
    "AccessPolicy",
    "AttestationError",
    "AttestationPolicy",
    "AttestationService",
    "ActionRule",
    "AgentRequest",
    "AiDomainGate",
    "AuditLog",
    "AuditWitness",
    "BootstrapAgent",
    "CallerCheck",
    "DeviceState",
    "EnrolledAgent",
    "HostKind",
    "LabCore",
    "LabNrf",
    "LabProducer",
    "LabScp",
    "LabSepp",
    "NfIdentity",
    "NfProfile",
    "NfTrustController",
    "NfTrustPolicy",
    "NtnPolicy",
    "PathDecision",
    "PsDomainGateway",
    "QuarantineController",
    "RemoteSlices",
    "SeveralWatchdogs",
    "RemoteWitness",
    "SbaError",
    "SignalingBaseline",
    "SignalingWatch",
    "SubscriberPolicy",
    "SubscriberRegister",
    "SliceControl",
    "SliceWatchdog",
    "agent_subject",
    "sign_request",
    "delete_archives",
    "export_siem",
    "verify_archives",
    "verify_audit_log",
]
