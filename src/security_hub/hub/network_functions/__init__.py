#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Zero trust between the network functions of a 5G core (AMF, SMF, UDM, ...).

Read the files in this order. Each one uses only those above it:

1. ``jws``: signed tokens, without any 5G rule.
2. ``sba``: the decisions of the NRF, the producer, and the Hub. No network code.
3. ``sba_proxy``: what the proxy (SCP) counts, and when that looks like an attack.
4. ``nf_certificates``: certificates that name a function, and proofs signed with them.
5. ``http2``: HTTP/2 over mutual TLS.
6. ``sba_service``: joins all of them to servers with the paths and errors of 3GPP.

``segment_filter`` is separate: it copies the NRF's list of allowed pairs into the kernel.
``native/`` has the producer and the proxy again in C++. The design is in
``docs/design/zero-trust-sba.md``.
"""
