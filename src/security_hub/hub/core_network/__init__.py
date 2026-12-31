#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Signaling between the Hub and the RAN and core: what arrives, and what is sent.

Read the files in this order:

1. ``messages``: reads and writes the 3GPP messages. No decision, no network code.
2. ``events``: what the Hub does with an event, and the HTTP/2 address that receives it.
3. ``aaa``: the RADIUS messages that give a slice and take it back.
4. ``eap`` and ``nas``: how a device proves itself, and the messages that carry the proof.
5. ``slice_authentication``: the Hub's decision whether a device gets a slice.
6. ``signaling``: joins all of this to a running ``HubService``.
7. ``lab_core``: a device, gNB, AMF, SMF, NWDAF, and NSSAAF that exchange these messages.

The way of a sign: gNB or core -> ``events`` -> incident or quarantine. The way to a
slice: device -> AMF -> NSSAAF -> ``slice_authentication``. The way of a withdrawal: Hub -> ``aaa`` -> NSSAAF
-> AMF -> gNB and device. The Hub never sends a command to the RAN. The design is in ``docs/design/security-hub-design.md``.
"""
