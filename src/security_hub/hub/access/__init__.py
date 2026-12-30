#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Who may use the network, and on which slice.

A device passes through this folder in this order:

1. ``quarantine``: holds every new device, and remembers its state. Start reading here.
2. ``attestation``: checks the signed statement about the device's software.
3. ``policy``: turns identity, software, trust, and risk into allow, quarantine, or deny.
4. ``slices``: makes the 5G core follow the decision, also while the Hub is down.

Nothing here opens a network connection. ``hub/service.py`` receives the requests.
"""
