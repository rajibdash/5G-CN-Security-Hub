#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Device clearance: behavioral baseline, device agent, and core gateway.
Requires the optional ``clearance`` extra.

``device_agent`` creates a signed request, and ``core_gateway`` checks it. ``behavior`` gives the
trust score, ``certificates`` and ``post_quantum`` the cryptography. The Hub in ``hub/`` is the
newer and larger flow; it uses the certificates from here.
"""
