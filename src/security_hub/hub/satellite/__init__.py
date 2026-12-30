#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Is the radio path of a device safe enough, on the ground (TN) or in orbit (NTN)?

``ntn`` holds the rules for encryption, keys, and links. ``orbit`` holds only the geometry
that they need: where a satellite is, and whether a claimed position fits the radio delay.
The design is in ``docs/design/ntn-security.md``.
"""
