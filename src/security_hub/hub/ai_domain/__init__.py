#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Protection of the PS domain from AI agents that act through the AI domain.

An AI agent on a device or at an edge site can ask the AI domain for something, and the AI
domain then asks the network functions of the PS domain. ``gate.py`` stands between the two
and checks every request again. ``requests.py`` holds the request that an agent signs.

The AI domain is a proposal in the 6G studies of 3GPP, and its interfaces are not final. The
form of the request is therefore this project's own.
"""
