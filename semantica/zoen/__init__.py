"""Zoen integration boundary for Semantica intelligence outputs.

Semantica discovers and retrieves context. Zoen remains the sole authority for
operational identity, ontology activation, accepted state and external effects.
"""

from .bridge import ZoenBridge, canonical_sha256

__all__ = ["ZoenBridge", "canonical_sha256"]
