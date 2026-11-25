from __future__ import annotations


class InMemoryNonceStore:
    """Tiny replay-protection store.

    Good enough for demos/tests. Real systems should use a shared DB/Redis with TTL.
    """

    def __init__(self):
        self._seen = set()

    def seen(self, nonce: str) -> bool:
        return nonce in self._seen

    def mark(self, nonce: str) -> None:
        self._seen.add(nonce)
