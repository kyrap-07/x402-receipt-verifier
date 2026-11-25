from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Any
import base64
import hashlib
import hmac
import json
import time


REQUIRED_FIELDS = {"resource", "amount", "asset", "network", "payTo", "nonce", "issuedAt"}


@dataclass
class VerificationResult:
    ok: bool
    reason: str
    checks: dict[str, bool]


def _canonical_payload(receipt: dict) -> str:
    # canonical json so signature is stable
    return json.dumps(receipt, separators=(",", ":"), sort_keys=True)


def sign_receipt(receipt: dict, secret: str) -> str:
    payload_b64 = base64.b64encode(_canonical_payload(receipt).encode()).decode()
    sig_hex = hmac.new(secret.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig_hex}"


class ReceiptVerifier:
    def __init__(self, shared_secret: str, nonce_store=None, max_age_seconds: int = 300):
        self.shared_secret = shared_secret
        self.nonce_store = nonce_store
        self.max_age_seconds = max_age_seconds

    def _sig_ok(self, receipt: dict, signature: str) -> bool:
        try:
            payload_b64, sig_hex = signature.split(".", 1)
        except ValueError:
            return False
        expected_payload_b64 = base64.b64encode(_canonical_payload(receipt).encode()).decode()
        if not hmac.compare_digest(payload_b64, expected_payload_b64):
            # allow signature over provided payload_b64 too (client-generated)
            pass
        expected = hmac.new(self.shared_secret.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig_hex):
            return False
        # also make sure payload matches the receipt object
        try:
            decoded = json.loads(base64.b64decode(payload_b64).decode())
        except Exception:
            return False
        return decoded == json.loads(_canonical_payload(receipt))

    def verify(
        self,
        *,
        receipt: dict[str, Any],
        signature: str,
        expected_resource: str,
        expected_amount: str | int,
        expected_asset: Optional[str] = None,
        expected_network: Optional[str] = None,
        expected_pay_to: Optional[str] = None,
        now: Optional[int] = None,
    ) -> VerificationResult:
        checks: dict[str, bool] = {}
        now = int(time.time()) if now is None else int(now)

        missing = REQUIRED_FIELDS - set(receipt.keys())
        checks["required_fields"] = len(missing) == 0
        if missing:
            return VerificationResult(False, f"missing fields: {sorted(missing)}", checks)

        checks["resource_match"] = receipt.get("resource") == expected_resource
        checks["amount_match"] = str(receipt.get("amount")) == str(expected_amount)
        checks["asset_match"] = True if expected_asset is None else receipt.get("asset") == expected_asset
        checks["network_match"] = True if expected_network is None else receipt.get("network") == expected_network
        checks["pay_to_match"] = True if expected_pay_to is None else receipt.get("payTo") == expected_pay_to

        issued_at = int(receipt.get("issuedAt", 0))
        age = now - issued_at
        checks["not_expired"] = 0 <= age <= self.max_age_seconds
        checks["not_from_future"] = age >= -30  # small clock skew allowance

        checks["signature_valid"] = self._sig_ok(receipt, signature)

        nonce = str(receipt.get("nonce"))
        if self.nonce_store is None:
            checks["nonce_unused"] = True
        else:
            checks["nonce_unused"] = not self.nonce_store.seen(nonce)

        # order matters for reason message
        for key in [
            "required_fields",
            "signature_valid",
            "resource_match",
            "amount_match",
            "asset_match",
            "network_match",
            "pay_to_match",
            "not_from_future",
            "not_expired",
            "nonce_unused",
        ]:
            if not checks.get(key, False):
                return VerificationResult(False, f"failed check: {key}", checks)

        # mark nonce only after all checks pass
        if self.nonce_store is not None:
            self.nonce_store.mark(nonce)

        return VerificationResult(True, "ok", checks)
