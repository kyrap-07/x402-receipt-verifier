from __future__ import annotations

import argparse
import json
from pathlib import Path

from .verifier import ReceiptVerifier, sign_receipt
from .nonce_store import InMemoryNonceStore


def cmd_sign(args):
    receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    print(sign_receipt(receipt, args.secret))


def cmd_verify(args):
    receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    verifier = ReceiptVerifier(shared_secret=args.secret, nonce_store=InMemoryNonceStore(), max_age_seconds=args.max_age)
    result = verifier.verify(
        receipt=receipt,
        signature=args.signature,
        expected_resource=args.resource,
        expected_amount=args.amount,
        expected_asset=args.asset,
        now=args.now,
    )
    print(json.dumps({"ok": result.ok, "reason": result.reason, "checks": result.checks}, indent=2))
    raise SystemExit(0 if result.ok else 1)


def main(argv=None):
    p = argparse.ArgumentParser(prog="receipt-verifier")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("sign", help="Sign a receipt JSON (demo HMAC)")
    s.add_argument("--receipt", required=True)
    s.add_argument("--secret", required=True)
    s.set_defaults(func=cmd_sign)

    v = sub.add_parser("verify", help="Verify a receipt JSON")
    v.add_argument("--receipt", required=True)
    v.add_argument("--signature", required=True)
    v.add_argument("--secret", required=True)
    v.add_argument("--resource", required=True)
    v.add_argument("--amount", required=True)
    v.add_argument("--asset")
    v.add_argument("--max-age", type=int, default=300)
    v.add_argument("--now", type=int)
    v.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
