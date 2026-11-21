# x402 Receipt Verifier

Verify signed payment receipts before granting access or recording spend.

This project sits between "an agent paid something" and "we trust that payment record". It checks:

- signature is valid
- receipt is for the expected resource
- amount matches the quoted price
- receipt is not expired
- nonce has not been seen before (basic replay protection)

It is meant as a building block for agent payment systems using x402-style payment flows.

## Why

When an agent handles paid API calls, keeping a receipt is not enough. You also need to verify the receipt was actually bound to the request you care about.

Without checks like this, you can run into:

- replayed receipts
- receipts used for a different endpoint
- stale receipts
- amount mismatches

## Install

`ash
python -m venv .venv
# windows: .venv\Scripts\activate
pip install -r requirements.txt
`

## Usage

### Python

`python
from receipt_verifier import ReceiptVerifier, InMemoryNonceStore

verifier = ReceiptVerifier(
    shared_secret="demo-secret",
    nonce_store=InMemoryNonceStore(),
    max_age_seconds=300,
)

receipt = {
    "resource": "/weather",
    "amount": "10000",
    "asset": "USDC",
    "network": "eip155:84532",
    "payTo": "0x1111111111111111111111111111111111111111",
    "nonce": "abc123",
    "issuedAt": 1760000000,
}

# signature = base64(payload).hmac-sha256(secret)
result = verifier.verify(
    receipt=receipt,
    signature="...",
    expected_resource="/weather",
    expected_amount="10000",
    expected_asset="USDC",
    now=1760000100,
)

print(result.ok, result.reason)
`

### CLI

`ash
python -m receipt_verifier verify --receipt receipt.json --signature "<sig>" --secret demo-secret --resource /weather --amount 10000 --asset USDC
`

## Receipt format (demo)

`json
{
  "resource": "/weather",
  "amount": "10000",
  "asset": "USDC",
  "network": "eip155:84532",
  "payTo": "0x1111111111111111111111111111111111111111",
  "nonce": "unique-nonce",
  "issuedAt": 1760000000
}
`

## Design notes

- Amounts are strings/integers in smallest units (no floats).
- Verification is strict about required fields.
- Nonce store is pluggable (in-memory for demo, can be swapped for Redis/DB).
- Signature scheme here is HMAC for learning. Real x402 deployments use wallet signatures / scheme-specific verification.

## Limitations

- Demo signature scheme (HMAC), not EIP-712 / real on-chain wallet verification.
- No facilitator settlement check.
- In-memory nonce store only survives process lifetime.

## License

MIT

## Roadmap

- [ ] TTL-based nonce cleanup
- [ ] SQLite / Redis nonce store
- [ ] adapter for real x402 facilitator verification
- [ ] CLI output as JSON
