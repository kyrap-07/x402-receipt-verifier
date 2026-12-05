from receipt_verifier import ReceiptVerifier, InMemoryNonceStore, sign_receipt
import time


def make_receipt():
    return {
        "resource": "/weather",
        "amount": "10000",
        "asset": "USDC",
        "network": "eip155:84532",
        "payTo": "0x1111111111111111111111111111111111111111",
        "nonce": "n-1",
        "issuedAt": 1760000000,
    }


def test_valid_receipt():
    receipt = make_receipt()
    sig = sign_receipt(receipt, "demo-secret")
    v = ReceiptVerifier("demo-secret", InMemoryNonceStore(), max_age_seconds=300)
    res = v.verify(receipt=receipt, signature=sig, expected_resource="/weather", expected_amount="10000", expected_asset="USDC", now=1760000100)
    assert res.ok, res.reason


def test_wrong_resource_rejected():
    receipt = make_receipt()
    sig = sign_receipt(receipt, "demo-secret")
    v = ReceiptVerifier("demo-secret", InMemoryNonceStore())
    res = v.verify(receipt=receipt, signature=sig, expected_resource="/joke", expected_amount="10000", now=1760000100)
    assert not res.ok
    assert res.reason == "failed check: resource_match"


def test_replay_rejected():
    receipt = make_receipt()
    sig = sign_receipt(receipt, "demo-secret")
    v = ReceiptVerifier("demo-secret", InMemoryNonceStore())
    ok1 = v.verify(receipt=receipt, signature=sig, expected_resource="/weather", expected_amount="10000", now=1760000100)
    ok2 = v.verify(receipt=receipt, signature=sig, expected_resource="/weather", expected_amount="10000", now=1760000101)
    assert ok1.ok
    assert not ok2.ok
    assert ok2.reason == "failed check: nonce_unused"


def test_expired_rejected():
    receipt = make_receipt()
    sig = sign_receipt(receipt, "demo-secret")
    v = ReceiptVerifier("demo-secret", InMemoryNonceStore(), max_age_seconds=60)
    res = v.verify(receipt=receipt, signature=sig, expected_resource="/weather", expected_amount="10000", now=1760001000)
    assert not res.ok
    assert res.reason == "failed check: not_expired"
