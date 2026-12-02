import json

from aerotriage.signing import Signer, verify_outbox


def outbox_files(pipe):
    return sorted(pipe.settings.outbox_dir.rglob("WI-*.json"))


def test_sign_and_verify_round_trip():
    s = Signer("secret")
    item = {"work_id": "WI-1", "fields": {"pnr": "X"}, "n": 1.5}
    signed = s.sign(item)
    assert s.verify(signed)
    assert "signature" not in item


def test_changing_any_field_or_the_secret_breaks_the_signature():
    s = Signer("secret")
    signed = s.sign({"work_id": "WI-1", "fields": {"pnr": "X"}})
    tampered = {**signed, "fields": {"pnr": "Y"}}
    assert not s.verify(tampered)
    assert not Signer("other").verify(signed)
    assert not s.verify({k: v for k, v in signed.items() if k != "signature"})


def test_every_work_item_in_a_batch_verifies(batch):
    pipe, _ = batch
    rows = verify_outbox(pipe.settings.outbox_dir, pipe.signer)
    assert rows and all(r["valid"] for r in rows)
    assert len(outbox_files(pipe)) >= 10


def test_editing_a_file_by_hand_is_detected(batch):
    pipe, _ = batch
    path = outbox_files(pipe)[0]
    original = path.read_text(encoding="utf-8")
    try:
        data = json.loads(original)
        data["fields"]["pnr"] = "HACKED"
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        rows = {r["id"]: r for r in verify_outbox(pipe.settings.outbox_dir, pipe.signer)}
        assert rows[data["work_id"]]["valid"] is False
    finally:
        path.write_text(original, encoding="utf-8")
    assert all(r["valid"] for r in verify_outbox(pipe.settings.outbox_dir, pipe.signer))


def test_work_items_carry_the_governance_fingerprint(batch):
    pipe, _ = batch
    data = json.loads(outbox_files(pipe)[0].read_text(encoding="utf-8"))
    assert data["fingerprint"] == pipe.fingerprint()
