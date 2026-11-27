"""Codex ciclo 10, L3-6: chi e' tolto mentre la push e' in volo non scrive.

`push` legge partecipazione e sola lettura **fuori** dalla transazione di
`append`; la prova finge che la revoca arrivi in mezzo.
"""

from __future__ import annotations

import uuid

import test_crowding_plans as base
from test_audit_r93_r99 import _invite, _pull, _push
from test_crowding_plans import bearer, share, sign_in_as

from four_monkeys_api.operations import OperationKind

client = base.client
clock = base.clock
google = base.google
store = base.store


def test_una_revoca_fra_il_controllo_e_la_scrittura_vale(client, google, store, monkeypatch):
    a = sign_in_as(client, google, "a@example.invalid", "alfa")
    b = sign_in_as(client, google, "b@example.invalid", "beta")
    activity = str(uuid.uuid4())
    assert share(client, a, activity).status_code == 201
    _invite(client, a, activity, "beta")
    assert _pull(client, b, activity).status_code == 200

    a_id = client.get("/me", headers=bearer(a)).json()["user_id"]
    b_id = client.get("/me", headers=bearer(b)).json()["user_id"]
    read_only = store.is_read_only

    def revoked_meanwhile(activity_id, user_id):
        answer = read_only(activity_id, user_id)
        store.append(
            activity_id,
            op_id=str(uuid.uuid4()),
            actor_id=a_id,
            kind=OperationKind.member_revoked,
            payload={"user_tag": "beta"},
            now=base.NOW,
            subject_id=b_id,
        )
        return answer

    monkeypatch.setattr(store, "is_read_only", revoked_meanwhile)
    sent = _push(client, b, activity, OperationKind.member_joined, {"user_tag": "beta"}, b_id)

    assert sent.status_code == 404, sent.text
