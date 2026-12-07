"""Public acceptance tests for the parameterised query exercise (surface level)."""

from __future__ import annotations

from sqlguard import STAGES, bind, classify, profile, rewrite, run_query, scan

TABLES = {
    "orders": {
        "columns": {
            "id": "int",
            "total": "int",
            "tenant_id": "int",
            "status": "text",
            "note": "text",
        }
    },
    "items": {"columns": {"id": "int", "order_id": "int", "sku": "text"}},
}


def policy(**over):
    base = {"tables": TABLES, "maxLimit": 100, "maxParams": 8}
    base.update(over)
    return base


def statement(**over):
    base = {
        "table": "orders",
        "columns": ["id", "total"],
        "filters": [
            {"column": "tenant_id", "op": "=", "value": 7},
            {"column": "status", "op": "=", "value": "paid"},
        ],
        "orderBy": [{"column": "total", "direction": "desc"}],
        "limit": 50,
    }
    base.update(over)
    return base


def bundle(**over):
    return {"statement": statement(**over), "policy": policy()}


def test_profile_and_compiled_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["operators"] == ["=", "<", ">", "<=", ">=", "like"]
    assert front["directions"] == ["asc", "desc"]
    assert front["text"] == 64

    out = run_query(bundle())
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["sql"] == (
        'SELECT "id", "total" FROM "orders" WHERE "tenant_id" = ? AND "status" = ?'
        ' ORDER BY "total" DESC LIMIT ?'
    )
    assert out["params"] == [7, "paid", 50]
    assert out["audit"][0]["placeholders"] == 3


def test_table_must_be_known_exactly():
    out = run_query(bundle(table="ord"))
    assert out["state"] == "rejected" and out["stage"] == "scan"
    assert out["reason"] == "malformed_statement"


def test_operator_injection_is_refused():
    out = run_query(bundle(filters=[{"column": "tenant_id", "op": "= 1 OR 1=1", "value": 7}]))
    assert out["state"] == "rejected" and out["stage"] == "classify"
    assert out["reason"] == "unknown_operator"


def test_boolean_is_not_an_integer():
    out = run_query(bundle(filters=[{"column": "tenant_id", "op": "=", "value": True}]))
    assert out["state"] == "rejected" and out["stage"] == "classify"
    assert out["reason"] == "type_mismatch"


def test_limit_upper_bound_is_inclusive():
    accepted = run_query(bundle(limit=100))
    assert accepted["state"] == "accepted"
    assert accepted["params"][-1] == 100

    refused = run_query(bundle(limit=101))
    assert refused["state"] == "rejected" and refused["stage"] == "rewrite"
    assert refused["reason"] == "bad_limit"