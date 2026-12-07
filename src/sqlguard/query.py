"""Parameterised query compiler: identifiers, operators, values and placeholders."""

from __future__ import annotations

import hashlib
import re

ERROR = "query rejected"
STAGES = ("scan", "classify", "rewrite", "bind", "emit")
MAX_COLUMNS = 8
MAX_FILTERS = 8
MAX_ORDER = 2
MAX_TEXT = 64

OPS = ("=", "<", ">", "<=", ">=", "like")
DIRECTIONS = ("asc", "desc")
COLUMN = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")

STATEMENT_KEYS = ("table", "columns", "filters", "orderBy", "limit")
FILTER_KEYS = ("column", "op", "value")
ORDER_KEYS = ("column", "direction")
POLICY_KEYS = ("tables", "maxLimit", "maxParams")
BUNDLE_KEYS = ("statement", "policy")


def _fail():
    raise ValueError(ERROR)


def _stage_reject(state, stage, reason):
    """Build a rejection carrying only the stage prefix reached so far."""
    prefix = STAGES.index(stage) + 1
    return dict(
        state,
        stage=stage,
        stages=list(STAGES[:prefix]),
        decision="rejected",
        reason=reason,
    )


def profile():
    """Report the compiler vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "operators": list(OPS),
        "directions": list(DIRECTIONS),
        "columns": MAX_COLUMNS,
        "filters": MAX_FILTERS,
        "text": MAX_TEXT,
    }


def _rejected(stage, reason):
    prefix = STAGES.index(stage) + 1
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[:prefix]),
        "reason": reason,
        "sql": None,
        "params": [],
        "audit": [],
    }


def scan(statement, policy):
    """Validate the statement envelope and resolve the table."""
    if not isinstance(statement, dict) or set(statement) != set(STATEMENT_KEYS):
        _fail()
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        _fail()
    tables = policy["tables"]
    if not isinstance(tables, dict) or not tables:
        _fail()
    table = statement["table"]
    columns = statement["columns"]
    if not isinstance(table, str) or table not in tables:
        _fail()
    if not isinstance(columns, list) or not 1 <= len(columns) <= MAX_COLUMNS:
        _fail()
    known = set(tables[table]["columns"])
    for name in columns:
        if not isinstance(name, str) or COLUMN.match(name) is None or name not in known:
            _fail()
    filters = statement["filters"]
    order = statement["orderBy"]
    limit = statement["limit"]
    if not isinstance(filters, list) or len(filters) > MAX_FILTERS:
        _fail()
    if not isinstance(order, list) or len(order) > MAX_ORDER:
        _fail()
    if not isinstance(limit, int) or isinstance(limit, bool):
        _fail()
    return {
        "state": "scanned",
        "stage": "scan",
        "stages": [STAGES[0]],
        "table": table,
        "columns": list(columns),
        "filters": [dict(item) for item in filters],
        "orderBy": [dict(item) for item in order],
        "limit": limit,
        "params": [],
        "audit": [],
    }


def classify(state, policy):
    """Check operators, value types, duplicate filters and sort directions."""
    if state.get("stage") != "scan":
        return state
    types = policy["tables"][state["table"]]["columns"]
    filters = state["filters"]
    order = state["orderBy"]
    if not filters:
        return _stage_reject(state, "classify", "empty_filters")
    seen = set()
    for entry in filters:
        if not isinstance(entry, dict) or set(entry) != set(FILTER_KEYS):
            _fail()
        column = entry["column"]
        op = entry["op"]
        if not isinstance(column, str) or column not in types:
            return _stage_reject(state, "classify", "unknown_column")
        if column in seen:
            return _stage_reject(state, "classify", "duplicate_column")
        seen.add(column)
        if not isinstance(op, str) or op not in OPS:
            return _stage_reject(state, "classify", "unknown_operator")
        value = entry["value"]
        if types[column] == "int":
            if not isinstance(value, int) or isinstance(value, bool):
                return _stage_reject(state, "classify", "type_mismatch")
        else:
            if (
                not isinstance(value, str)
                or len(value) > MAX_TEXT
                or CONTROL.search(value) is not None
            ):
                return _stage_reject(state, "classify", "type_mismatch")
    for entry in order:
        if not isinstance(entry, dict) or set(entry) != set(ORDER_KEYS):
            _fail()
        if entry["column"] not in types:
            return _stage_reject(state, "classify", "unknown_column")
        if entry["direction"] not in DIRECTIONS:
            return _stage_reject(state, "classify", "unknown_direction")
    return dict(state, stage="classify", stages=list(STAGES[:2]), decision="accepted")


def rewrite(state, policy):
    """Render the SQL text with positional placeholders."""
    if state.get("stage") != "classify":
        return state
    limit = state["limit"]
    top = policy["maxLimit"]
    if not 1 <= limit <= top:
        return _stage_reject(state, "rewrite", "bad_limit")
    columns = ", ".join('"%s"' % name for name in state["columns"])
    sql = 'SELECT %s FROM "%s"' % (columns, state["table"])
    filters = state["filters"]
    if filters:
        parts = ['"%s" %s ?' % (item["column"], item["op"].upper() if item["op"] == "like" else item["op"])
                 for item in filters]
        sql += " WHERE " + " AND ".join(parts)
    if state["orderBy"]:
        clause = ", ".join(
            '"%s" %s' % (item["column"], item["direction"].upper()) for item in state["orderBy"]
        )
        sql += " ORDER BY " + clause
    sql += " LIMIT ?"
    return dict(state, stage="rewrite", stages=list(STAGES[:3]), decision="accepted", sql=sql)


def bind(state):
    """Bind the parameters in the order the placeholders appear."""
    if state.get("stage") != "rewrite":
        return state
    params = [item["value"] for item in state["filters"]]
    params.append(state["limit"])
    if len(params) != state["sql"].count("?"):
        _fail()
    return dict(state, stage="bind", stages=list(STAGES[:4]), decision="accepted", params=params)


def emit(bound):
    """Emit the compiled statement for execution."""
    if bound.get("stage") != "bind":
        return bound
    if bound["decision"] != "accepted":
        return _rejected("bind", bound["reason"])
    digest = hashlib.sha256(bound["sql"].encode("utf-8")).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "parameterised",
        "sql": bound["sql"],
        "params": list(bound["params"]),
        "audit": [{"placeholders": len(bound["params"]), "digest": digest}],
    }


def run_query(bundle):
    """Drive scan, classify, rewrite, bind and emit with stage rollback."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("scan", "malformed_bundle")
    policy = bundle["policy"]
    if not isinstance(policy, dict) or set(policy) != set(POLICY_KEYS):
        return _rejected("scan", "malformed_policy")
    try:
        state = scan(bundle["statement"], policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("scan", "malformed_statement")
    try:
        state = classify(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("classify", "malformed_filter")
    if state["decision"] != "accepted":
        return _rejected("classify", state["reason"])
    try:
        state = rewrite(state, policy)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("rewrite", "malformed_rewrite")
    if state["decision"] != "accepted":
        return _rejected("rewrite", state["reason"])
    try:
        state = bind(state)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("bind", "malformed_bind")
    if state["params"] and len(state["params"]) > policy["maxParams"]:
        return _rejected("bind", "too_many_params")
    return emit(state)