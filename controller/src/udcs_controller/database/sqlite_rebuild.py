"""SQLite schema changes in migrations (upgrades and downgrades) that do not lose rows
through foreign-key actions.

A SQLite "batch" rebuild is CREATE tmp / copy / DROP TABLE t / rename. With
PRAGMA foreign_keys=ON (create_db_engine sets it) the DROP TABLE is an implicit
DELETE FROM t, which fires ON DELETE CASCADE / SET NULL in every table that references
t. The usual remedy, PRAGMA foreign_keys=OFF, is a silent no-op inside a transaction,
and a multi-step `alembic downgrade` runs every step in one transaction. So:

* prefer a native ALTER TABLE ... DROP COLUMN (SQLite 3.35.0+), which rewrites rows in
  place and fires no foreign-key action (`require_native_drop_column` fails loudly on
  older libraries, before anything changes);
* where SQLite cannot drop in place (a column that carries a FOREIGN KEY, a CHECK, a
  UNIQUE...), use `rebuild_keeping_referencing_rows`: copy every table the rebuild can
  reach into TEMP tables, rebuild, put back what the foreign-key actions removed or
  nulled, and prove row by row that every reached table is unchanged. Any difference
  raises, and the caller's transaction rolls back.

A rebuild may drop columns (downgrades) or add them (upgrades); rows are compared and
restored on the columns the live table and its backup have in common.

This module is SQLite-only. On PostgreSQL migrations alter tables in place.
"""

# S608: the SQL here interpolates identifiers only, never values. Every name is read
# from sqlite_master / PRAGMA (the schema itself) and quoted by _q().
# ruff: noqa: S608

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import sqlalchemy as sa

NATIVE_DROP_COLUMN = (3, 35, 0)
_KEEP_PREFIX = "_udcs_keep_"
# ON DELETE actions that change rows of the referencing table when the parent row goes.
_DELETES = {"CASCADE"}
_MODIFIES = {"SET NULL", "SET DEFAULT"}


def sqlite_version(bind: sa.Connection) -> tuple[int, ...]:
    """The SQLite library the driver links against (pysqlite: the sqlite3 module)."""
    info = getattr(bind.dialect.dbapi, "sqlite_version_info", None)
    if info is None:  # another driver: ask the library itself
        text = bind.exec_driver_sql("SELECT sqlite_version()").scalar_one()
        info = tuple(int(part) for part in str(text).split("."))
    return tuple(info)


def require_native_drop_column(bind: sa.Connection, what: str) -> None:
    """Raise before any change if this SQLite cannot ALTER TABLE ... DROP COLUMN."""
    version = sqlite_version(bind)
    if version < NATIVE_DROP_COLUMN:
        raise RuntimeError(
            f"{what} on SQLite needs ALTER TABLE ... DROP COLUMN, which needs SQLite 3.35.0 "
            f"or newer; this Python links SQLite {'.'.join(map(str, version))}. Nothing was "
            "changed. Rebuilding the table instead would fire ON DELETE actions in the "
            "tables that reference it, so it is not attempted."
        )


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _foreign_keys(conn: sa.Connection) -> list[dict[str, Any]]:
    """Every foreign-key column pair in the main schema."""
    tables = conn.exec_driver_sql(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).scalars()
    fks = []
    for child in list(tables):
        for row in conn.exec_driver_sql(f"PRAGMA foreign_key_list({_q(child)})").mappings():
            fks.append({"child": child, **row})
    return fks


def _primary_key(conn: sa.Connection, table: str) -> list[str]:
    info = conn.exec_driver_sql(f"PRAGMA table_info({_q(table)})").mappings().all()
    pk = [r["name"] for r in sorted(info, key=lambda r: r["pk"]) if r["pk"]]
    if not pk:
        raise RuntimeError(f"{table} has no primary key; its rows cannot be matched back")
    return pk


def _columns(conn: sa.Connection, table: str) -> list[str]:
    return [r["name"] for r in conn.exec_driver_sql(f"PRAGMA table_info({_q(table)})").mappings()]


def _common_columns(conn: sa.Connection, table: str, bak: str) -> list[str]:
    """Columns of live `table` that the TEMP backup `bak` (already quoted) also has."""
    saved = {r["name"] for r in conn.exec_driver_sql(f"PRAGMA temp.table_info({bak})").mappings()}
    return [c for c in _columns(conn, table) if c in saved]


def _reached(table: str, fks: list[dict[str, Any]]) -> list[str]:
    """Tables whose rows a DELETE of every row of `table` can delete or modify, parents
    before children (the order rows must be inserted back in)."""
    reached: set[str] = set()
    deleted = {table}
    frontier = [table]
    while frontier:
        parent = frontier.pop(0)
        for fk in fks:
            action = str(fk["on_delete"]).upper()
            child = fk["child"]
            if fk["table"] != parent or child == table:
                continue
            if action in _DELETES and child not in deleted:
                deleted.add(child)
                frontier.append(child)  # its own children cascade in turn
            if action in _DELETES | _MODIFIES:
                reached.add(child)
    # Topological order: a table comes after every reached table it references.
    parents = {
        t: {fk["table"] for fk in fks if fk["child"] == t and fk["table"] in reached - {t}}
        for t in reached
    }
    ordered: list[str] = []
    while len(ordered) < len(reached):
        ready = sorted(t for t in reached - set(ordered) if parents[t] <= set(ordered))
        if not ready:
            raise RuntimeError(f"foreign-key cycle among {sorted(reached - set(ordered))}")
        ordered.extend(ready)
    return ordered


def rebuild_keeping_referencing_rows(
    conn: sa.Connection, table: str, rebuild: Callable[[], None]
) -> None:
    """Run `rebuild` (which recreates `table`) without losing rows elsewhere.

    Afterwards every table that references `table`, directly or through a cascade,
    holds exactly the rows it held before, and `table` holds its old rows on the
    columns it kept. Raises RuntimeError otherwise.
    """
    if conn.dialect.name != "sqlite":
        raise RuntimeError("rebuild_keeping_referencing_rows is for SQLite only")
    fks = _foreign_keys(conn)
    reached = _reached(table, fks)
    keep = {t: _q(_KEEP_PREFIX + t) for t in [table, *reached]}
    pks = {t: _primary_key(conn, t) for t in keep}

    try:
        for t, bak in keep.items():
            conn.exec_driver_sql(f"DROP TABLE IF EXISTS temp.{bak}")
            conn.exec_driver_sql(f"CREATE TEMP TABLE {bak} AS SELECT * FROM main.{_q(t)}")
            pk_cols = ", ".join(_q(c) for c in pks[t])
            index = _q(_KEEP_PREFIX + t + "_pk")
            conn.exec_driver_sql(f"CREATE UNIQUE INDEX temp.{index} ON {bak} ({pk_cols})")

        rebuild()

        for t in reached:  # parents first, so restored children find their parents
            cols = ", ".join(_q(c) for c in _common_columns(conn, t, keep[t]))
            match = " AND ".join(f"m.{_q(c)} IS b.{_q(c)}" for c in pks[t])
            # rows the cascade deleted
            conn.exec_driver_sql(
                f"INSERT INTO main.{_q(t)} ({cols}) SELECT {cols} FROM temp.{keep[t]} AS b "
                f"WHERE NOT EXISTS (SELECT 1 FROM main.{_q(t)} AS m WHERE {match})"
            )
            # columns SET NULL / SET DEFAULT changed
            for fk in fks:
                if fk["child"] != t or str(fk["on_delete"]).upper() not in _MODIFIES:
                    continue
                if fk["table"] not in keep:
                    continue
                col = _q(fk["from"])
                conn.exec_driver_sql(
                    f"UPDATE main.{_q(t)} AS m SET {col} = "
                    f"(SELECT b.{col} FROM temp.{keep[t]} AS b WHERE {match}) "
                    f"WHERE EXISTS (SELECT 1 FROM temp.{keep[t]} AS b "
                    f"WHERE {match} AND b.{col} IS NOT m.{col})"
                )
        for t, bak in keep.items():
            _assert_same_rows(conn, t, bak)
        violations = conn.exec_driver_sql("PRAGMA foreign_key_check").fetchall()
        if violations:
            raise RuntimeError(f"rebuilding {table} left foreign-key violations: {violations}")
    finally:
        for bak in keep.values():
            conn.exec_driver_sql(f"DROP TABLE IF EXISTS temp.{bak}")


def _assert_same_rows(conn: sa.Connection, table: str, bak: str) -> None:
    """Row-for-row equality on the columns `table` and its backup share (EXCEPT, both
    ways): a downgrade's table lost columns, an upgrade's gained some."""
    cols = ", ".join(_q(c) for c in _common_columns(conn, table, bak))
    missing = conn.exec_driver_sql(
        f"SELECT count(*) FROM (SELECT {cols} FROM temp.{bak} "
        f"EXCEPT SELECT {cols} FROM main.{_q(table)})"
    ).scalar_one()
    extra = conn.exec_driver_sql(
        f"SELECT count(*) FROM (SELECT {cols} FROM main.{_q(table)} "
        f"EXCEPT SELECT {cols} FROM temp.{bak})"
    ).scalar_one()
    if missing or extra:
        raise RuntimeError(
            f"rebuild would change {table}: {missing} row(s) lost or altered, "
            f"{extra} row(s) not in the original; rolled back"
        )
