"""
Cleanup script:
1. Clears bogus dash-only passwords (e.g. "-", "--", "---") by setting password_sha256 = NULL.
2. Removes duplicate records that share (email_sha256, leak_source).
3. Removes duplicate records that share (email_sha256, password_sha256) when password_sha256 is set,
   keeping only the earliest copy (MIN(id)).
"""
import hashlib
from db import get_connection

_DASH_HASHES = tuple(
    hashlib.sha256((ch * n).encode("utf-8")).hexdigest()
    for ch in ("-", "–", "—")
    for n in range(1, 33)
)


def dedupe_db(conn):
    """Cleans dash-only password hashes and deduplicates leaks in place. Returns summary dict."""
    cur = conn.cursor()

    placeholders = ",".join("?" for _ in _DASH_HASHES)
    cur.execute(
        f"UPDATE leaks SET password_sha256 = NULL WHERE password_sha256 IN ({placeholders})",
        _DASH_HASHES,
    )
    cleared_dashes = cur.rowcount

    cur.execute("""
        DELETE FROM leaks
        WHERE id NOT IN (
            SELECT MIN(id)
            FROM leaks
            GROUP BY email_sha256, leak_source
        )
    """)
    removed_source_dupes = cur.rowcount

    cur.execute("""
        DELETE FROM leaks
        WHERE password_sha256 IS NOT NULL
          AND id NOT IN (
              SELECT MIN(id)
              FROM leaks
              WHERE password_sha256 IS NOT NULL
              GROUP BY email_sha256, password_sha256
          )
    """)
    removed_pw_dupes = cur.rowcount

    conn.commit()
    total = cur.execute("SELECT COUNT(*) FROM leaks").fetchone()[0]
    return {
        "cleared_dashes": cleared_dashes,
        "removed_source_dupes": removed_source_dupes,
        "removed_pw_dupes": removed_pw_dupes,
        "total": total,
    }


if __name__ == "__main__":
    conn = get_connection()
    stats = dedupe_db(conn)
    conn.close()
    print(
        f"Cleanup done: cleared_dashes={stats['cleared_dashes']}, "
        f"source_dupes_removed={stats['removed_source_dupes']}, "
        f"email_pw_dupes_removed={stats['removed_pw_dupes']}, "
        f"total_records={stats['total']}"
    )
