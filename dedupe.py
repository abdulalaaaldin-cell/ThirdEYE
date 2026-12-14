"""
Cleanup script: removes duplicate records that share the same
(email_sha256 + leak_source) pair, keeping only one copy of each.

New databases already block duplicates with a UNIQUE index (see db.py),
so this is only needed for an old database file.
"""
from db import get_connection

conn = get_connection()   # opening it also migrates an old database and drops duplicates
cur = conn.cursor()

cur.execute("""
DELETE FROM leaks
WHERE id NOT IN (
    SELECT MIN(id)
    FROM leaks
    GROUP BY email_sha256, leak_source
)
""")
conn.commit()

cur.execute("SELECT COUNT(*) FROM leaks")
print("Total records after cleanup:", cur.fetchone()[0])
conn.close()
