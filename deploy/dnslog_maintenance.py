"""Prune expired DNS events in short transactions; build zone indexes on demand."""
import argparse
import hashlib
import re
import sqlite3
import time


def prune(db, cutoff):
    removed = 0
    while True:
        with db:
            batch = db.execute(
                "DELETE FROM dns_records WHERE id IN (SELECT id FROM dns_records "
                "WHERE created_at < ? ORDER BY created_at, id LIMIT 2000)", (cutoff,)
            ).rowcount
        removed += batch
        if batch < 2000:
            return removed
        time.sleep(0.05)


def index_zones(db):
    # Match the literal predicate in database.dnsZoneFilter. A partial index
    # contains only rows in this zone, already in pagination order.
    for (zone,) in db.execute("SELECT lower(domain) FROM domain_configs WHERE enabled = 1").fetchall():
        if not re.fullmatch(r"[a-z0-9_.-]{1,253}", zone):
            continue
        idx = "idx_dns_zone_" + hashlib.sha256(zone.encode()).hexdigest()[:16]
        name = "LOWER(RTRIM(query_name, '.'))"
        with db:
            db.execute("CREATE INDEX IF NOT EXISTS {} ON dns_records(created_at DESC, id DESC) "
                       "WHERE ({} = '{}' OR {} GLOB '*.{}')".format(idx, name, zone, name, zone))
        # Establish a consistent baseline; v5 triggers maintain it on each change.
        with db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM dns_zone_counts WHERE zone=?", (zone,)).fetchone():
                db.execute("INSERT INTO dns_zone_counts(zone,total) SELECT ?, count(*) FROM dns_records "
                           "WHERE ({} = '{}' OR {} GLOB '*.{}')".format(name, zone, name, zone), (zone,))
        print("indexed", zone, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("database")
    parser.add_argument("--indexes", action="store_true")
    args = parser.parse_args()
    with sqlite3.connect(args.database, timeout=30) as db:
        cutoff = int(time.time()) - 7 * 86400
        print("cutoff", cutoff, "expired_dns_rows_removed", prune(db, cutoff), flush=True)
        if args.indexes:
            index_zones(db)
