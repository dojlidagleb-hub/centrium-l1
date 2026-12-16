"""Single merchant testnet register. Requires the trusted native centrium-node binary."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys


def digest(text):
    if not re.fullmatch("[a-fA-F0-9]{64}", text):
        raise ValueError("expected 32 bytes in hex")
    return text.lower()


def order_id(text):
    if not re.fullmatch("[A-Za-z0-9_-]{1,80}", text):
        raise ValueError("use 1 to 80 letters, digits, hyphens or underscores")
    return text


def create(path, pin, account):
    # Initialization is explicit. Deletion or a typo must never reset the replay log.
    pin, account = digest(pin), digest(account)
    with path.open("xb"):
        pass
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE merchant(singleton INTEGER PRIMARY KEY CHECK(singleton=1),"
                   " pin TEXT NOT NULL, recipient TEXT NOT NULL)")
        db.execute("CREATE TABLE orders(id TEXT PRIMARY KEY NOT NULL, plan TEXT NOT NULL UNIQUE,"
                   " amount INTEGER NOT NULL, floor INTEGER NOT NULL, credit TEXT UNIQUE,"
                   " height INTEGER, block TEXT)")
        db.execute("INSERT INTO merchant VALUES(1,?,?)", (pin, account))
    return {"status": "initialized"}


def run(args):
    path = args.db.resolve()
    if args.action == "init":
        return create(path, args.pin, args.recipient)
    with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=10)) as db:
        db.execute("PRAGMA synchronous=FULL")
        pin, account = db.execute("SELECT pin,recipient FROM merchant WHERE singleton=1").fetchone()
        order = order_id(args.order)
        if args.action == "expect":
            if not (1 <= args.amount <= 10**12 and 1 <= args.min_height < 2**63):
                raise ValueError("amount or height outside profile")
            with db:
                db.execute("INSERT INTO orders(id,plan,amount,floor) VALUES(?,?,?,?)",
                           (order, digest(args.plan), args.amount, args.min_height))
            return {"status": "pending", "order": order}
        row = db.execute("SELECT plan,amount,floor,credit,height,block FROM orders WHERE id=?", (order,)).fetchone()
        if row is None:
            raise ValueError("unknown order")
        plan, amount, floor, credit, height, block = row
        if args.action == "status":
            return dict(status="recorded" if credit else "pending", order=order, amount=amount,
                        credit_id=credit, height=height, block=block)
        # Verify outside the write transaction. Order details cannot be edited through this API.
        task = subprocess.run([str(args.node.resolve()), "verify-receipt", "--pin", pin,
                               "--proof", str(args.proof.resolve()), "--plan", plan,
                               "--recipient", account, "--amount", str(amount), "--min-height", str(floor)],
                              capture_output=True, timeout=30, check=False)
        if task.returncode:
            raise ValueError("receipt rejected")
        result = json.loads(task.stdout)
        key = hashlib.sha256(b"CRX-FRONTIER-CREDIT-1" + bytes.fromhex(pin + plan + account)).hexdigest()
        if result["matched_credit_id"] != key or result["plan"] != plan or result["height"] < floor:
            raise ValueError("inconsistent verifier result")
        with db:
            updated = db.execute("UPDATE orders SET credit=?,height=?,block=? WHERE id=? AND plan=? "
                                 "AND amount=? AND floor=? AND credit IS NULL",
                                 (key, result["height"], digest(result["block"]), order, plan, amount, floor))
            first = updated.rowcount == 1
        return dict(status="accepted" if first else "duplicate", order=order, credit_id=key)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db", type=Path, required=True)
    actions = p.add_subparsers(dest="action", required=True)
    init = actions.add_parser("init")
    init.add_argument("--pin", required=True)
    init.add_argument("--recipient", required=True)
    expect = actions.add_parser("expect")
    expect.add_argument("--order", required=True)
    expect.add_argument("--plan", required=True)
    expect.add_argument("--amount", required=True, type=int, help="integer base units")
    expect.add_argument("--min-height", type=int, required=True)
    check = actions.add_parser("accept")
    check.add_argument("--order", required=True)
    check.add_argument("--proof", type=Path, required=True)
    check.add_argument("--node", type=Path, required=True, help="trusted centrium-node executable")
    actions.add_parser("status").add_argument("--order", required=True)
    try:
        result = run(p.parse_args())
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print(json.dumps(dict(status="rejected", reason=str(error))), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 3 if result["status"] == "duplicate" else 0


if __name__ == "__main__":
    sys.exit(main())
