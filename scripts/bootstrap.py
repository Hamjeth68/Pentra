#!/usr/bin/env python3
"""Mint the first org + owner API key — the way in once real auth is on.

Real auth (PENTRA_DEV_AUTH unset) rejects every request without a valid key,
but you can't call an endpoint to create the first key without one. This CLI
writes directly to the database to break that cycle, the way `createsuperuser`
does for Django.

Usage:
    python -m scripts.bootstrap --org "Acme Security" --email you@acme.com
    python -m scripts.bootstrap --org "Acme" --role owner        # default role
    python -m scripts.bootstrap --org "Acme" --clerk-user-id user_2abc   # dashboard login

The plaintext key is printed ONCE. Only its SHA-256 hash is stored.
"""

from __future__ import annotations

import argparse
import sys

sys.path.insert(0, ".")

from control_plane.auth import generate_api_key  # noqa: E402
from control_plane.db import SessionLocal, init_db  # noqa: E402
from control_plane.models import ApiKey, Membership, Org, Role, User  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Create an org and an API key.")
    ap.add_argument("--org", required=True, help="Organization name")
    ap.add_argument("--email", help="Owner user email (optional)")
    ap.add_argument(
        "--role",
        default=Role.owner.value,
        choices=[r.value for r in Role],
        help="Role carried by the API key (default: owner)",
    )
    ap.add_argument(
        "--clerk-user-id",
        help="Clerk user id (user_...) to add as a dashboard member with --role",
    )
    args = ap.parse_args()

    init_db()
    db = SessionLocal()
    try:
        org = Org(name=args.org)
        db.add(org)
        db.flush()

        if args.email:
            db.add(User(org_id=org.id, email=args.email, role=Role(args.role)))

        if args.clerk_user_id:
            db.add(Membership(org_id=org.id, subject=args.clerk_user_id, role=Role(args.role)))

        plaintext, key_hash = generate_api_key()
        db.add(ApiKey(org_id=org.id, hash=key_hash, scopes={"role": args.role}))
        db.commit()

        print("\n  Org created :", org.name, f"(id={org.id})")
        print("  Role        :", args.role)
        print("\n  API KEY (shown once — store it now):\n")
        print("     ", plaintext, "\n")
        print("  Use it as:  Authorization: Bearer <key>")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
