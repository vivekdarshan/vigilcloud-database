"""Load the policy catalogue and compliance frameworks shared by every tenant.

    uv run python seed.py          (uses MIGRATION_DATABASE_URL)

Safe to run again: it updates what changed and adds a policy version only when
a policy's content is different. Run it after every migration.
"""

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from sqlalchemy import Connection, create_engine, pool, text

SEEDS = Path(__file__).parent / "seeds"


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _seed_policies(db: Connection, policies: list[dict[str, Any]]) -> None:
    known = {
        row.id: row
        for row in db.execute(
            text(
                "SELECT p.id, p.current_version, v.content_hash"
                " FROM security.security_policies p JOIN security.policy_versions v"
                " ON v.policy_id = p.id AND v.version = p.current_version"
            )
        )
    }
    for policy in policies:
        content = json.dumps(policy, sort_keys=True)
        digest = hashlib.sha256(content.encode()).hexdigest()
        old = known.get(policy["id"])
        changed = old is None or old.content_hash != digest
        version = 1 if old is None else old.current_version + int(changed)
        db.execute(
            text(
                """
                INSERT INTO security.security_policies
                    (id, provider, title, category, resource_type, current_version)
                VALUES (:id, :provider, :title, :category, :resource_type, :version)
                ON CONFLICT (id) DO UPDATE SET
                    title = excluded.title, category = excluded.category,
                    resource_type = excluded.resource_type, enabled = true,
                    current_version = excluded.current_version, updated_at = now()
                WHERE security_policies.current_version <> excluded.current_version
                   OR NOT security_policies.enabled
                """
            ),
            {
                "id": policy["id"],
                "provider": policy["provider"],
                "title": policy["title"],
                "category": policy["category"],
                "resource_type": policy["resourceType"],
                "version": version,
            },
        )
        if changed:
            db.execute(
                text(
                    "INSERT INTO security.policy_versions"
                    " (policy_id, version, content, content_hash)"
                    " VALUES (:id, :version, CAST(:content AS jsonb), :hash)"
                ),
                {"id": policy["id"], "version": version, "content": content, "hash": digest},
            )
    # Retired policies stay, because old findings refer to them
    db.execute(
        text("UPDATE security.security_policies SET enabled = false WHERE id <> ALL(:ids)"),
        {"ids": [p["id"] for p in policies]},
    )


def _seed_framework(db: Connection, framework: dict[str, Any]) -> None:
    db.execute(
        text(
            """
            INSERT INTO compliance.frameworks (id, provider, name, version, sections)
            VALUES (:id, :provider, :name, :version, CAST(:sections AS jsonb))
            ON CONFLICT (id) DO UPDATE SET provider = excluded.provider, name = excluded.name,
                version = excluded.version, sections = excluded.sections
            """
        ),
        {
            "id": framework["id"],
            "provider": framework["provider"],
            "name": framework["name"],
            "version": framework["version"],
            "sections": json.dumps(framework["sections"]),
        },
    )
    db.execute(
        text(
            """
            INSERT INTO compliance.controls (framework_id, control_id, position, section_id,
                                             title, description, level, assessment)
            VALUES (:framework, :control, :position, :section, :title, :description,
                    :level, :assessment)
            ON CONFLICT (framework_id, control_id) DO UPDATE SET
                position = excluded.position, section_id = excluded.section_id,
                title = excluded.title, description = excluded.description,
                level = excluded.level, assessment = excluded.assessment
            """
        ),
        [
            {
                "framework": framework["id"],
                "control": c["controlId"],
                "position": position,
                "section": c["controlId"].split(".")[0],
                "title": c["title"],
                "description": c["description"],
                "level": c["level"],
                "assessment": c["assessment"],
            }
            for position, c in enumerate(framework["controls"])
        ],
    )


def _seed_mappings(db: Connection, policies: list[dict[str, Any]]) -> None:
    rows = [
        {"policy": policy["id"], "framework": framework, "control": control}
        for policy in policies
        for framework, controls in policy["controls"].items()
        for control in controls
    ]
    db.execute(text("DELETE FROM compliance.policy_controls"))
    db.execute(
        text(
            "INSERT INTO compliance.policy_controls (policy_id, framework_id, control_id)"
            " VALUES (:policy, :framework, :control)"
        ),
        rows,
    )


def seed(url: str) -> None:
    policies = _load(SEEDS / "security_policies.json")
    engine = create_engine(url, poolclass=pool.NullPool)
    with engine.begin() as db:
        # The same lock as migrations, so the two never overlap
        db.execute(text("SELECT pg_advisory_xact_lock(727001)"))
        _seed_policies(db, policies)
        for path in sorted((SEEDS / "frameworks").glob("*.json")):
            _seed_framework(db, _load(path))
        _seed_mappings(db, policies)
    engine.dispose()


if __name__ == "__main__":
    database_url = os.environ.get("MIGRATION_DATABASE_URL")
    if not database_url:
        raise SystemExit("Set MIGRATION_DATABASE_URL (see .env.example).")
    seed(database_url)
    print("Policies and frameworks are up to date.")
