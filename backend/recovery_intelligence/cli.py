"""Minimal local CLI for AI/ML recovery recommendations and explicit human approval.

Usage:
  python -m backend.recovery_intelligence.cli recommend --incident-id 1
  python -m backend.recovery_intelligence.cli show --decision-id 1
  python -m backend.recovery_intelligence.cli approve --decision-id 1 --by operator --fingerprint <hash>
  python -m backend.recovery_intelligence.cli execute --decision-id 1
  python -m backend.recovery_intelligence.cli list
"""

import argparse
import json
import os
import sys

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend.observability.incidents import IncidentRecord, RecoveryDecisionRecord
from backend.recovery_coordinator.coordinator import RecoveryCoordinator
from backend.recovery_intelligence.service import (
    approve_decision,
    execute_approved_decision,
    recommend_for_incident,
)


def _session_factory():
    url = os.environ["DATABASE_URL"]
    engine = create_engine(url, pool_pre_ping=True)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False)


def _format_decision(record: RecoveryDecisionRecord, incident: IncidentRecord | None) -> str:
    payload = {
        "decision_id": record.id,
        "incident": {
            "id": record.incident_id,
            "affected_service": incident.affected_service if incident else record.target_service,
            "severity": incident.severity if incident else None,
            "status": incident.status if incident else None,
            "failure_type": incident.failure_type if incident else None,
        },
        "recommendation": {
            "source": record.recommender_source,
            "model": record.model_name,
            "diagnosed_root_cause": record.diagnosed_root_cause,
            "recommended_action": record.recommended_action,
            "target_service": record.target_service,
            "requested_replicas": record.requested_replicas,
            "confidence": record.confidence,
            "reasoning": record.reasoning,
            "supporting_evidence": json.loads(record.supporting_evidence_json or "[]"),
            "fingerprint": record.recommendation_fingerprint,
        },
        "safety_assessment": {
            "approved_for_execution": record.safety_approved,
            "reasons": json.loads(record.safety_reasons_json or "[]"),
            "risks": json.loads(record.risks_json or "[]"),
        },
        "approval": {
            "status": record.approval_status,
            "approved_by": record.approved_by,
            "approved_fingerprint": record.approved_fingerprint,
        },
        "execution": {
            "status": record.execution_status,
            "app_verification_status": record.app_verification_status,
            "outcome_verified": record.outcome_verified,
        },
    }
    return json.dumps(payload, indent=2, default=str)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Self-Heal Phase 5 Recovery Intelligence CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rec = sub.add_parser("recommend", help="Generate recommendation and run safety validation")
    p_rec.add_argument("--incident-id", type=int, required=True)

    p_show = sub.add_parser("show", help="Display exact incident, recommendation, safety assessment, and risks")
    p_show.add_argument("--decision-id", type=int, required=True)

    p_app = sub.add_parser("approve", help="Explicitly approve an exact recommendation fingerprint")
    p_app.add_argument("--decision-id", type=int, required=True)
    p_app.add_argument("--by", required=True, help="Operator identity")
    p_app.add_argument("--fingerprint", required=True, help="Exact recommendation fingerprint from show/recommend")
    p_app.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt")

    p_exec = sub.add_parser("execute", help="Revalidate and execute an approved recommendation via RecoveryCoordinator")
    p_exec.add_argument("--decision-id", type=int, required=True)
    p_exec.add_argument("--auth-token", required=True, help="Single-use authorization token issued by approve")

    sub.add_parser("list", help="List recent recovery decision records")

    args = parser.parse_args(argv)
    sf = _session_factory()

    if args.cmd == "recommend":
        rec = recommend_for_incident(args.incident_id, session_factory=sf)
        db = sf()
        try:
            inc = db.get(IncidentRecord, rec.incident_id)
            print(_format_decision(rec, inc))
        finally:
            db.close()
        return 0

    if args.cmd == "show":
        db = sf()
        try:
            rec = db.get(RecoveryDecisionRecord, args.decision_id)
            if rec is None:
                print(f"Decision {args.decision_id} not found", file=sys.stderr)
                return 1
            inc = db.get(IncidentRecord, rec.incident_id)
            print(_format_decision(rec, inc))
        finally:
            db.close()
        return 0

    if args.cmd == "approve":
        db = sf()
        try:
            rec = db.get(RecoveryDecisionRecord, args.decision_id)
            if rec is None:
                print(f"Decision {args.decision_id} not found", file=sys.stderr)
                return 1
            inc = db.get(IncidentRecord, rec.incident_id)
            print(_format_decision(rec, inc))
        finally:
            db.close()

        if not args.yes:
            answer = input("Type APPROVE to authorize this exact recommendation: ").strip()
            if answer != "APPROVE":
                print("Approval cancelled.")
                return 1

        updated, auth_token = approve_decision(
            args.decision_id,
            approved_by=args.by,
            expected_fingerprint=args.fingerprint,
            session_factory=sf,
        )
        print(
            f"Approved decision #{updated.id} (fingerprint={updated.approved_fingerprint}) "
            f"by {updated.approved_by}\nAuthorization token (single-use): {auth_token}"
        )
        return 0

    if args.cmd == "execute":
        coordinator = RecoveryCoordinator(session_factory=sf)
        result = execute_approved_decision(
            args.decision_id,
            session_factory=sf,
            coordinator=coordinator,
            authorization_token=args.auth_token,
        )
        print(json.dumps(result, indent=2, default=str))
        return 0

    if args.cmd == "list":
        db = sf()
        try:
            rows = db.scalars(select(RecoveryDecisionRecord).order_by(RecoveryDecisionRecord.id.desc()).limit(20)).all()
            out = [
                {
                    "id": r.id,
                    "incident_id": r.incident_id,
                    "service": r.target_service,
                    "action": r.recommended_action,
                    "source": r.recommender_source,
                    "safety_approved": r.safety_approved,
                    "approval_status": r.approval_status,
                    "execution_status": r.execution_status,
                    "outcome_verified": r.outcome_verified,
                }
                for r in rows
            ]
            print(json.dumps(out, indent=2))
        finally:
            db.close()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
