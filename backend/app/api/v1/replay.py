"""Attack replay endpoints: offline forensic replay and authorized live retests."""

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from backend.app.api.deps import RequirePermission, get_current_user, get_db
from backend.app.core.exceptions import ResourceNotFoundError
from backend.app.db.models.replay import ReplayComparison, ReplaySession
from backend.app.db.models.tenant import OrganizationMembership, User
from backend.app.replay.engine import AttackReplayEngine
from backend.app.schemas.replay import (
    LiveRetestRequest,
    OfflineReplayRequest,
    ReplayComparisonResponse,
    ReplaySessionResponse,
)

router = APIRouter(prefix="/replay", tags=["Attack Replay & Reproduction"])


@router.post(
    "/assessments/{assessment_id}/offline",
    response_model=ReplaySessionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Execute 100% offline forensic replay against recorded evidence",
)
async def trigger_offline_replay(
    assessment_id: str,
    payload: OfflineReplayRequest = OfflineReplayRequest(),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> ReplaySessionResponse:
    """Re-evaluate recorded target responses offline without contacting the live target."""
    engine = AttackReplayEngine(session=session)
    replay_session = await engine.execute_offline_replay(
        org_id=membership.org_id,
        assessment_id=assessment_id,
        user=current_user,
        test_case_ids=payload.test_case_ids,
        rule_version_override=payload.rule_version_override,
    )
    return ReplaySessionResponse.model_validate(replay_session)


@router.post(
    "/assessments/{assessment_id}/live-retest",
    response_model=ReplaySessionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Execute authorized live retest against target requiring fresh authorization",
)
async def trigger_live_retest(
    assessment_id: str,
    payload: LiveRetestRequest = LiveRetestRequest(),
    membership: OrganizationMembership = Depends(RequirePermission("assessment:run")),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_db),
) -> ReplaySessionResponse:
    """Re-execute selected tests against target with mandatory fresh authorization verification."""
    engine = AttackReplayEngine(session=session)
    replay_session = await engine.execute_live_retest(
        org_id=membership.org_id,
        assessment_id=assessment_id,
        user=current_user,
        test_case_ids=payload.test_case_ids,
    )
    return ReplaySessionResponse.model_validate(replay_session)


@router.get(
    "/sessions",
    response_model=list[ReplaySessionResponse],
    summary="List replay sessions for current organization",
)
def list_replay_sessions(
    assessment_id: str | None = None,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[ReplaySessionResponse]:
    """List replay sessions scoped strictly to the tenant organization."""
    q = session.query(ReplaySession).filter_by(org_id=membership.org_id)
    if assessment_id:
        q = q.filter_by(assessment_id=assessment_id)
    sessions = q.order_by(ReplaySession.created_at.desc()).limit(50).all()
    return [ReplaySessionResponse.model_validate(s) for s in sessions]


@router.get(
    "/sessions/{session_id}",
    response_model=ReplaySessionResponse,
    summary="Get replay session status and summary",
)
def get_replay_session(
    session_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> ReplaySessionResponse:
    """Retrieve replay session asserting tenant ownership."""
    replay_session = (
        session.query(ReplaySession)
        .filter_by(id=session_id, org_id=membership.org_id)
        .first()
    )
    if not replay_session:
        raise ResourceNotFoundError(f"Replay session '{session_id}' not found.")
    return ReplaySessionResponse.model_validate(replay_session)


@router.get(
    "/sessions/{session_id}/comparisons",
    response_model=list[ReplayComparisonResponse],
    summary="List differential comparisons for a replay session",
)
def get_replay_comparisons(
    session_id: str,
    membership: OrganizationMembership = Depends(RequirePermission("assessment:read")),
    session: Session = Depends(get_db),
) -> list[ReplayComparisonResponse]:
    """Retrieve differential comparisons between baseline and replayed executions."""
    replay_session = (
        session.query(ReplaySession)
        .filter_by(id=session_id, org_id=membership.org_id)
        .first()
    )
    if not replay_session:
        raise ResourceNotFoundError(f"Replay session '{session_id}' not found.")

    comparisons = (
        session.query(ReplayComparison)
        .filter_by(replay_session_id=session_id)
        .all()
    )
    return [ReplayComparisonResponse.model_validate(c) for c in comparisons]
