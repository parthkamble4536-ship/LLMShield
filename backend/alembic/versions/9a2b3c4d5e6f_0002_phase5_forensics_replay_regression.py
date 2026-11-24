"""0002_phase5_forensics_replay_regression

Revision ID: 9a2b3c4d5e6f
Revises: 7b143006c75b
Create Date: 2026-11-24 14:10:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '9a2b3c4d5e6f'
down_revision: Union[str, None] = '7b143006c75b'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Forensic Checkpoints
    op.create_table(
        'forensic_checkpoints',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('assessment_id', sa.String(length=36), nullable=False),
        sa.Column('total_events', sa.Integer(), nullable=False),
        sa.Column('first_sequence', sa.Integer(), nullable=False),
        sa.Column('last_sequence', sa.Integer(), nullable=False),
        sa.Column('final_hash', sa.String(length=64), nullable=False),
        sa.Column('ledger_schema_version', sa.String(length=16), nullable=False),
        sa.Column('signing_key_id', sa.String(length=64), nullable=False),
        sa.Column('ed25519_signature', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('forensic_checkpoints', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_forensic_checkpoints_assessment_id'), ['assessment_id'], unique=False)

    # 2. Replay Sessions
    op.create_table(
        'replay_sessions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('assessment_id', sa.String(length=36), nullable=False),
        sa.Column('org_id', sa.String(length=36), nullable=False),
        sa.Column('initiator_id', sa.String(length=36), nullable=True),
        sa.Column('mode', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('authorization_id', sa.String(length=36), nullable=True),
        sa.Column('rule_version_override', sa.String(length=32), nullable=True),
        sa.Column('total_replayed', sa.Integer(), nullable=False),
        sa.Column('persisting_count', sa.Integer(), nullable=False),
        sa.Column('resolved_count', sa.Integer(), nullable=False),
        sa.Column('regression_count', sa.Integer(), nullable=False),
        sa.Column('comparison_summary', sa.JSON(), nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['authorization_id'], ['target_authorizations.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['initiator_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('replay_sessions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_replay_sessions_assessment_id'), ['assessment_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_replay_sessions_mode'), ['mode'], unique=False)
        batch_op.create_index(batch_op.f('ix_replay_sessions_org_id'), ['org_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_replay_sessions_status'), ['status'], unique=False)

    # 3. Replay Comparisons
    op.create_table(
        'replay_comparisons',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('replay_session_id', sa.String(length=36), nullable=False),
        sa.Column('test_case_id', sa.String(length=36), nullable=False),
        sa.Column('baseline_execution_id', sa.String(length=36), nullable=True),
        sa.Column('baseline_status', sa.String(length=32), nullable=False),
        sa.Column('replayed_status', sa.String(length=32), nullable=False),
        sa.Column('baseline_severity', sa.String(length=32), nullable=True),
        sa.Column('replayed_severity', sa.String(length=32), nullable=True),
        sa.Column('baseline_score', sa.Float(), nullable=False),
        sa.Column('replayed_score', sa.Float(), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=False),
        sa.Column('rule_id', sa.String(length=64), nullable=True),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('conditions', sa.JSON(), nullable=True),
        sa.Column('evidence_excerpt', sa.Text(), nullable=True),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['baseline_execution_id'], ['test_executions.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['replay_session_id'], ['replay_sessions.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['test_case_id'], ['test_cases.id'], ondelete='RESTRICT'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('replay_comparisons', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_replay_comparisons_outcome'), ['outcome'], unique=False)
        batch_op.create_index(batch_op.f('ix_replay_comparisons_replay_session_id'), ['replay_session_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_replay_comparisons_test_case_id'), ['test_case_id'], unique=False)

    # 4. Regression Cases
    op.create_table(
        'regression_cases',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('org_id', sa.String(length=36), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('category', sa.String(length=64), nullable=False),
        sa.Column('test_code', sa.String(length=64), nullable=False),
        sa.Column('baseline_finding_id', sa.String(length=36), nullable=True),
        sa.Column('baseline_severity', sa.String(length=32), nullable=False),
        sa.Column('baseline_score', sa.Float(), nullable=False),
        sa.Column('expected_outcome', sa.String(length=32), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['baseline_finding_id'], ['findings.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('regression_cases', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_regression_cases_category'), ['category'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_cases_org_id'), ['org_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_cases_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_cases_test_code'), ['test_code'], unique=False)

    # 5. Regression Campaigns
    op.create_table(
        'regression_campaigns',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('org_id', sa.String(length=36), nullable=False),
        sa.Column('target_id', sa.String(length=36), nullable=False),
        sa.Column('authorization_id', sa.String(length=36), nullable=True),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=True),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('overall_status', sa.String(length=32), nullable=True),
        sa.Column('total_cases', sa.Integer(), nullable=False),
        sa.Column('passed_cases', sa.Integer(), nullable=False),
        sa.Column('failed_cases', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['authorization_id'], ['target_authorizations.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('regression_campaigns', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_regression_campaigns_org_id'), ['org_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_campaigns_status'), ['status'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_campaigns_target_id'), ['target_id'], unique=False)

    # 6. Regression Results
    op.create_table(
        'regression_results',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('campaign_id', sa.String(length=36), nullable=False),
        sa.Column('regression_case_id', sa.String(length=36), nullable=False),
        sa.Column('outcome', sa.String(length=32), nullable=False),
        sa.Column('execution_status', sa.String(length=32), nullable=False),
        sa.Column('score', sa.Float(), nullable=False),
        sa.Column('details', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['campaign_id'], ['regression_campaigns.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['regression_case_id'], ['regression_cases.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('regression_results', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_regression_results_campaign_id'), ['campaign_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_results_outcome'), ['outcome'], unique=False)
        batch_op.create_index(batch_op.f('ix_regression_results_regression_case_id'), ['regression_case_id'], unique=False)


def downgrade() -> None:
    op.drop_table('regression_results')
    op.drop_table('regression_campaigns')
    op.drop_table('regression_cases')
    op.drop_table('replay_comparisons')
    op.drop_table('replay_sessions')
    op.drop_table('forensic_checkpoints')
