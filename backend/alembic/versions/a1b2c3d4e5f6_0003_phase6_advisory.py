"""0003_phase6_advisory

Revision ID: a1b2c3d4e5f6
Revises: 9a2b3c4d5e6f
Create Date: 2026-11-24 17:15:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'a1b2c3d4e5f6'
down_revision: Union[str, None] = '9a2b3c4d5e6f'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Advisory Reports Table
    op.create_table(
        'advisory_reports',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('org_id', sa.String(length=36), nullable=False),
        sa.Column('assessment_id', sa.String(length=36), nullable=False),
        sa.Column('finding_id', sa.String(length=36), nullable=True),
        sa.Column('advisory_type', sa.String(length=32), nullable=False),
        sa.Column('is_ai_advisory', sa.Boolean(), nullable=False, default=False),
        sa.Column('advisory_status', sa.String(length=32), nullable=False, default='COMPLETED'),
        sa.Column('provider', sa.String(length=64), nullable=False, default='google-gemini'),
        sa.Column('model', sa.String(length=64), nullable=False),
        sa.Column('prompt_template_version', sa.String(length=32), nullable=False, default='1.0.0'),
        sa.Column('sanitization_metadata', sa.JSON(), nullable=False),
        sa.Column('advisory_output', sa.JSON(), nullable=False),
        sa.Column('created_by', sa.String(length=36), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['assessment_id'], ['assessments.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['finding_id'], ['findings.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['org_id'], ['organizations.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('advisory_reports', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_advisory_reports_advisory_status'), ['advisory_status'], unique=False)
        batch_op.create_index(batch_op.f('ix_advisory_reports_advisory_type'), ['advisory_type'], unique=False)
        batch_op.create_index(batch_op.f('ix_advisory_reports_assessment_id'), ['assessment_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_advisory_reports_finding_id'), ['finding_id'], unique=False)
        batch_op.create_index(batch_op.f('ix_advisory_reports_org_id'), ['org_id'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('advisory_reports', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_advisory_reports_org_id'))
        batch_op.drop_index(batch_op.f('ix_advisory_reports_finding_id'))
        batch_op.drop_index(batch_op.f('ix_advisory_reports_assessment_id'))
        batch_op.drop_index(batch_op.f('ix_advisory_reports_advisory_type'))
        batch_op.drop_index(batch_op.f('ix_advisory_reports_advisory_status'))
    op.drop_table('advisory_reports')
