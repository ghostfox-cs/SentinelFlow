"""Store editable local exercise messages and synthetic recipient assignments."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = '0020'
down_revision = '0019'
branch_labels = None
depends_on = None

def upgrade():
    op.add_column('lab_campaigns', sa.Column('composition', postgresql.JSONB(), nullable=True))

def downgrade():
    op.drop_column('lab_campaigns', 'composition')
