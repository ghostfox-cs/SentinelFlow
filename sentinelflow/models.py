from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Campaign(Base):
    __tablename__ = "lab_campaigns"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    terminal_replay: Mapped[list[dict] | None] = mapped_column(JSONB(none_as_null=True))


class LabEvent(Base):
    __tablename__ = "lab_events"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    campaign_id: Mapped[UUID] = mapped_column(ForeignKey("lab_campaigns.id"), index=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    payload: Mapped[dict] = mapped_column(JSONB)


class SourceImportBatch(Base):
    __tablename__ = "source_import_batches"

    id: Mapped[UUID] = mapped_column(primary_key=True)
    connector: Mapped[str] = mapped_column(String(16))
    input_name: Mapped[str] = mapped_column(Text)
    imported_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SourceImportRow(Base):
    __tablename__ = "source_import_rows"
    __table_args__ = (
        CheckConstraint("line_number > 0", name="ck_source_import_positive_line"),
        CheckConstraint(
            "(status = 'accepted' AND payload IS NOT NULL AND source_event_id IS NOT NULL "
            "AND source_instance_id IS NOT NULL AND source_event_type IS NOT NULL "
            "AND error_code IS NULL AND reason IS NULL) OR "
            "(status = 'rejected' AND payload IS NULL AND source_event_id IS NULL "
            "AND source_instance_id IS NULL AND source_event_type IS NULL "
            "AND error_code IS NOT NULL AND reason IS NOT NULL)",
            name="ck_source_import_row_outcome",
        ),
    )

    batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("source_import_batches.id", ondelete="CASCADE"), primary_key=True
    )
    line_number: Mapped[int] = mapped_column(primary_key=True)
    status: Mapped[str] = mapped_column(String(8))
    source_event_id: Mapped[str | None] = mapped_column(String(512))
    source_instance_id: Mapped[str | None] = mapped_column(String(256))
    source_event_type: Mapped[str | None] = mapped_column(String(128))
    error_code: Mapped[str | None] = mapped_column(String(40))
    reason: Mapped[str | None] = mapped_column(Text)
    payload: Mapped[dict | None] = mapped_column(JSONB(none_as_null=True))
