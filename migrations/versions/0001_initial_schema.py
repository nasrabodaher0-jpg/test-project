"""Create the initial vulnerability intelligence schema.

Revision ID: 0001_initial_schema
Revises:
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vulnerabilities",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("source", sa.String(length=30), nullable=False),
        sa.Column("source_id", sa.Text(), nullable=False),
        sa.Column("record_kind", sa.String(length=30), nullable=False),
        sa.Column("cve_id", sa.String(length=30)),
        sa.Column("title", sa.Text(), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("technique", sa.Text()),
        sa.Column("source_metadata", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("severity", sa.String(length=20), nullable=False, server_default="unknown"),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column("source_updated_at", sa.DateTime(timezone=True)),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("vulnerability_status", sa.String(length=30), nullable=False, server_default="unknown"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("source", "source_id", name="uq_vulnerabilities_source_id"),
        sa.CheckConstraint("source IN ('nvd', 'nuclei', 'hackerone', 'cisa_kev', 'epss')"),
        sa.CheckConstraint("record_kind IN ('cve', 'nuclei_template', 'public_disclosure')"),
        sa.CheckConstraint("severity IN ('critical', 'high', 'medium', 'low', 'info', 'unknown')"),
        sa.CheckConstraint("vulnerability_status IN ('published', 'rejected', 'awaiting_analysis', 'unknown')"),
    )
    op.create_index(
        "ix_vulnerabilities_published_at_desc",
        "vulnerabilities",
        [sa.text("published_at DESC")],
    )
    op.create_index("ix_vulnerabilities_severity", "vulnerabilities", ["severity"])
    op.create_index("ix_vulnerabilities_source", "vulnerabilities", ["source"])
    op.create_index("ix_vulnerabilities_cve_id", "vulnerabilities", ["cve_id"])
    op.create_index("ix_vulnerabilities_record_kind", "vulnerabilities", ["record_kind"])

    op.create_table(
        "technologies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False, unique=True),
    )
    op.create_table(
        "tags",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False, unique=True),
    )
    op.create_table(
        "vulnerability_technologies",
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True, nullable=False),
        sa.Column("technology_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("technologies.id", ondelete="CASCADE"), primary_key=True, nullable=False),
    )
    op.create_index("ix_vulnerability_technologies_technology_id", "vulnerability_technologies", ["technology_id"])
    op.create_table(
        "vulnerability_tags",
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), primary_key=True, nullable=False),
        sa.Column("tag_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("tags.id", ondelete="CASCADE"), primary_key=True, nullable=False),
    )
    op.create_index("ix_vulnerability_tags_tag_id", "vulnerability_tags", ["tag_id"])

    op.create_table(
        "affected_products",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("vendor", sa.Text()),
        sa.Column("product", sa.Text()),
        sa.Column("version_start", sa.Text()),
        sa.Column("version_end", sa.Text()),
        sa.Column("cpe_name", sa.Text()),
        sa.Column("is_vulnerable", sa.Boolean()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("vulnerability_id", "vendor", "product", "version_start", "version_end", "cpe_name", name="uq_affected_products_identity"),
    )
    op.create_index("ix_affected_products_product", "affected_products", ["product"])
    op.create_index("ix_affected_products_vendor", "affected_products", ["vendor"])
    op.create_table(
        "vulnerability_references",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("reference_type", sa.String(length=50)),
        sa.Column("source_name", sa.String(length=100)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.UniqueConstraint("vulnerability_id", "url", name="uq_vulnerability_reference_url"),
    )
    op.create_table(
        "vulnerability_metrics",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("metric_version", sa.String(length=30)),
        sa.Column("score", sa.REAL()),
        sa.Column("severity", sa.String(length=20)),
        sa.Column("vector", sa.Text()),
        sa.Column("metric_source", sa.String(length=30)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_table(
        "vulnerability_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("vulnerability_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False),
        sa.Column("field_name", sa.String(length=100), nullable=False),
        sa.Column("old_value", postgresql.JSONB()),
        sa.Column("new_value", postgresql.JSONB()),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("change_source", sa.String(length=30)),
    )
    op.create_table(
        "ingest_checkpoints",
        sa.Column("source", sa.String(length=30), primary_key=True, nullable=False),
        sa.Column("cursor_value", sa.Text(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )
    op.create_table(
        "ingestion_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("source", sa.String(length=30)),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="running"),
        sa.Column("fetched_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("inserted_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("skipped_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_summary", sa.Text()),
        sa.Column("duration_ms", sa.Integer()),
        sa.CheckConstraint("status IN ('running', 'success', 'partial', 'failed')", name="ck_ingestion_runs_status"),
    )
    op.create_index(
        "ix_ingestion_runs_source_started",
        "ingestion_runs",
        ["source", sa.text("started_at DESC")],
    )
    op.create_table(
        "platform_stats",
        sa.Column("key", sa.String(length=100), primary_key=True, nullable=False),
        sa.Column("value", postgresql.JSONB(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()")),
    )


def downgrade() -> None:
    op.drop_table("platform_stats")
    op.drop_index("ix_ingestion_runs_source_started", table_name="ingestion_runs")
    op.drop_table("ingestion_runs")
    op.drop_table("ingest_checkpoints")
    op.drop_table("vulnerability_history")
    op.drop_table("vulnerability_metrics")
    op.drop_table("vulnerability_references")
    op.drop_index("ix_affected_products_vendor", table_name="affected_products")
    op.drop_index("ix_affected_products_product", table_name="affected_products")
    op.drop_table("affected_products")
    op.drop_index("ix_vulnerability_tags_tag_id", table_name="vulnerability_tags")
    op.drop_table("vulnerability_tags")
    op.drop_index("ix_vulnerability_technologies_technology_id", table_name="vulnerability_technologies")
    op.drop_table("vulnerability_technologies")
    op.drop_table("tags")
    op.drop_table("technologies")
    op.drop_index("ix_vulnerabilities_record_kind", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_cve_id", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_source", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_severity", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_published_at_desc", table_name="vulnerabilities")
    op.drop_table("vulnerabilities")
