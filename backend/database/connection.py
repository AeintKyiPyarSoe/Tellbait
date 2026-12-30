"""
Database connection, session management, and initialization.
"""

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import sessionmaker, Session
from backend.config import settings
from backend.database.models import Base
from typing import Generator

# SQLite specific config to enable foreign key support
connect_args = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args = {"check_same_thread": False}

engine = create_engine(
    settings.DATABASE_URL,
    connect_args=connect_args,
    echo=False
)

# Enable foreign keys for SQLite
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    if "sqlite" in settings.DATABASE_URL:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        # Overwrite deleted rows with zeros so purged scan text cannot be recovered from the file
        cursor.execute("PRAGMA secure_delete=ON")
        cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Columns added after the first release. `create_all` never alters existing tables, so databases
# created by an older build are upgraded in place here. (table, column, DDL type + default)
_ADDED_COLUMNS = [
    ("ocr_extractions", "line_coordinates", "JSON"),
    ("detected_urls", "threat_status", "VARCHAR(20) DEFAULT 'CLEAN'"),
    ("risk_assessments", "text_phishing_score", "INTEGER DEFAULT 0"),
]

def _apply_lightweight_migrations() -> None:
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table, column, ddl in _ADDED_COLUMNS:
            if table not in existing_tables:
                continue
            columns = {c["name"] for c in inspector.get_columns(table)}
            if column not in columns:
                # Identifiers come from the constant list above, never from user input
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))

def init_db():
    """Initializes tables, upgrades older databases, and seeds initial data."""
    Base.metadata.create_all(bind=engine)
    _apply_lightweight_migrations()
    from backend.database.seed import seed_brand_catalog, seed_malicious_domains
    with SessionLocal() as db:
        seed_brand_catalog(db)
        seed_malicious_domains(db)
