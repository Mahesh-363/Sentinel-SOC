"""Lightweight SQLAlchemy declarative Base and URL normalization shared by models and migrations."""
from sqlalchemy.orm import declarative_base

Base = declarative_base()


def normalize_db_url(url: str) -> str:
    """Normalize postgresql:// to postgresql+psycopg2:// for SQLAlchemy 2.0 compatibility."""
    if url.startswith("postgresql://"):
        return url.replace("postgresql://", "postgresql+psycopg2://", 1)
    return url
