"""MySQL connection and safe schema initialization."""
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import mysql.connector
from mysql.connector import Error

from config import settings


def connect():
    """Create a configured MySQL connection, with a user-facing error."""
    settings.validate()
    try:
        return mysql.connector.connect(
            host=settings.db_host, port=settings.db_port, user=settings.db_user,
            password=settings.db_password, database=settings.db_name,
        )
    except Error as exc:
        raise ConnectionError(f"Could not connect to MySQL: {exc}") from exc


@contextmanager
def connection() -> Iterator:
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def initialize_schema() -> None:
    """Create missing tables without dropping or resetting existing data."""
    sql = (Path(__file__).with_name("schema.sql")).read_text(encoding="utf-8")
    conn = connect()
    cursor = conn.cursor()
    try:
        for statement in sql.split(";"):
            if statement.strip():
                cursor.execute(statement)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cursor.close()
        conn.close()
