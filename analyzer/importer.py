"""Incremental PCAP/PCAPNG import with recoverable session records."""
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from mysql.connector.errors import IntegrityError
from scapy.utils import PcapReader

from analyzer.packet_parser import parse_packet
from database.connection import connect

SUPPORTED_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
INSERT_SQL = ("INSERT INTO packets (session_id, timestamp, source_ip, destination_ip, protocol, "
              "source_port, destination_port, packet_size) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)")


class DuplicateCaptureError(ValueError):
    """Raised when the exact capture content was previously imported."""


def validate_capture_path(path: str | Path) -> Path:
    candidate = Path(path).expanduser()
    if candidate.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise ValueError("Unsupported file extension. Use .pcap, .pcapng, or .cap.")
    if not candidate.is_file():
        raise FileNotFoundError(f"Capture file not found: {candidate}")
    if not candidate.stat().st_mode & 0o444:
        raise PermissionError(f"Capture file is not readable: {candidate}")
    try:
        with candidate.open("rb") as source:
            source.read(1)
    except OSError as exc:
        raise PermissionError(f"Cannot read capture file: {exc}") from exc
    return candidate


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def import_capture(path: str | Path, batch_size: int = 500,
                   connector: Callable = connect) -> dict:
    """Import incrementally; on any processing error remove partial packet rows."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    capture = validate_capture_path(path)
    file_hash = sha256_file(capture)
    conn = connector()
    cursor = conn.cursor()
    session_id = None
    total = inserted = skipped = 0
    reader = None
    try:
        cursor.execute("SELECT id FROM capture_sessions WHERE file_hash = %s", (file_hash,))
        if cursor.fetchone():
            raise DuplicateCaptureError("This capture file has already been imported (same SHA-256 hash).")
        cursor.execute(
            "INSERT INTO capture_sessions (file_name,file_hash,started_at,status) VALUES (%s,%s,%s,'processing')",
            (capture.name, file_hash, datetime.now(timezone.utc).replace(tzinfo=None)),
        )
        session_id = cursor.lastrowid
        conn.commit()
        reader = PcapReader(str(capture))
        batch = []
        for packet in reader:
            total += 1
            try:
                row = parse_packet(packet)
                batch.append((session_id, row["timestamp"], row["source_ip"], row["destination_ip"],
                              row["protocol"], row["source_port"], row["destination_port"], row["packet_size"]))
            except (ValueError, TypeError, AttributeError, OverflowError):
                skipped += 1
            if len(batch) >= batch_size:
                cursor.executemany(INSERT_SQL, batch)
                inserted += len(batch)
                batch.clear()
                conn.commit()
        if batch:
            cursor.executemany(INSERT_SQL, batch)
            inserted += len(batch)
        cursor.execute("UPDATE capture_sessions SET completed_at=%s,total_packets=%s,inserted_packets=%s,skipped_packets=%s,status='completed' WHERE id=%s",
                       (datetime.now(timezone.utc).replace(tzinfo=None), total, inserted, skipped, session_id))
        conn.commit()
        return {"session_id": session_id, "total_packets": total, "inserted_packets": inserted, "skipped_packets": skipped}
    except DuplicateCaptureError:
        conn.rollback()
        raise
    except Exception as exc:
        conn.rollback()
        if isinstance(exc, IntegrityError) and getattr(exc, "errno", None) == 1062:
            raise DuplicateCaptureError("This capture file has already been imported (same SHA-256 hash).") from exc
        if session_id is not None:
            try:
                cursor.execute("DELETE FROM packets WHERE session_id=%s", (session_id,))
                cursor.execute("UPDATE capture_sessions SET completed_at=%s,total_packets=%s,inserted_packets=0,skipped_packets=%s,status='failed',error_message=%s WHERE id=%s",
                               (datetime.now(timezone.utc).replace(tzinfo=None), total, skipped, str(exc)[:2000], session_id))
                conn.commit()
            except Exception:
                conn.rollback()
        raise RuntimeError(f"Capture import failed: {exc}") from exc
    finally:
        if reader is not None:
            reader.close()
        cursor.close()
        conn.close()
