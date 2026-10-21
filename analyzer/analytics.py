"""Parameterized SQL analytics for imported packet metadata."""
from datetime import datetime
from typing import Any

from database.connection import connect

INTERVALS = {"minute": ("DATE_FORMAT(timestamp, '%Y-%m-%d %H:%i:00')",),
             "hour": ("DATE_FORMAT(timestamp, '%Y-%m-%d %H:00:00')",)}


def _query(sql: str, params: tuple = ()) -> list[dict[str, Any]]:
    conn = connect()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(sql, params)
        return list(cursor.fetchall())
    finally:
        cursor.close()
        conn.close()


def _filters(session_id=None, protocol=None, ip=None, start=None, end=None):
    where, params = [], []
    if session_id is not None:
        if int(session_id) < 1:
            raise ValueError("Session ID must be a positive integer.")
        where.append("session_id = %s")
        params.append(int(session_id))
    if protocol:
        where.append("protocol = %s")
        params.append(protocol.upper())
    if ip:
        where.append("(source_ip = %s OR destination_ip = %s)")
        params.extend([ip, ip])
    if start and end:
        if start > end:
            raise ValueError("Start timestamp must be earlier than or equal to end timestamp.")
    if start:
        where.append("timestamp >= %s")
        params.append(start)
    if end:
        where.append("timestamp <= %s")
        params.append(end)
    return (" WHERE " + " AND ".join(where) if where else ""), tuple(params)


def traffic_overview(session_id=None, protocol=None, ip=None, start=None, end=None):
    where, params = _filters(session_id, protocol, ip, start, end)
    return _query("SELECT COUNT(*) AS total_packets, COALESCE(SUM(packet_size),0) AS total_bytes FROM packets" + where, params)[0]


def protocol_statistics(session_id=None, protocol=None, ip=None, start=None, end=None):
    where, params = _filters(session_id, protocol, ip, start, end)
    return _query("SELECT protocol, COUNT(*) AS packet_count, SUM(packet_size) AS total_bytes FROM packets" + where + " GROUP BY protocol ORDER BY packet_count DESC", params)


def top_ips(field: str, limit: int = 10, **filters):
    columns = {"source": "source_ip", "destination": "destination_ip"}
    if field not in columns:
        raise ValueError("field must be source or destination")
    if not 1 <= int(limit) <= 100:
        raise ValueError("limit must be between 1 and 100")
    where, params = _filters(**filters)
    col = columns[field]
    return _query(f"SELECT {col} AS ip_address, COUNT(*) AS packet_count FROM packets{where}" +
                  f"{' AND' if where else ' WHERE'} {col} IS NOT NULL GROUP BY {col} ORDER BY packet_count DESC LIMIT %s",
                  params + (int(limit),))


def source_ip_statistics(**filters):
    where, params = _filters(**filters)
    return _query("SELECT source_ip, COUNT(*) AS packet_count, SUM(packet_size) AS total_bytes FROM packets" + where +
                  (" AND" if where else " WHERE") + " source_ip IS NOT NULL GROUP BY source_ip ORDER BY packet_count DESC", params)


def time_summary(interval: str = "minute", **filters):
    if interval not in INTERVALS:
        raise ValueError("interval must be minute or hour")
    where, params = _filters(**filters)
    expression = INTERVALS[interval][0]
    return _query(f"SELECT {expression} AS time_bucket, COUNT(*) AS packet_count, SUM(packet_size) AS total_bytes FROM packets" +
                  where + f" GROUP BY time_bucket ORDER BY time_bucket", params)


def packet_records(session_id=None, protocol=None, ip=None, start=None, end=None):
    where, params = _filters(session_id, protocol, ip, start, end)
    return _query("SELECT id,session_id,timestamp,source_ip,destination_ip,protocol,source_port,destination_port,packet_size FROM packets" +
                  where + " ORDER BY timestamp,id", params)


def stream_packet_records(session_id=None, protocol=None, ip=None, start=None, end=None, batch_size=1000):
    """Yield packet rows in batches so large CSV exports need little memory."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    where, params = _filters(session_id, protocol, ip, start, end)
    conn = connect()
    cursor = conn.cursor(dictionary=True, buffered=False)
    try:
        cursor.execute("SELECT id,session_id,timestamp,source_ip,destination_ip,protocol,source_port,destination_port,packet_size FROM packets" +
                       where + " ORDER BY timestamp,id", params)
        while True:
            batch = cursor.fetchmany(batch_size)
            if not batch:
                break
            yield from batch
    finally:
        cursor.close()
        conn.close()


def session_list():
    return _query("SELECT id,file_name,file_hash,started_at,completed_at,total_packets,inserted_packets,skipped_packets,status,error_message FROM capture_sessions ORDER BY started_at DESC")
