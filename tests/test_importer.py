import pytest
from scapy.layers.inet import IP, UDP
from scapy.utils import wrpcap

from analyzer.importer import DuplicateCaptureError, import_capture, validate_capture_path


class FakeCursor:
    def __init__(self, duplicate=False):
        self.duplicate = duplicate
        self.lastrowid = 7
        self.rows = []
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, params))

    def fetchone(self):
        return (1,) if self.duplicate else None

    def executemany(self, sql, rows):
        self.rows.extend(rows)

    def close(self):
        pass


class FakeConnection:
    def __init__(self, duplicate=False):
        self.cursor_obj = FakeCursor(duplicate)
        self.commits = 0
        self.rollbacks = 0

    def cursor(self):
        return self.cursor_obj

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def close(self):
        pass


def test_missing_capture():
    with pytest.raises(FileNotFoundError):
        validate_capture_path("missing.pcap")


def test_unsupported_extension(tmp_path):
    path = tmp_path / "capture.txt"
    path.write_text("not a capture")
    with pytest.raises(ValueError, match="Unsupported"):
        validate_capture_path(path)


def test_import_batches_and_completes(tmp_path):
    path = tmp_path / "two.pcap"
    wrpcap(str(path), [IP() / UDP(), IP(src="192.0.2.1") / UDP()])
    db = FakeConnection()
    result = import_capture(path, batch_size=1, connector=lambda: db)
    assert result == {"session_id": 7, "total_packets": 2, "inserted_packets": 2, "skipped_packets": 0}
    assert len(db.cursor_obj.rows) == 2
    assert db.commits >= 2
    assert "status='completed'" in db.cursor_obj.calls[-1][0]


def test_duplicate_import_is_friendly(tmp_path):
    path = tmp_path / "one.pcap"
    wrpcap(str(path), [IP() / UDP()])
    db = FakeConnection(duplicate=True)
    with pytest.raises(DuplicateCaptureError, match="already been imported"):
        import_capture(path, connector=lambda: db)


def test_failed_reader_cleans_partial_session(tmp_path, monkeypatch):
    path = tmp_path / "read-fail.pcap"
    wrpcap(str(path), [IP() / UDP()])
    class BrokenReader:
        def __init__(self, _path):
            self.count = 0
        def __iter__(self):
            return self
        def __next__(self):
            if self.count == 0:
                self.count += 1
                return IP() / UDP()
            raise OSError("damaged capture")
        def close(self):
            pass
    monkeypatch.setattr("analyzer.importer.PcapReader", BrokenReader)
    db = FakeConnection()
    with pytest.raises(RuntimeError, match="damaged capture"):
        import_capture(path, batch_size=1, connector=lambda: db)
    executed = [sql for sql, _ in db.cursor_obj.calls]
    assert any(sql.startswith("DELETE FROM packets") for sql in executed)
    assert any("status='failed'" in sql for sql in executed)
