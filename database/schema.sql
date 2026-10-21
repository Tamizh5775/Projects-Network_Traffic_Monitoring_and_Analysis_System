CREATE TABLE IF NOT EXISTS capture_sessions (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    file_name VARCHAR(255) NOT NULL,
    file_hash CHAR(64) NOT NULL,
    started_at DATETIME NOT NULL,
    completed_at DATETIME NULL,
    total_packets BIGINT UNSIGNED NOT NULL DEFAULT 0,
    inserted_packets BIGINT UNSIGNED NOT NULL DEFAULT 0,
    skipped_packets BIGINT UNSIGNED NOT NULL DEFAULT 0,
    status ENUM('processing', 'completed', 'failed') NOT NULL DEFAULT 'processing',
    error_message TEXT NULL,
    UNIQUE KEY uq_capture_sessions_file_hash (file_hash),
    KEY idx_capture_sessions_started_at (started_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS packets (
    id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    session_id BIGINT UNSIGNED NOT NULL,
    timestamp DATETIME(6) NOT NULL,
    source_ip VARCHAR(45) NULL,
    destination_ip VARCHAR(45) NULL,
    protocol VARCHAR(32) NOT NULL,
    source_port SMALLINT UNSIGNED NULL,
    destination_port SMALLINT UNSIGNED NULL,
    packet_size INT UNSIGNED NOT NULL,
    CONSTRAINT fk_packets_session FOREIGN KEY (session_id)
      REFERENCES capture_sessions(id) ON DELETE RESTRICT,
    KEY idx_packets_session_id (session_id),
    KEY idx_packets_timestamp (timestamp),
    KEY idx_packets_protocol (protocol),
    KEY idx_packets_source_ip (source_ip),
    KEY idx_packets_destination_ip (destination_ip),
    KEY idx_packets_session_time (session_id, timestamp)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
