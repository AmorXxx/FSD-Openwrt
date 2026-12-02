-- Additive migration: never rewrites existing request rows or their primary key.
CREATE TABLE IF NOT EXISTS fsd_event_details (
 event_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 event_unix_ms BIGINT NULL,
 body_stored BOOLEAN NOT NULL,
 body_bytes BIGINT UNSIGNED NOT NULL,
 destination VARCHAR(80), planned_action VARCHAR(32)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS fsd_traffic_records (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 identity_key CHAR(64) CHARACTER SET ascii NOT NULL,
 device_id VARCHAR(128) NOT NULL,
 series VARCHAR(64) NOT NULL DEFAULT 'default',
 superseded BOOLEAN NOT NULL DEFAULT FALSE,
 kind ENUM('connection','http') NOT NULL,
 time_epoch DECIMAL(20,6) NOT NULL,
 source_ip VARCHAR(45), source_port INT,
 destination_ip VARCHAR(45), destination_port INT,
 domain VARCHAR(253), domain_source VARCHAR(32),
 protocol VARCHAR(32), state VARCHAR(32),
 method VARCHAR(32), path TEXT,
 details JSON NOT NULL,
 body LONGBLOB NULL,
 updated_at TIMESTAMP(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6),
 UNIQUE KEY identity_record(device_id,identity_key),
 KEY timeline(device_id,time_epoch), KEY source_time(source_ip,time_epoch),
 KEY kind_time(kind,time_epoch), KEY domain_time(domain,time_epoch)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS fsd_capture_files (
 id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
 device_id VARCHAR(128) NOT NULL, file_key CHAR(64) CHARACTER SET ascii NOT NULL,
 relative_path TEXT NOT NULL, size_bytes BIGINT UNSIGNED NOT NULL,
 status VARCHAR(32) NOT NULL, error TEXT,
 updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
 UNIQUE KEY capture_file(device_id,file_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
CREATE TABLE IF NOT EXISTS fsd_analysis_status (
 device_id VARCHAR(128) PRIMARY KEY, status VARCHAR(32) NOT NULL,
 details JSON NOT NULL, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS fsd_capture_sets (
 device_id VARCHAR(128) NOT NULL, set_key CHAR(64) CHARACTER SET ascii NOT NULL,
 files JSON NOT NULL, PRIMARY KEY(device_id,set_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
