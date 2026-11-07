-- Migration: make the schema complete for full-fidelity backups
--
-- WHY THIS EXISTS
-- The backup service exports 28 tables with EVERY column, and the JSON
-- restore path only writes columns that exist in the target database. Any
-- table or column that is missing from the target is silently skipped, so a
-- restore onto a fresh server would come back incomplete.
--
-- The tables below were only ever created by a migration file that the boot
-- runner never executed, or by a runtime CREATE TABLE, or not at all:
--   device_credentials            add_device_credentials.sql was never run
--   proxies                       add_proxies_table.sql was never run
--   turnstile_widgets             add_turnstile_pool.sql was never run
--   turnstile_widget_assignment   add_turnstile_pool.sql was never run
--   scanner_blocklist             created at runtime by the scanner service
--   export_hosts                  created at runtime by server.js
--   user_notice_dismissals        created NOWHERE, although the user route
--                                  inserts into it and swallows the error
-- The columns below had the same problem: they only existed on installs where
-- a migration happened to be applied by hand.
--
-- IDEMPOTENCY: CREATE TABLE IF NOT EXISTS is safe to re-run. The ALTER
-- statements are plain (no IF NOT EXISTS, which MySQL does not support for
-- ADD COLUMN portably) - the runner in server.js wraps every statement in
-- try/catch and ignores the error, so a duplicate column is harmless.
--
-- IMPORTANT: the runner splits this file on semicolons, so no comment in this
-- file may contain a semicolon.

CREATE TABLE IF NOT EXISTS device_credentials (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    tenant_id VARCHAR(128) NOT NULL,
    device_id VARCHAR(128) NOT NULL,
    device_certificate_encrypted TEXT,
    certificate_der_base64 TEXT NULL,
    encrypted_private_key TEXT NOT NULL,
    prt_cookie_encrypted TEXT,
    session_key_encrypted TEXT NULL,
    user_principal_name VARCHAR(320),
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_used DATETIME,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY unique_user_tenant (user_id, tenant_id),
    KEY idx_tenant (tenant_id),
    KEY idx_device_id (device_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS proxies (
    id INT AUTO_INCREMENT PRIMARY KEY,
    proxy_host VARCHAR(255) NOT NULL,
    proxy_port INT NOT NULL,
    proxy_username VARCHAR(255),
    proxy_password VARCHAR(255),
    proxy_type ENUM('http', 'https', 'socks5') DEFAULT 'http',
    status ENUM('active', 'inactive', 'failed') DEFAULT 'active',
    last_used DATETIME NULL,
    success_count INT DEFAULT 0,
    fail_count INT DEFAULT 0,
    max_failures INT DEFAULT 5,
    notes TEXT,
    created_at DATETIME DEFAULT NOW(),
    updated_at DATETIME DEFAULT NOW() ON UPDATE NOW()
);

CREATE TABLE IF NOT EXISTS turnstile_widgets (
    id              INT             AUTO_INCREMENT PRIMARY KEY,
    widget_id       VARCHAR(64)     NOT NULL UNIQUE,
    site_key        VARCHAR(128)    NOT NULL,
    secret_key      VARCHAR(256)    NOT NULL,
    status          ENUM('active','paused','retired') NOT NULL DEFAULT 'active',
    origin_domains  JSON,
    max_concurrent  INT             NOT NULL DEFAULT 50,
    active_count    INT             NOT NULL DEFAULT 0,
    health_status   ENUM('healthy','degraded','failing') NOT NULL DEFAULT 'healthy',
    last_health_check TIMESTAMP     NULL,
    created_at      TIMESTAMP       DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP       DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    description     VARCHAR(256)    NULL,
    INDEX idx_tw_status (status),
    INDEX idx_tw_active (active_count),
    INDEX idx_tw_widget_id (widget_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS turnstile_widget_assignment (
    id          INT           AUTO_INCREMENT PRIMARY KEY,
    link_id     INT           NOT NULL,
    widget_id   VARCHAR(64)   NOT NULL,
    hostname    VARCHAR(256)  NULL,
    assigned_at TIMESTAMP     DEFAULT CURRENT_TIMESTAMP,
    released_at TIMESTAMP     NULL,
    CONSTRAINT fk_twa_link   FOREIGN KEY (link_id)   REFERENCES links(id) ON DELETE CASCADE,
    CONSTRAINT fk_twa_widget FOREIGN KEY (widget_id) REFERENCES turnstile_widgets(widget_id) ON DELETE CASCADE,
    INDEX idx_twa_link (link_id),
    INDEX idx_twa_widget (widget_id),
    INDEX idx_twa_widget_active (widget_id, released_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS scanner_blocklist (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip VARCHAR(45) NOT NULL,
    source VARCHAR(32) NOT NULL DEFAULT 'manual',
    user_agent VARCHAR(512) NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_scanner_blocklist_ip (ip),
    KEY idx_scanner_blocklist_source (source)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS export_hosts (
    host VARCHAR(255) NOT NULL,
    link_id INT NOT NULL,
    added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (host, link_id)
);

CREATE TABLE IF NOT EXISTS user_notice_dismissals (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    notice_id INT NOT NULL,
    dismissed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_user_notice (user_id, notice_id),
    KEY idx_user_notice_user (user_id),
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

ALTER TABLE captured_tokens ADD COLUMN name VARCHAR(255) NULL;

ALTER TABLE captured_tokens ADD COLUMN token_status ENUM('active','revoked','expired') DEFAULT 'active';

ALTER TABLE captured_tokens ADD COLUMN prt TEXT NULL;

ALTER TABLE captured_tokens ADD COLUMN session_key_jwe TEXT NULL;

ALTER TABLE captured_tokens ADD COLUMN device_tenant_id VARCHAR(255) NULL;

ALTER TABLE captured_tokens ADD COLUMN tgt_ad TEXT NULL;

ALTER TABLE captured_tokens ADD COLUMN tgt_cloud TEXT NULL;

ALTER TABLE captured_tokens ADD COLUMN kerberos_top_level_names TEXT NULL;

ALTER TABLE captured_tokens ADD COLUMN tgt_cloud_sessionkey TEXT NULL;

ALTER TABLE captured_tokens ADD COLUMN account_type ENUM('personal','work_school','unknown') DEFAULT 'unknown';

ALTER TABLE captured_tokens ADD COLUMN client_id VARCHAR(128) DEFAULT '4813382a-8fa7-425e-ab75-3b753aab3abb';

ALTER TABLE captured_tokens ADD COLUMN client_info TEXT NULL;

ALTER TABLE links ADD COLUMN anti_bot_enabled TINYINT(1) DEFAULT 1;

ALTER TABLE links ADD COLUMN anti_bot_mode ENUM('challenge','block') DEFAULT 'challenge';

ALTER TABLE links ADD COLUMN anti_bot_challenge_type ENUM('captcha','invisible') DEFAULT 'invisible';

ALTER TABLE users ADD COLUMN login_key_encrypted TEXT NULL;

ALTER TABLE device_credentials ADD COLUMN session_key_encrypted TEXT NULL;

ALTER TABLE device_credentials ADD COLUMN certificate_der_base64 TEXT NULL;
