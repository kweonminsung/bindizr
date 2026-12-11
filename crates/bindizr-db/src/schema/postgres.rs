//! PostgreSQL DDL: name columns compare bytewise (`COLLATE "C"`), as MySQL's
//! binary collations and SQLite do, so listings order alike on every backend.

/// Return the statements that create the application schema.
pub(crate) fn table_creation_queries() -> Vec<&'static str> {
    vec![
        r#"
        CREATE TABLE IF NOT EXISTS dnssec_policies (
            id SERIAL PRIMARY KEY,
            name VARCHAR(255) COLLATE "C" UNIQUE NOT NULL,
            algorithm INTEGER NOT NULL,
            denial VARCHAR(8) NOT NULL,
            key_layout TEXT NOT NULL DEFAULT 'csk',
            signature_validity_days INTEGER NOT NULL,
            signature_refresh_days INTEGER NOT NULL,
            zsk_lifetime_days INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL
        );
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS zones (
            id SERIAL PRIMARY KEY,
            name VARCHAR(1020) COLLATE "C" UNIQUE NOT NULL,
            mname VARCHAR(1020) NOT NULL,
            rname VARCHAR(1020) NOT NULL,
            default_ttl BIGINT NOT NULL,
            serial BIGINT NOT NULL,
            refresh INTEGER NOT NULL,
            retry INTEGER NOT NULL,
            expire INTEGER NOT NULL,
            minimum_ttl BIGINT NOT NULL,
            dnssec_policy_id INTEGER NULL,
            parent_ns_addrs VARCHAR(1024) NULL,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            description VARCHAR(255),
            created_at TIMESTAMPTZ NOT NULL,
            FOREIGN KEY (dnssec_policy_id) REFERENCES dnssec_policies(id)
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_zones_dnssec_policy ON zones(dnssec_policy_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS records (
            id SERIAL PRIMARY KEY,
            name VARCHAR(1024) COLLATE "C" NOT NULL,
            record_type VARCHAR(50) NOT NULL,
            value TEXT NOT NULL,
            display_value TEXT NOT NULL,
            ttl BIGINT NOT NULL,
            priority INTEGER,
            created_at TIMESTAMPTZ NOT NULL,
            zone_id INTEGER NOT NULL,
            CHECK ((record_type IN ('MX', 'SRV')) = (priority IS NOT NULL)),
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_records_zone_name ON records(zone_id, name);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_records_zone_type ON records(zone_id, record_type);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS zone_record_changes (
            id SERIAL PRIMARY KEY,
            zone_id INTEGER NOT NULL,
            serial BIGINT NOT NULL,
            operation VARCHAR(10) NOT NULL,
            record_name VARCHAR(1024) COLLATE "C" NOT NULL,
            record_type VARCHAR(50) NOT NULL,
            record_value TEXT,
            record_rdata BYTEA,
            record_ttl BIGINT NOT NULL,
            record_priority INTEGER,
            derived BOOLEAN NOT NULL DEFAULT FALSE,
            created_at TIMESTAMPTZ NOT NULL,
            CHECK ((derived = TRUE AND record_value IS NULL AND record_rdata IS NOT NULL)
                OR (derived = FALSE AND record_value IS NOT NULL AND record_rdata IS NULL)),
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_zone_record_changes_serial ON zone_record_changes(zone_id, serial);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_zone_record_changes_created ON zone_record_changes(created_at);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS zone_versions (
            id SERIAL PRIMARY KEY,
            zone_id INTEGER NOT NULL,
            serial BIGINT NOT NULL,
            mname TEXT NOT NULL,
            rname TEXT NOT NULL,
            default_ttl BIGINT NOT NULL,
            refresh INTEGER NOT NULL,
            retry INTEGER NOT NULL,
            expire INTEGER NOT NULL,
            minimum_ttl BIGINT NOT NULL,
            source VARCHAR(16) NOT NULL,
            actor_kind VARCHAR(16),
            actor_name VARCHAR(255),
            created_at TIMESTAMPTZ NOT NULL,
            CONSTRAINT chk_zone_versions_actor CHECK (
                (actor_kind IS NULL AND actor_name IS NULL)
                OR (actor_kind IS NOT NULL AND actor_name IS NOT NULL
                    AND actor_kind IN ('token', 'tsig_key'))
            ),
            UNIQUE(zone_id, serial),
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_zone_versions_created ON zone_versions(created_at);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS roles (
            id SERIAL PRIMARY KEY,
            name VARCHAR(255) COLLATE "C" UNIQUE NOT NULL,
            description VARCHAR(255),
            created_at TIMESTAMPTZ NOT NULL
        );
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS api_tokens (
            id SERIAL PRIMARY KEY,
            name VARCHAR(255) UNIQUE NOT NULL,
            token_hash VARCHAR(64) UNIQUE NOT NULL,
            description VARCHAR(255),
            role_id INTEGER NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ,
            last_used_at TIMESTAMPTZ,
            FOREIGN KEY (role_id) REFERENCES roles(id)
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_api_tokens_role ON api_tokens(role_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS catalog_zones (
            name VARCHAR(1020) COLLATE "C" PRIMARY KEY,
            digest VARCHAR(64) NOT NULL,
            serial BIGINT NOT NULL
        );
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS dnssec_withdrawals (
            zone_id INTEGER PRIMARY KEY,
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS tsig_keys (
            id SERIAL PRIMARY KEY,
            name VARCHAR(255) COLLATE "C" UNIQUE NOT NULL,
            algorithm VARCHAR(32) NOT NULL,
            secret VARCHAR(255) NOT NULL,
            role_id INTEGER NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            FOREIGN KEY (role_id) REFERENCES roles(id)
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_tsig_keys_role ON tsig_keys(role_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS secondaries (
            id SERIAL PRIMARY KEY,
            name VARCHAR(255) COLLATE "C" UNIQUE NOT NULL,
            address VARCHAR(255) COLLATE "C" UNIQUE NOT NULL,
            enabled BOOLEAN NOT NULL DEFAULT TRUE,
            notify_tsig_key_id INTEGER NULL,
            created_at TIMESTAMPTZ NOT NULL,
            FOREIGN KEY (notify_tsig_key_id) REFERENCES tsig_keys(id)
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_secondaries_notify_tsig_key ON secondaries(notify_tsig_key_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS transfer_log (
            id SERIAL PRIMARY KEY,
            client_ip VARCHAR(45) COLLATE "C" NOT NULL,
            zone_id INTEGER NOT NULL,
            kind VARCHAR(4) NOT NULL,
            result VARCHAR(7) NOT NULL,
            transport VARCHAR(3) NOT NULL,
            incremental BOOLEAN NOT NULL,
            serial BIGINT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            error_code TEXT NULL,
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_transfer_log_client_zone ON transfer_log(client_ip, zone_id, id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_transfer_log_zone ON transfer_log(zone_id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_transfer_log_created ON transfer_log(created_at);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS access_log (
            id BIGSERIAL PRIMARY KEY,
            source VARCHAR(8) NOT NULL,
            client_ip VARCHAR(45) COLLATE "C" NOT NULL,
            method VARCHAR(16) NOT NULL,
            target TEXT COLLATE "C" NOT NULL,
            response_code VARCHAR(16) NOT NULL,
            result VARCHAR(6) NOT NULL,
            actor_kind VARCHAR(16),
            actor_name VARCHAR(255) COLLATE "C",
            error_code TEXT NULL,
            requested_at TIMESTAMPTZ NOT NULL,
            CONSTRAINT chk_access_log_actor CHECK (
                (actor_kind IS NULL AND actor_name IS NULL)
                OR (actor_kind IS NOT NULL AND actor_name IS NOT NULL
                    AND actor_kind IN ('token', 'tsig_key'))
            )
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_access_log_requested ON access_log(requested_at);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_access_log_client ON access_log(client_ip);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_access_log_actor ON access_log(actor_name);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS activity_log (
            id BIGSERIAL PRIMARY KEY,
            operation VARCHAR(64) NOT NULL,
            result VARCHAR(64) NOT NULL,
            target_name VARCHAR(1024) COLLATE "C",
            zone_name VARCHAR(1024) COLLATE "C",
            record_id INTEGER,
            record_name VARCHAR(1024) COLLATE "C",
            record_type VARCHAR(16),
            source VARCHAR(16) NOT NULL,
            actor_kind VARCHAR(16),
            actor_name VARCHAR(255),
            created_at TIMESTAMPTZ NOT NULL,
            detail TEXT,
            CONSTRAINT chk_activity_log_actor CHECK (
                (actor_kind IS NULL AND actor_name IS NULL)
                OR (actor_kind IS NOT NULL AND actor_name IS NOT NULL
                    AND actor_kind IN ('token', 'tsig_key'))
            )
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_activity_log_created ON activity_log(created_at);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS role_grants (
            id SERIAL PRIMARY KEY,
            role_id INTEGER NOT NULL,
            zone_id INTEGER NULL,
            actions VARCHAR(512) NOT NULL,
            record_name_pattern VARCHAR(1024) COLLATE "C" NOT NULL,
            record_types VARCHAR(255) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_role_grants_role_zone ON role_grants(role_id, zone_id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_role_grants_zone ON role_grants(zone_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS dnssec_keys (
            id SERIAL PRIMARY KEY,
            zone_id INTEGER NOT NULL,
            role VARCHAR(8) NOT NULL,
            algorithm INTEGER NOT NULL,
            key_tag INTEGER NOT NULL,
            public_key TEXT NOT NULL,
            private_key TEXT NOT NULL,
            state VARCHAR(16) NOT NULL,
            state_changed_at TIMESTAMPTZ NOT NULL,
            eligible_at TIMESTAMPTZ NOT NULL,
            max_signed_ttl BIGINT NOT NULL DEFAULT 0,
            created_at TIMESTAMPTZ NOT NULL,
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_dnssec_keys_zone ON dnssec_keys(zone_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS dnssec_records (
            id SERIAL PRIMARY KEY,
            zone_id INTEGER NOT NULL,
            name VARCHAR(1024) COLLATE "C" NOT NULL,
            record_type INTEGER NOT NULL,
            covered_record_type INTEGER,
            ttl BIGINT NOT NULL,
            rdata BYTEA NOT NULL,
            expires_at TIMESTAMPTZ,
            record_set_digest VARCHAR(64),
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_dnssec_records_zone ON dnssec_records(zone_id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_dnssec_records_expires ON dnssec_records(expires_at, zone_id);
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS system (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        "#,
        r#"
        CREATE TABLE IF NOT EXISTS sync_log (
            id BIGSERIAL PRIMARY KEY,
            zone_id INTEGER NOT NULL,
            secondary_id INTEGER NOT NULL,
            zone_name VARCHAR(1020) COLLATE "C" NOT NULL,
            address TEXT NOT NULL,
            checked_at TIMESTAMPTZ NOT NULL,
            first_abnormal_at TIMESTAMPTZ,
            round_serial BIGINT NOT NULL,
            consecutive_failures BIGINT NOT NULL,
            status VARCHAR(24) NOT NULL,
            expected_serial BIGINT NOT NULL,
            visible_serial BIGINT,
            error TEXT,
            active BOOLEAN NOT NULL,
            confirmed BOOLEAN NOT NULL,
            incident_id BIGINT,
            notified_at TIMESTAMPTZ,
            notify_result VARCHAR(24),
            notify_error TEXT,
            closed_at TIMESTAMPTZ,
            close_reason VARCHAR(24),
            recovered_serial BIGINT,
            CHECK (first_abnormal_at IS NOT NULL OR (NOT active AND NOT confirmed)),
            CHECK (closed_at IS NULL OR (confirmed AND NOT active)),
            FOREIGN KEY (incident_id) REFERENCES sync_log(id) ON DELETE SET NULL,
            FOREIGN KEY (zone_id) REFERENCES zones(id) ON DELETE CASCADE,
            FOREIGN KEY (secondary_id) REFERENCES secondaries(id) ON DELETE CASCADE
        );
        "#,
        r#"
        CREATE UNIQUE INDEX IF NOT EXISTS uq_sync_log_active
            ON sync_log(zone_id, secondary_id) WHERE active;
        "#,
        r#"
        CREATE UNIQUE INDEX IF NOT EXISTS uq_sync_log_open
            ON sync_log(zone_id, secondary_id) WHERE confirmed AND closed_at IS NULL;
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_sync_log_zone ON sync_log(zone_id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_sync_log_checked ON sync_log(checked_at, id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_sync_log_closed ON sync_log(closed_at) WHERE confirmed;
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_sync_log_secondary ON sync_log(secondary_id, checked_at, id);
        "#,
        r#"
        CREATE INDEX IF NOT EXISTS idx_sync_log_incident ON sync_log(incident_id);
        "#,
    ]
}

/// Return the statement that seeds the built-in `default` DNSSEC policy.
pub(crate) fn default_policy_seed() -> &'static str {
    r#"
    INSERT INTO dnssec_policies (name, algorithm, denial, key_layout, signature_validity_days,
        signature_refresh_days, zsk_lifetime_days, created_at)
    SELECT 'default', 13, 'nsec3', 'csk', 14, 5, 0, $1::timestamptz
    WHERE NOT EXISTS (SELECT 1 FROM dnssec_policies WHERE name = 'default');
    "#
}

/// Ensure the built-in role exists. Binds its name, description and creation
/// time, then its name again for the existence check.
pub(crate) fn admin_role_seed() -> &'static str {
    r#"
    INSERT INTO roles (name, description, created_at)
    SELECT $1, $2, $3::timestamptz
    WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = $4);
    "#
}

/// Give the built-in role its one grant, every action in all zones, unless it
/// holds one. Binds the action list, the creation time and the role's name.
pub(crate) fn admin_grant_seed() -> &'static str {
    r#"
    INSERT INTO role_grants (role_id, zone_id, actions, record_name_pattern, record_types, created_at)
    SELECT r.id, NULL::integer, $1, '*', '*', $2::timestamptz FROM roles r
    WHERE r.name = $3
      AND NOT EXISTS (SELECT 1 FROM role_grants g WHERE g.role_id = r.id);
    "#
}
