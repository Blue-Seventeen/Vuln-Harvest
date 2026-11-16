CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    seed_kind  TEXT NOT NULL,
    seed_value TEXT NOT NULL,
    scope_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS request (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    source       TEXT NOT NULL,
    method       TEXT NOT NULL,
    scheme       TEXT NOT NULL DEFAULT '',
    host_key     TEXT NOT NULL,
    path         TEXT NOT NULL,
    query_keys   TEXT NOT NULL DEFAULT '',
    url_raw      TEXT NOT NULL,
    req_headers  TEXT NOT NULL DEFAULT '',
    req_body     BLOB,
    resp_status  INTEGER NOT NULL DEFAULT 0,
    resp_headers TEXT NOT NULL DEFAULT '',
    resp_body    BLOB,
    dedup_key    TEXT NOT NULL,
    hit_count    INTEGER NOT NULL DEFAULT 1,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    raw_ref      TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_request_dedup ON request(run_id, dedup_key);
CREATE INDEX IF NOT EXISTS ix_request_host ON request(host_key);

CREATE TABLE IF NOT EXISTS finding (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id     INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    request_id INTEGER NOT NULL REFERENCES request(id) ON DELETE CASCADE,
    analyzer   TEXT NOT NULL,
    title      TEXT NOT NULL,
    verdict    TEXT NOT NULL DEFAULT 'suspected',
    confidence INTEGER NOT NULL DEFAULT 0,
    severity   TEXT NOT NULL DEFAULT 'Info',
    detail     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_finding_request ON finding(request_id);
-- 同一 (request_id, analyzer, title) 只留一条结论：重复执行分析不复制 finding，
-- 重跑只刷新 confidence/severity/detail/updated_at，verdict 保留人工与后续 AI 的判定。
CREATE UNIQUE INDEX IF NOT EXISTS ux_finding_dedup ON finding(request_id, analyzer, title);

CREATE TABLE IF NOT EXISTS finding_event (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    actor       TEXT NOT NULL,
    from_verdict TEXT NOT NULL,
    to_verdict  TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    at          TEXT NOT NULL
);
