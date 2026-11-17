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

-- request 里有两类列，含义不能混：
--   * 证据列（url_raw / request_line / req_headers / req_body / resp_headers / resp_body）
--     逐字节来自抓到的输入，只许是输入的切片，不许是解析后重新渲染的值。url_raw 因此存的是
--     **request-target 原文**（`/p?q` 或 `http://h/p`），不是重新拼出来的绝对 URL；
--     需要绝对 URL 的地方（去重、聚合）从 scheme + host_key + url_raw 现算。
--   * 派生列（method / scheme / scheme_captured / host_key / path / query_keys）随时可以重算，
--     允许归一、允许补默认值。scheme_captured 说明 scheme 是抓到的(1)还是补的默认值(0)：
--     origin-form 的 `GET /p HTTP/1.1` 没有 scheme 可抓，补 http 是允许的，冒充"抓到的"不允许。
CREATE TABLE IF NOT EXISTS request (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    source          TEXT NOT NULL,
    method          TEXT NOT NULL,
    scheme          TEXT NOT NULL DEFAULT '',
    scheme_captured INTEGER NOT NULL DEFAULT 0,
    host_key        TEXT NOT NULL,
    path            TEXT NOT NULL,
    query_keys      TEXT NOT NULL DEFAULT '',
    url_raw         TEXT NOT NULL,
    request_line    TEXT NOT NULL DEFAULT '',
    req_headers     TEXT NOT NULL DEFAULT '',
    req_body        BLOB,
    resp_status     INTEGER NOT NULL DEFAULT 0,
    resp_headers    TEXT NOT NULL DEFAULT '',
    resp_body       BLOB,
    dedup_key       TEXT NOT NULL,
    hit_count       INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    raw_ref         TEXT NOT NULL DEFAULT ''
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

-- 一条后到的观测永远不许把它没抓到的响应证据抹掉：三列同时被清成 0/''/NULL 就是
-- "从'抓到过响应'退回'没抓到过响应'"，那不是更新，是销毁证据（不变式 I3）。
--
-- 这是第五次复发的那个缺陷的机械守卫：应用层的 CASE 守卫（见 store.InsertOrMergeRequest）
-- 每个列各带一个"我有没有东西要说"的谓词，正常情况下根本不会走到这条触发器上；它存在的
-- 意义是当有人把那四个 CASE 合并回一个组谓词、或干脆写成无条件刷新时，SQLite 自己报错，
-- 而不是让一条 UPDATE 安静地把证据抹掉。写成 BEFORE UPDATE + RAISE(ABORT) 而不是
-- AFTER：AFTER 触发器要靠回滚去抵消已经发出的写入，而这里一句都不许写进去。
CREATE TRIGGER IF NOT EXISTS request_evidence_never_cleared
BEFORE UPDATE ON request
WHEN (old.resp_status <> 0 OR old.resp_headers <> '' OR old.resp_body IS NOT NULL)
 AND new.resp_status = 0 AND new.resp_headers = '' AND new.resp_body IS NULL
BEGIN SELECT RAISE(ABORT, 'refusing to blank captured response evidence'); END;

