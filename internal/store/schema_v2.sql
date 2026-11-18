-- schema v2：在 v1 之上加一层"项目"，并把授权范围从 run 挪到 project。
--
-- 与 v1 的三处差别（其余逐字未动）：
--   1. 新表 project：一个项目承载多个采集批次（run），授权范围（scope_json）属于项目，
--      而不是属于某一次采集；
--   2. run 加 project_id；run 上那份 scope_json 去掉（v1 里没有任何代码写过它，见下）；
--   3. run.project_id 的存在性由触发器守着（理由见文件末尾）。
--
-- 为什么 scope_json 从 run 移到 project：授权是"对这批目标可以做到哪一天"这类跨批次的事实，
-- 挂在 run 上意味着每一批都要重填一次，而 v1 里没有任何写入通道——它从第一天起就是 '{}'，
-- 一次都没有被读过。挪到 project 之后，"授权剩 N 天"这类显示才有唯一的来源。
--
-- 迁移 v1 库的路径在 db.go 的 migrateSchema 里：加表、加列、挪字段都在一个事务里完成，
-- 不需要用户删库。

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- project 是顶层容器：请求仍然挂在 run 上（"一个批次采集到什么"），run 属于一个项目。
--
-- scope_json 的形状由读侧解释（internal/store/project.go 的 ReadAuthorization）：本 build
-- 只认 {"authorized_until":"YYYY-MM-DD"} 一个键，没有这个键就等于"没有授权信息"——不是
-- "剩余 0 天"。空值必须能被表达出来，所以这一列不许写成 NOT NULL 的语义默认值 '0'。
CREATE TABLE IF NOT EXISTS project (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    name       TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'active',
    scope_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    notes      TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS run (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES project(id),
    seed_kind  TEXT NOT NULL,
    seed_value TEXT NOT NULL,
    started_at TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'running'
);
CREATE INDEX IF NOT EXISTS ix_run_project ON run(project_id);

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
    -- resp_headers 与 resp_body 的"空值语义"**刻意不对称**，别照着一个改另一个：
    --   resp_body  NULL = 这次没抓到响应体；零长 BLOB = 抓到了、就是空的（两种都表达得出来，
    --              所以合并时可以按 IS NOT NULL 判定"这次有没有东西要说"）。
    --   resp_headers 只有 ''：'抓到一个空头部块'与'这次没抓到头部'在这里是同一个值，所以合并
    --              只能把 '' 当成"没东西要说"，一条没有头的观测会保留上一包的头部块。
    -- 要对称就得把它改成可空（NULL vs ''），那是一次需要重建表的 schema 变更，M1 不做；
    -- 这条不对称写在 upsertRequestSQL 的文档里，两处说法必须一致。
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

-- 一条后到的观测永远不许把它没抓到的响应证据抹掉：任何一列从"有"退回"没有"都是销毁证据
-- （不变式 I3），三列**各自独立**判定。
--
-- 判据按列写，不按"三列同时归零"写。以前只有三列全零才 abort，于是一条**状态还在、头和体被
-- 清空**的 UPDATE（正是发现 3 的原始形状：{status:200, headers:'', body:NULL}）会被安静放行——
-- 证据没了，触发器一声不响。现在这三条各自成立就 abort：
--   resp_status  非 0  -> 0
--   resp_headers 非空 -> 空
--   resp_body    非 NULL -> NULL
--
-- "任何一列退化就 abort"不等于"禁止刷新响应"。应用层的分列谓词（见 upsertRequestSQL）本来就
-- 不会让一列退化：一条合法合并（包括 204/HEAD 这种新响应本来就没有体的情况）写进去的
-- new 值就是旧值，够不到这条 WHEN。
--
-- **body 这一条只拦 NULL，不拦"被换成零长 BLOB"。** 一个抓到的 3 字节响应体被一条 UPDATE
-- 改成零长 BLOB，字节确实没了，而这条触发器放行——这是刻意的，不是漏子：导入端点的
-- "resp_body": "" 表示"抓到了、就是空的"（NULL 才是"没抓到"），两种意思在列里都只能落成
-- 非 NULL 的零长值，这一层分不出"抹掉"与"明确报告空"。把"静默抹掉"挡在门外的是应用层的
-- 分列谓词与 store 的证据校验（resp_body 只能是输入缓冲区的切片）；这条触发器守的是
-- "绕过应用层直接 UPDATE"的那一类，而它对 body 只能守到 NULL 为止。
--
-- 写成 BEFORE UPDATE + RAISE(ABORT) 而不是 AFTER：AFTER 要靠回滚去抵消已经发出的写入，
-- 而这里一个字节都不许写进去。
--
-- 名字只说它真正守的那一半：**响应**证据的三列。请求侧的列（req_headers / req_body /
-- url_raw / request_line）不在任何 SQL 守卫之内——产品自己的合并语句根本不写它们
-- （见 upsertRequestSQL 的 DO UPDATE 列表），但一条直接 UPDATE 可以一声不响地把它们清空。
--
-- 这一行 DROP 是给**已经建过的库**用的：触发器在上一个版本里叫 request_evidence_never_cleared，
-- 而 CREATE TRIGGER IF NOT EXISTS 只会再加一个——于是老名字（一个读起来比它守的范围更宽的
-- 名字）会永远留在那种长期保存的证据库里。行为一样，名字不该一样。丢掉旧名字再建新的，
-- 任何一条路径之后（新的或旧的库）都只剩一个、且是新名字的那个。
DROP TRIGGER IF EXISTS request_evidence_never_cleared;
CREATE TRIGGER IF NOT EXISTS response_evidence_never_cleared
BEFORE UPDATE ON request
WHEN (old.resp_status <> 0 AND new.resp_status = 0)
  OR (old.resp_headers <> '' AND new.resp_headers = '')
  OR (old.resp_body IS NOT NULL AND new.resp_body IS NULL)
BEGIN SELECT RAISE(ABORT, 'refusing to blank captured response evidence'); END;

-- run.project_id 必须指向一个存在的项目。**这条触发器在新库上是多余的**（新库的 run 列自带
-- REFERENCES project(id)，由 _foreign_keys=1 执行），它承重的地方是从 v1 升级上来的库：
-- 那种库的 project_id 只能用 ALTER TABLE ADD COLUMN 加上，而 SQLite 不允许这样加一个带
-- REFERENCES 的 NOT NULL 列（实测错误：Cannot add a REFERENCES column with non-NULL default
-- value）；把它"重建"出来更糟——实测 SQLite 3.54 在 ALTER TABLE ... RENAME 时无条件改写
-- 其它表的 REFERENCES 子句，而 request.run_id 指向 run：重命名父表会让这一列改指向新名字，
-- 随后 DROP 掉旧表就把所有已捕获的请求级联删掉（实测 2 行 → 0 行）。那违反 I3
-- （任何单点失败不得损坏已入库的证据），所以升级路径选择"加列 + 触发器"，而不是"重建表"。
-- 于是两种形状的行为一致：非法的 project_id 在写入前就被拒绝，只是拒绝它的是外键还是这条
-- 触发器，取决于这个库的出身。
DROP TRIGGER IF EXISTS run_project_must_exist_insert;
CREATE TRIGGER IF NOT EXISTS run_project_must_exist_insert
BEFORE INSERT ON run
WHEN new.project_id IS NULL OR NOT EXISTS (SELECT 1 FROM project WHERE id = new.project_id)
BEGIN SELECT RAISE(ABORT, 'run.project_id must reference an existing project'); END;

DROP TRIGGER IF EXISTS run_project_must_exist_update;
CREATE TRIGGER IF NOT EXISTS run_project_must_exist_update
BEFORE UPDATE OF project_id ON run
WHEN new.project_id IS NULL OR NOT EXISTS (SELECT 1 FROM project WHERE id = new.project_id)
BEGIN SELECT RAISE(ABORT, 'run.project_id must reference an existing project'); END;

-- project.name 必须唯一：界面上认一个项目靠的是名字（卡片、顶栏、"进入"），两个同名项目
-- 会让"进入哪一个"变成猜，而猜错的后果是往另一个项目里导数据。生产路径只有在
-- store.CreateProject 一个入口（它在写事务里用 WHERE NOT EXISTS 拦一次），这条触发器是
-- **第二道**：它挡的是绕过那个函数直接 INSERT 的写入（CLI 脚本、手工 sqlite3）。
--
-- 为什么是触发器而不是 CREATE UNIQUE INDEX：一份已经被外部改成重名的库里，建唯一索引会让
-- 下一次 Migrate 失败、整个应用打不开（一个历史错误变成一次启动失败）；触发器只让**新的**
-- 重名写入失败，已有的行不需要为一条新规则付启动失败的钱。这与 run.project_id 那两条是
-- 同一个取舍。
CREATE TRIGGER IF NOT EXISTS project_name_must_be_unique_insert
BEFORE INSERT ON project
WHEN EXISTS (SELECT 1 FROM project WHERE name = new.name)
BEGIN SELECT RAISE(ABORT, 'project.name must be unique'); END;