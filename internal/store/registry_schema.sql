-- 注册表 schema：`<data>/projects.db`，只回答"有哪些项目、各自的数据文件在哪"。
--
-- 它**不是**项目数据库：request / finding 这些证据行一行都不在这里。每个项目的数据在
-- `<data>/projects/<id>.db`（或从单库布局收养来的 `<data>/vh.db`）里，schema 仍然是
-- schema_v2.sql 那一份原样（run/project/request/finding/finding_event/meta）。
--
-- 两处刻意的形状：
--   1. authorized_until 是一列而不是 scope_json：注册表只有一个被解释的字段，编一个 JSON
--      让读侧再解一遍没有任何好处；NULL 表示"没有授权信息"（不是"剩余 0 天"）；
--   2. db_path 存**相对 VHK_DATA_DIR 的路径**（vh.db / projects/3.db）：整个数据目录可以被
--      复制/搬移到另一个盘，注册表跟着一起走。运行时由 Registry.ProjectDBPath 解析成绝对
--      路径（API 对外仍返回绝对路径）；旧版的绝对路径在打开时升级，落在当前目录之外的保留
--      原值并显式报错——绝不悄悄改指。
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS project (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL,
    notes            TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'active',
    authorized_until TEXT,
    db_path          TEXT NOT NULL,
    created_at       TEXT NOT NULL
);

-- 名称唯一的第二道守卫（第一道是 store.Registry 在写事务里的 WHERE NOT EXISTS）。用触发器
-- 而不是 CREATE UNIQUE INDEX，与 schema_v2.sql 里 project_name_must_be_unique_insert 是同一
-- 个取舍：一份被外部改成重名的注册表不该让应用从此打不开，只需要拒绝**新的**重名写入。
CREATE TRIGGER IF NOT EXISTS registry_project_name_must_be_unique_insert
BEFORE INSERT ON project
WHEN EXISTS (SELECT 1 FROM project WHERE name = new.name)
BEGIN SELECT RAISE(ABORT, 'project.name must be unique'); END;

CREATE TRIGGER IF NOT EXISTS registry_project_name_must_be_unique_update
BEFORE UPDATE OF name ON project
WHEN EXISTS (SELECT 1 FROM project WHERE name = new.name AND id <> new.id)
BEGIN SELECT RAISE(ABORT, 'project.name must be unique'); END;