// 本文件是**运行时事实**端点：GET /api/meta。
//
// 它回答的是界面上那些"必须是真的、不能编"的小字：数据目录在哪、schema 是第几版、这个
// 构建的版本、库里每张表真的有多少行、以及协议里暴露的五个 MCP 工具名。
//
// 为什么单开一个端点而不是塞进 /api/scope：scope 讲的是"当前项目允许做什么"（项目、批次、
// 授权），meta 讲的是"这个进程和这个库是什么"。把两者混在一起，一个全局页要读数据目录时
// 就得先假装自己有一个当前项目——那正是这一版刚修掉的信息架构错误。
//
// 表行数是**从 sqlite_master 读出来的真实表**再逐张 COUNT(*)，不是一份手抄的表名清单：
// 清单会漂，而 schema 不会。model_config / model_audit 这类"spec 里有、schema 里没有"的表
// 因此根本不会出现在 tables 里——界面据此写"未建"，而不是写一个假的 0 行。
package httpapi

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/capability"
)

// metaResponse 是 GET /api/meta 的响应形状。
//
// Tables 的键是 sqlite_master 里的真实表名（不含 sqlite_ 内部表），值是 COUNT(*)。
// MCPTools 来自 internal/capability——协议词汇表的唯一出处；界面上不再手抄一份工具名。
type metaResponse struct {
	Version         string           `json:"version"`
	SchemaVersion   string           `json:"schema_version"`
	DataDir         string           `json:"data_dir"`
	Tables          map[string]int64 `json:"tables"`
	MCPTools        []string         `json:"mcp_tools"`
	MCPToolTotal    int              `json:"mcp_tool_total"`
	MCPToolsMissing []string         `json:"mcp_tools_missing"`
}

// handleMeta 只读地报告运行时事实。它不碰任何项目作用域：数据目录、schema、构建版本与
// 有多少个项目无关，全局页和项目页读到的必须是同一份。
func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	var schemaVersion string
	// 读不到 schema_version 不是 500：库可能正在被外部改，界面应该显示"读不到"而不是
	// 把整个左栏折成一条错误。空串在 UI 上是一个明确的缺席值。
	//
	// 多库布局之后，这个端点报告的是**默认项目库**的事实（schema_version 与表行数都是项目库
	// 的属性；注册表只有 project 一张表，把它当成"这个库"会让人以为 request/finding 不存在）。
	// 一个项目都没有时退回注册表本身，于是端点仍然回答"这个进程与它打开的那个库"。
	db, release, err := s.metaDB()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer release()
	_ = db.QueryRow(`SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&schemaVersion)

	tables, err := readTableCounts(db)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, metaResponse{
		Version:         s.version,
		SchemaVersion:   schemaVersion,
		DataDir:         s.dataDir,
		Tables:          tables,
		MCPTools:        capability.Tools(),
		MCPToolTotal:    capability.SpecToolCount,
		MCPToolsMissing: capability.MissingTools(),
	})
}

// metaDB 选择这个端点要报告哪一个数据库：默认项目的那一个（项目库 schema 与表行数才是
// "这个库有什么"的答案）；一个项目都没有时退回注册表（那时唯一存在的库就是它）。
func (s *Server) metaDB() (*sql.DB, func(), error) {
	id, err := s.registry.DefaultProjectID()
	if err != nil {
		return nil, nil, err
	}
	if id == 0 {
		return s.registry.RegistryDB(), func() {}, nil
	}
	db, release, err := s.registry.AcquireProjectDB(id)
	if err != nil {
		return nil, nil, err
	}
	return db, release, nil
}

// readTableCounts 从 sqlite_master 取真实表名，再逐张 COUNT(*)。
//
// 为什么不用一份写死的表名清单：那份清单在 schema 升版时一定会漂，而"清单里少了新表"不会
// 有任何编译错误。sqlite_master 是库自己说的，COUNT(*) 是库自己数的。
func readTableCounts(db *sql.DB) (map[string]int64, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master
		WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
		ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	defer rows.Close()

	names := make([]string, 0, 8)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scan table name: %w", err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate tables: %w", err)
	}

	out := make(map[string]int64, len(names))
	for _, name := range names {
		// 表名来自 sqlite_master（不是用户输入），仍然按 SQL 标识符规则转义：一个名字里
		// 带双引号的库不该让整个端点 500。
		quoted := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
		var n int64
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + quoted).Scan(&n); err != nil {
			return nil, fmt.Errorf("count table %q: %w", name, err)
		}
		out[name] = n
	}
	return out, nil
}
