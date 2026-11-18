package httpapi

import (
	"encoding/json"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/capability"
)

// TestMetaReportsRuntimeFactsAndRealTableCounts 钉住 GET /api/meta 的三件事：
//
//  1. 数据目录 / schema 版本 / 构建版本是**这个进程**的事实，不是从页面手抄的字面量；
//  2. tables 来自 sqlite_master，request 这类真实表在，spec 里没有建表的 model_config /
//     model_audit 不在——界面因此能写"未建"，而不是写一个假的 0 行；
//  3. MCP 工具名来自 internal/capability，与 /api/report 是同一份。
func TestMetaReportsRuntimeFactsAndRealTableCounts(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.SetRuntime(`C:\vuln-harvest\data`, "0.1.0-m1")

	rec := getPath(t, srv, "/api/meta")
	if rec.Code != 200 {
		t.Fatalf("GET /api/meta -> %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Version         string           `json:"version"`
		SchemaVersion   string           `json:"schema_version"`
		DataDir         string           `json:"data_dir"`
		Tables          map[string]int64 `json:"tables"`
		MCPTools        []string         `json:"mcp_tools"`
		MCPToolTotal    int              `json:"mcp_tool_total"`
		MCPToolsMissing []string         `json:"mcp_tools_missing"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode /api/meta: %v\n%s", err, rec.Body.String())
	}

	if out.Version != "0.1.0-m1" {
		t.Errorf("version = %q, want the value set by SetRuntime", out.Version)
	}
	if out.DataDir != `C:\vuln-harvest\data` {
		t.Errorf("data_dir = %q, want the value set by SetRuntime", out.DataDir)
	}
	if out.SchemaVersion != "2" {
		t.Errorf("schema_version = %q, want the schema this build writes (2)", out.SchemaVersion)
	}

	if _, ok := out.Tables["request"]; !ok {
		t.Errorf("tables has no request key: %v", out.Tables)
	}
	if _, ok := out.Tables["project"]; !ok {
		t.Errorf("tables has no project key: %v", out.Tables)
	}
	if _, ok := out.Tables["model_config"]; ok {
		t.Errorf("tables reports model_config, but schema v2 does not create it: %v", out.Tables)
	}
	if _, ok := out.Tables["model_audit"]; ok {
		t.Errorf("tables reports model_audit, but schema v2 does not create it: %v", out.Tables)
	}

	wantTools := capability.Tools()
	if len(out.MCPTools) != len(wantTools) {
		t.Fatalf("mcp_tools = %v, want %v", out.MCPTools, wantTools)
	}
	for i := range wantTools {
		if out.MCPTools[i] != wantTools[i] {
			t.Fatalf("mcp_tools[%d] = %q, want %q", i, out.MCPTools[i], wantTools[i])
		}
	}
	if out.MCPToolTotal != capability.SpecToolCount {
		t.Errorf("mcp_tool_total = %d, want spec's %d", out.MCPToolTotal, capability.SpecToolCount)
	}
	wantMissing := capability.MissingTools()
	if len(out.MCPToolsMissing) != len(wantMissing) {
		t.Fatalf("mcp_tools_missing = %v, want %v", out.MCPToolsMissing, wantMissing)
	}
	for i := range wantMissing {
		if out.MCPToolsMissing[i] != wantMissing[i] {
			t.Errorf("mcp_tools_missing[%d] = %q, want %q", i, out.MCPToolsMissing[i], wantMissing[i])
		}
	}
}
