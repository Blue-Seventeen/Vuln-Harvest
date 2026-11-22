package pipeline

import (
	"testing"
)

// TestIngestRejectsOutOfScopeTarget 钉住目标范围的**第二个执行点**。
//
// 第一个执行点在被动收集的代理里（转发前就拦掉）。但入口不止一个：粘贴导入、MCP 的
// ingest.request 都直接调这里，绕开代理。少了这道闸门，那条路上"已经发出去"的请求仍会
// 入库，于是"已拦截 N 次"与请求记录会各说各话。
func TestIngestRejectsOutOfScopeTarget(t *testing.T) {
	db := openTestDB(t)
	// 默认项目装一份只有 .acme.example 的白名单。
	if _, err := db.Exec(`UPDATE project SET scope_json=? WHERE id=1`,
		`{"version":1,"allow":[{"kind":"suffix","value":".acme.example"}],"deny":[],"allow_all_when_empty":true}`); err != nil {
		t.Fatalf("write scope: %v", err)
	}

	out := IngestInput{Raw: "GET /a HTTP/1.1\r\nHost: evil.example\r\n\r\n", ProjectID: 1}
	if _, err := Ingest(db, out); !IsOutOfScope(err) {
		t.Fatalf("范围外的目标没有被拒绝：err = %v", err)
	}

	// 被拒的输入不能在库里留下任何东西——连一个空批次都不该有。
	var requests, runs int
	if err := db.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&requests); err != nil {
		t.Fatalf("count requests: %v", err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM run`).Scan(&runs); err != nil {
		t.Fatalf("count runs: %v", err)
	}
	if requests != 0 || runs != 0 {
		t.Fatalf("越界的输入留下了数据：requests=%d runs=%d", requests, runs)
	}

	// 范围内的目标照常入库（否则"拦住了"可能只是"什么都没生效"）。
	in := IngestInput{Raw: "GET /b HTTP/1.1\r\nHost: app.acme.example\r\n\r\n", ProjectID: 1}
	res, err := Ingest(db, in)
	if err != nil {
		t.Fatalf("范围**内**的目标被拒了：%v", err)
	}
	if res.RequestID == 0 {
		t.Fatal("范围内导入没有返回 request_id")
	}
}

// TestIngestBlockedByDenyListEvenWithEmptyAllowList 钉住"黑名单永远赢"在真实入口上也成立。
func TestIngestBlockedByDenyListEvenWithEmptyAllowList(t *testing.T) {
	db := openTestDB(t)
	if _, err := db.Exec(`UPDATE project SET scope_json=? WHERE id=1`,
		`{"version":1,"allow":[],"deny":[{"kind":"suffix","value":".gov"}],"allow_all_when_empty":true}`); err != nil {
		t.Fatalf("write scope: %v", err)
	}
	if _, err := Ingest(db, IngestInput{Raw: "GET /x HTTP/1.1\r\nHost: www.nasa.gov\r\n\r\n", ProjectID: 1}); !IsOutOfScope(err) {
		t.Fatalf("黑名单没有生效：err = %v", err)
	}
	// 空白名单 + 默认开关 = 放行其它目标。
	if _, err := Ingest(db, IngestInput{Raw: "GET /y HTTP/1.1\r\nHost: example.com\r\n\r\n", ProjectID: 1}); err != nil {
		t.Fatalf("空白名单 + 开关为真时应当放行：%v", err)
	}
}
