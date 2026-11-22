// 本文件守 POST /api/kb/dict/hit 这条写端点。
//
// 端点是权重那 90 分唯一的来源：在它之前 success_count 在产品里没有任何写入点。所以这里
// 不只验"回了个 200"，还验**库里真的变了**——一个只回 200 的写端点比没有端点更坏。
package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"
)

// getPath 已在 server_test.go 定义（GET，无 body），这里直接用它。
// seedOneValue 导入一个只有一个值的字典，返回它的 id。
func seedOneValue(t *testing.T, srv *Server, file, value string) int64 {
	t.Helper()
	rec := postJSON(t, srv, "/api/kb/dict/import", map[string]any{
		"file":       file,
		"categories": []string{},
		"tags":       []string{},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s", rec.Code, rec.Body.String())
	}
	list := getPath(t, srv, "/api/kb/values?limit=50")
	if list.Code != http.StatusOK {
		t.Fatalf("list = %d %s", list.Code, list.Body.String())
	}
	var page struct {
		Items []struct {
			ID    int64  `json:"id"`
			Value string `json:"value"`
		} `json:"items"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	for _, it := range page.Items {
		if it.Value == value {
			return it.ID
		}
	}
	t.Fatalf("导入之后列表里找不到 %q：%s", value, list.Body.String())
	return 0
}

func TestKbRecordHitEndpoint(t *testing.T) {
	srv, _, file := dictTestServer(t, "admin\nbackup\n")
	id := seedOneValue(t, srv, file, "admin")

	rec := postJSON(t, srv, "/api/kb/dict/hit", map[string]any{"value_id": id})
	if rec.Code != http.StatusOK {
		t.Fatalf("hit = %d %s", rec.Code, rec.Body.String())
	}
	var got struct {
		SuccessCount int     `json:"success_count"`
		Weight       float64 `json:"weight"`
		LastHitAt    string  `json:"last_hit_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.SuccessCount != 1 {
		t.Fatalf("success_count = %d, want 1", got.SuccessCount)
	}
	if got.LastHitAt == "" {
		t.Fatal("last_hit_at 是空的：命中必须记下时刻，否则将来的时间衰减没有依据")
	}
	// 这个值被 1 份文件收录（hint=1）且命中 1 次：
	//   10·1/21 + 90·1/21 = 0.476 + 4.286 = 4.762
	if want := 10.0/21 + 90.0/21; got.Weight < want-1e-9 || got.Weight > want+1e-9 {
		t.Fatalf("权重 = %v, want %v（hint=1 且命中 1 次）", got.Weight, want)
	}

	// 再记一次：累加而不是覆盖，且返回的就是加完的值。
	rec = postJSON(t, srv, "/api/kb/dict/hit", map[string]any{"value_id": id, "delta": 2})
	if rec.Code != http.StatusOK {
		t.Fatalf("hit x2 = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.SuccessCount != 3 {
		t.Fatalf("success_count = %d, want 3（1+2 累加）", got.SuccessCount)
	}
}

func TestKbRecordHitRejectsBadInput(t *testing.T) {
	srv, _, file := dictTestServer(t, "admin\n")
	id := seedOneValue(t, srv, file, "admin")

	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		// 没有这个值 → 404，不是 500：调用方拼错 id 不该被当成服务器故障。
		{"不存在的 id", map[string]any{"value_id": 999999}, http.StatusNotFound},
		// value_id 缺失 → 400，形状问题与"不存在"要分开。
		{"缺 value_id", map[string]any{}, http.StatusBadRequest},
		{"负数 value_id", map[string]any{"value_id": -3}, http.StatusBadRequest},
		// delta 越界 → 422：值本身合法，是这个数不能接受。
		{"delta 越界", map[string]any{"value_id": id, "delta": 101}, http.StatusUnprocessableEntity},
	}
	for _, c := range cases {
		rec := postJSON(t, srv, "/api/kb/dict/hit", c.body)
		if rec.Code != c.want {
			t.Errorf("%s: = %d, want %d（%s）", c.name, rec.Code, c.want, rec.Body.String())
		}
	}

	// 越界那次不能留下痕迹：报错与"默默记了 100 次"必须分得开。
	list := getPath(t, srv, "/api/kb/values?limit=50")
	var page struct {
		Items []struct {
			SuccessCount int `json:"success_count"`
		} `json:"items"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	for _, it := range page.Items {
		if it.SuccessCount != 0 {
			t.Fatalf("被拒绝的请求改动了库：success_count = %d", it.SuccessCount)
		}
	}
}

func TestKbRecordHitIsPostOnly(t *testing.T) {
	srv, _, _ := dictTestServer(t, "admin\n")
	rec := sendJSON(t, srv, http.MethodGet, "/api/kb/dict/hit", nil)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET = %d, want 405", rec.Code)
	}
}
