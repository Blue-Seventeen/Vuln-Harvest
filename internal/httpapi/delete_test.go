package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"runtime"
	"strings"
	"testing"
)

// 本文件钉住删除在 Windows 上的真实时序：用户刚看过项目（项目库已被打开/缓存）之后点删除，
// 必须真的关掉句柄并删掉文件；如果真的被别的句柄占住，则给可读中文而不是原始 Go 错误。

// TestDeleteProjectAfterTheListOpenedItsDatabase 模拟"项目管理页刚读过这张卡片 → 点删除"。
// GET /api/projects 会打开并缓存每个项目库，DELETE 必须等这些读操作结束再关句柄/删文件。
func TestDeleteProjectAfterTheListOpenedItsDatabase(t *testing.T) {
	srv, _ := newTestServer(t)
	created := postJSON(t, srv, "/api/projects", map[string]any{
		"name": "打开后删除", "notes": "", "authorized_until": nil,
	})
	if created.Code != http.StatusCreated {
		t.Fatalf("POST /api/projects -> %d: %s", created.Code, created.Body.String())
	}
	var p createdProject
	if err := json.Unmarshal(created.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode created project: %v", err)
	}

	// "用户刚看过这个项目"：列表与项目内请求列表都会走 OpenProjectDB/AcquireProjectDB。
	if rec := getPath(t, srv, "/api/projects"); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects before delete -> %d: %s", rec.Code, rec.Body.String())
	}
	if rec := getPath(t, srv, "/api/requests?project="+itoa(p.ID)); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/requests before delete -> %d: %s", rec.Code, rec.Body.String())
	}

	rec := deleteJSON(t, srv, "/api/projects/"+itoa(p.ID), map[string]any{"confirm": p.Name})
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE after the database was opened -> %d: %s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(p.DBPath); !os.IsNotExist(err) {
		t.Fatalf("database file %q still exists after DELETE (stat err %v)", p.DBPath, err)
	}
	if rec := getPath(t, srv, "/api/requests?project="+itoa(p.ID)); rec.Code != http.StatusNotFound {
		t.Fatalf("GET requests for the deleted project -> %d, want 404 (no stale cached handle): %s",
			rec.Code, rec.Body.String())
	}
}

// TestDeleteProjectBusyFileGivesAReadableChineseError 只在 Windows 有意义：文件被一个不带
// FILE_SHARE_DELETE 的句柄占住时，有限重试后仍然删不掉；HTTP 必须给中文说明，不能把
// "The process cannot access the file..." 直接塞进 JSON。
func TestDeleteProjectBusyFileGivesAReadableChineseError(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only: an open file cannot be removed while another handle lacks FILE_SHARE_DELETE")
	}
	srv, _ := newTestServer(t)
	created := postJSON(t, srv, "/api/projects", map[string]any{"name": "busy", "notes": "", "authorized_until": nil})
	if created.Code != http.StatusCreated {
		t.Fatalf("POST /api/projects -> %d: %s", created.Code, created.Body.String())
	}
	var p createdProject
	if err := json.Unmarshal(created.Body.Bytes(), &p); err != nil {
		t.Fatalf("decode created project: %v", err)
	}
	held, err := os.OpenFile(p.DBPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("hold the database file open: %v", err)
	}
	defer held.Close()

	rec := deleteJSON(t, srv, "/api/projects/"+itoa(p.ID), map[string]any{"confirm": p.Name})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE with a busy file -> %d, want 500: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if !strings.Contains(body.Error, "无法删除项目「busy」的库文件") ||
		!strings.Contains(body.Error, "文件仍被占用") {
		t.Fatalf("busy-file error is not the readable Chinese message: %q", body.Error)
	}
	if strings.Contains(strings.ToLower(body.Error), "process cannot access") {
		t.Fatalf("raw Windows error leaked into the JSON body: %q", body.Error)
	}
	if _, statErr := os.Stat(p.DBPath); statErr != nil {
		t.Fatalf("the busy file disappeared despite the failure: %v", statErr)
	}
}
