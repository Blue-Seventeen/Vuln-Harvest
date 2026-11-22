// 本文件是目标范围的**读侧**与执行点：策略读取、拦截判定的实现、被拦记录。
// 写侧在 scope_policy_write.go。
//
// # 为什么 Gate 在这里而不是在 internal/scope
//
// internal/scope 是纯函数：给它一份策略与一个主机名，它回答允不允许。**从哪里读策略**、
// 拦下来之后记在哪，是这个进程的事。把数据库塞进 scope 会让那个包没法在没有库的情况下测。
package httpapi

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/scope"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// maxScopeBlocks 是留置在内存里的被拦记录条数。
//
// 它只用于"刚才谁被拦了"——页面上一眼能看到的近期事件。真正的计数在代理的 Stats 里，
// 未拦截的历史不该让这个进程无限增长。
const maxScopeBlocks = 20

// scopeBlock 是一条被拦下的请求。
type scopeBlock struct {
	At     string `json:"at"`
	Host   string `json:"host"`
	Path   string `json:"path,omitempty"`
	Method string `json:"method,omitempty"`
	Why    string `json:"why"`
}

type scopeBlockLog struct {
	mu     sync.Mutex
	total  int64
	recent []scopeBlock
}

func (b *scopeBlockLog) add(blk scopeBlock) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total++
	b.recent = append([]scopeBlock{blk}, b.recent...)
	if len(b.recent) > maxScopeBlocks {
		b.recent = b.recent[:maxScopeBlocks]
	}
}

func (b *scopeBlockLog) snapshot() (int64, []scopeBlock) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]scopeBlock, len(b.recent))
	copy(out, b.recent)
	return b.total, out
}

// projectGate 是 collect.Gate 的实现：按项目当前的策略判断一条请求能不能发出去。
//
// 每次判定都重新读 scope_json（不缓存）。范围是"刚改过就该立刻生效"的东西，而缓存会造出
// 一个很难解释的现象：用户加了黑名单、页面说已保存、接下来几分钟流量还在进。
type projectGate struct {
	s         *Server
	projectID int64
}

func (g projectGate) Check(host string) error {
	policy, err := g.policy()
	if err != nil {
		// 策略读不动时**不放行**：把"配置坏了"当成"没有配置"等于在用户不知情时关掉限制。
		return fmt.Errorf("读不到目标范围，按拒绝处理：%v", err)
	}
	d := scope.Match(policy, host)
	if d.Allowed {
		return nil
	}
	g.s.scopeBlocks.add(scopeBlock{
		At:   time.Now().Format(time.RFC3339),
		Host: scope.HostOnly(host),
		Why:  d.Why,
	})
	return errors.New(d.Why)
}

func (g projectGate) policy() (scope.Policy, error) {
	db, release, err := g.s.registry.AcquireProjectDB(g.projectID)
	if err != nil {
		return scope.Policy{}, err
	}
	defer release()
	raw, err := store.LoadProjectScopeJSON(db, g.projectID)
	if err != nil {
		return scope.Policy{}, err
	}
	policy, _, err := scope.Parse([]byte(raw))
	if err != nil {
		return scope.Policy{}, err
	}
	return policy, nil
}

// scopePolicyResponse 是 GET /api/scope/policy 的形状。
type scopePolicyResponse struct {
	ProjectID   int64        `json:"project_id"`
	ProjectName string       `json:"project_name"`
	Policy      scope.Policy `json:"policy"`
	// Raw 是库里的原文：页面要能显示"落盘的到底是什么"，而不只是它解释出来的样子。
	// 归一化会改掉用户写过的东西（大小写、端口），两者都要看得见。
	Raw      string       `json:"raw"`
	Warnings []string     `json:"warnings"`
	Blocks   scopeBlocks  `json:"blocks"`
	Kinds    []scope.Kind `json:"kinds"`
}

type scopeBlocks struct {
	Total  int64        `json:"total"`
	Recent []scopeBlock `json:"recent"`
}

func (s *Server) handleScopePolicyGet(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	if projectID == 0 || db == nil {
		// 一个项目都没有：返回空策略，而不是 500。页面会显示"先建一个项目"。
		total, recent := s.scopeBlocks.snapshot()
		noStore(w)
		writeJSON(w, scopePolicyResponse{
			Policy:   scope.Default(),
			Warnings: []string{"当前没有项目，范围不适用于任何请求"},
			Blocks:   scopeBlocks{Total: total, Recent: recent},
			Kinds:    scope.Kinds,
		})
		return
	}
	raw, err := store.LoadProjectScopeJSON(db, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	policy, warnings, err := scope.Parse([]byte(raw))
	if err != nil {
		// 读不懂就报出来，但**仍然给一份默认策略**：页面得能打开、能改、能保存新的一份。
		warnings = append(warnings, "现有 scope_json 读不动："+err.Error())
	}
	if warnings == nil {
		warnings = []string{}
	}
	total, recent := s.scopeBlocks.snapshot()
	out := scopePolicyResponse{
		ProjectID: projectID,
		Policy:    policy,
		Raw:       raw,
		Warnings:  warnings,
		Blocks:    scopeBlocks{Total: total, Recent: recent},
		Kinds:     scope.Kinds,
	}
	if name, err := s.registry.ProjectName(projectID); err == nil {
		out.ProjectName = name
	}
	noStore(w)
	writeJSON(w, out)
}
