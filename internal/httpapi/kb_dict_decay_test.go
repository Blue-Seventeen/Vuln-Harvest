// 本文件守的是"衰减在**界面读到的 JSON 里**看得见"。
//
// 为什么单独一个文件：权重的等价测试住在 internal/kb，那里验的是公式本身。但页面拿到的不是
// kb.DictValue，而是 httpapi 自己重新映射的一份结构体。字段在映射时漏掉，**后端测试全绿、
// 页面什么也没有**——关联摘要上已经发生过一次，衰减又差点重演：last_hit_at 漏了，详情页
// 永远显示"从未记录命中"，而分数其实已经悄悄衰减了。
//
// 所以这里断言 HTTP 响应体，而不是断言结构体：结构体断言挡不住"出口那段映射"。
package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
)

// dictRootOf 从测试服务器拿到字典库目录（dictTestServer 的第二个返回值就是这个根）。
//
// 这里之所以要绕一下：衰减需要"命中发生在很久以前"，而 HTTP 的 /hit 端点写的是当下。
// 所以先用 db 层直接写一个历史时刻，再用 HTTP 读——测的仍是出口。
func primeHistoricHit(t *testing.T, dictRoot string, value string, hits int, ago time.Time) int64 {
	t.Helper()
	// OpenDictDB 收的是**库文件**路径，不是 kb 根目录；库名叫 dictionary.db。
	db, err := kb.OpenDictDB(filepath.Join(dictRoot, "dictionary.db"))
	if err != nil {
		t.Fatalf("OpenDictDB: %v", err)
	}
	ctx := context.Background()
	// ResolveOrCreateValue 是"给值文本、拿到 id"，正是这里需要的：不经过导入也能造一个值。
	id, _, err := db.ResolveOrCreateValue(ctx, value)
	if err != nil {
		db.Close()
		t.Fatalf("ResolveOrCreateValue: %v", err)
	}
	if _, err := db.RecordHit(ctx, kb.DefaultWeightRule(), id, hits, ago); err != nil {
		db.Close()
		t.Fatalf("RecordHit: %v", err)
	}
	db.Close()
	return id
}

// TestDetailExposesLastHitAndDecay 钉住详情响应里对外可见的那几个字段。
func TestDetailExposesLastHitAndDecay(t *testing.T) {
	srv, dictRoot, _ := dictTestServer(t, "admin\n")
	ago := time.Now().UTC().AddDate(0, 0, -180)
	id := primeHistoricHit(t, dictRoot, "admin", 3, ago)

	code, out := getKBJSON(t, srv, "/api/kb/value?id="+fmt.Sprint(id))
	if code != http.StatusOK {
		t.Fatalf("detail = %d %s", code, out)
	}

	lastHit, _ := out["last_hit_at"].(string)
	if lastHit == "" {
		t.Fatalf("详情里没有 last_hit_at：页面只能显示「从未记录命中」，而权重其实已经衰减了；响应=%v", out)
	}
	if _, err := time.Parse(time.RFC3339, lastHit); err != nil {
		t.Fatalf("last_hit_at = %q 不是合法 RFC3339: %v", lastHit, err)
	}

	rule, ok := out["weight_rule"].(map[string]any)
	if !ok {
		t.Fatalf("详情里没有 weight_rule：%v", out["weight_rule"])
	}
	if v, _ := rule["rule_version"].(float64); v != 3 {
		t.Errorf("rule_version = %v, want 3（页面据此决定是否显示半衰期）", rule["rule_version"])
	}
	if v, _ := rule["decay_half_life_days"].(float64); v != 180 {
		t.Errorf("decay_half_life_days = %v, want 180", rule["decay_half_life_days"])
	}

	// 权重本身必须体现衰减：180 天前命中 3 次，只剩无衰减时的一半。
	got, _ := out["weight"].(float64)
	noDecay := kb.DefaultWeightRule().Weight(0, 3, "", time.Now())
	if got >= noDecay {
		t.Fatalf("180 天前的命中权重 = %v，没有低于未衰减的 %v——衰减没生效", got, noDecay)
	}
	if want := noDecay / 2; got < want*0.99 || got > want*1.01 {
		t.Fatalf("180 天前的命中权重 = %v, want ≈ %v（半衰期整点应正好一半）", got, want)
	}
}

// TestListRanksFreshHitAboveStaleHit 守一个只有加了衰减才会错的场景：
// 一个"老命中"的值要让位给"新命中"的值，即使它的 success_count 更高。
//
// 断言的是**顺序**而不是分数：分数受两个输入共同影响，而顺序才是用户真正看到的东西。
func TestListRanksFreshHitAboveStaleHit(t *testing.T) {
	srv, dictRoot, _ := dictTestServer(t, "placeholder\n")
	now := time.Now().UTC()

	primeHistoricHit(t, dictRoot, "old-but-hot", 5, now.AddDate(-2, 0, 0))
	primeHistoricHit(t, dictRoot, "new-and-warm", 2, now.Add(-time.Minute))

	code, out := getKBJSON(t, srv, "/api/kb/values?sort=weight&desc=true&limit=50")
	if code != http.StatusOK {
		t.Fatalf("list = %d %s", code, out)
	}
	items, _ := out["items"].([]any)
	if len(items) < 2 {
		t.Fatalf("列表只有 %d 条：%v", len(items), out)
	}

	pos := map[string]int{}
	weight := map[string]float64{}
	for i, raw := range items {
		it, _ := raw.(map[string]any)
		name, _ := it["value"].(string)
		w, _ := it["weight"].(float64)
		pos[name] = i
		weight[name] = w
	}
	fresh, okFresh := pos["new-and-warm"]
	stale, okStale := pos["old-but-hot"]
	if !okFresh || !okStale {
		t.Fatalf("列表里缺值：%v", pos)
	}
	if fresh > stale {
		t.Fatalf("新命中(2 次, 刚才, %v 分) 排在 老命中(5 次, 两年前, %v 分) 之后——衰减没有参与排序",
			weight["new-and-warm"], weight["old-but-hot"])
	}
}
