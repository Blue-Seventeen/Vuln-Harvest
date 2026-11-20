// 本文件是 `<data>/kb/kb.json`：**可调的、跨条目的配置**（spec §3.3 的权重系数就在这里）。
//
// # 为什么配置是文件而不是常量
//
// 权重系数（hint 一次加几分、success 一次加几分）是**可辩论的业务规则**，不是物理常数：
// 原始 Fuzz Armory 文档只说"hint_count * 系数 + success_count * 系数"，没给系数。写死成
// 常量等于替用户编了一个数；写成文件则是可改的数据，改的时候不用迁移数据库，而且改动本身
// 可以进 git（谁在什么时候把系数从 0.5 改成 1.0，看得见）。
//
// # 读不到就是默认值，不是错误
//
// 配置缺失/损坏时用默认规则继续跑，并由调用方把"来源=default"写进响应。让整页失败的理由
// 不足：默认规则是完好的、可解释的，而"字典列表打不开"会让书架直接变空。
package kb

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ConfigFileName 是 KB 根的配置文件。
const ConfigFileName = "kb.json"

// Config 是 kb.json 的内容。新增字段一律可缺省：一份别人给的 kb.json 少了某个键，不该让
// 整个知识中心打不开。
type Config struct {
	FilesSchema      int         `json:"files_schema"`
	EntrySchema      int         `json:"entry_schema"`
	DictionaryWeight *WeightRule `json:"dictionary_weight"`
	// DictionaryCategories 是**建议的**分类词表（受控词表的权威在 kb.db，这里是给编辑器
	// 用的提示）。它不参与校验：一个词没在这里出现，不该让一份字典导不进去。
	DictionaryCategories []string `json:"dictionary_categories"`
	VulnClasses          []string `json:"vuln_classes"`
}

// LoadConfig 读 kb.json；文件不存在时返回**默认配置**而不是错误（新库本来就没有这个文件）。
//
// 返回的 err 只表示"文件在、但读不动或不是合法 JSON"。调用方可以选择降级（用默认值 + 一句
// 提示）或报错，取决于它多需要这份配置。
func LoadConfig(kbRoot string) (*Config, error) {
	cfg := &Config{FilesSchema: 1, EntrySchema: 1}
	path := filepath.Join(kbRoot, ConfigFileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("kb: read %s: %w", path, err)
	}
	if len(raw) == 0 {
		return cfg, nil
	}
	if err := json.Unmarshal(raw, cfg); err != nil {
		return cfg, fmt.Errorf("kb: parse %s: %w", path, err)
	}
	return cfg, nil
}

// WithDefaults 补上没有写的系数，返回一份"每个字段都有意义值"的规则。
//
// 零值在这里的含义是"没配"，不是"配成 0"：一个人真的想把 hint 系数设成 0，那与"没配"的
// 效果一样（都是不贡献分数），所以用零值表示"没配"不会丢掉表达能力。
func (r WeightRule) WithDefaults() WeightRule {
	def := DefaultWeightRule()
	if r.RuleVersion == 0 {
		r.RuleVersion = def.RuleVersion
	}
	if r.HitPer == 0 {
		r.HitPer = def.HitPer
	}
	if r.HitCap == 0 {
		r.HitCap = def.HitCap
	}
	if r.SuccessPer == 0 {
		r.SuccessPer = def.SuccessPer
	}
	if r.SuccessCap == 0 {
		r.SuccessCap = def.SuccessCap
	}
	return r
}
