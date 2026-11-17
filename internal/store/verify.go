package store

import (
	"database/sql"
	"fmt"
)

// 本文件是清空的**验收策略**：范围是什么、删完之后拿什么与什么比、容差多少、哪一条必须活下来。
//
// 它以前住在 cmd/vhk 里（printReadBack / printFreedCrossCheck 两个函数加一条 "meta 不许空" 的
// 判断）。那意味着 spec §14 的「可验证」是一个**CLI 属性**：另一个入口（将来的 purge API、
// 一个测试、一次脚本化核对）想复用同一条判据，只能把那段打印逻辑抄一遍——而抄出来的第二份
// 迟早与第一份不同。
//
// 所以这里的函数只回答"这次清空对不对"，不打印任何东西：cmd/vhk 负责解析路径、调用、打印、
// 设退出码；判据、容差与容差的理由都在这里。

// Scope 是一次清空的范围：整库，或单个 run。**零值不是任何范围。**
//
// 为什么不是 `struct{ RunID int64 }`：那样 `RunScope(0)`、`Scope{}` 与"整库"是同一个值，而
// 整库会删掉每一行。实测过的形状：`store.RunScope(0).IsAll() == true`，
// `PurgeScope(RunScope(0))` 删掉了 request:3、run:2 并返回 nil 错误，而 RunScope 的文档当时
// 写着"id 必须为正"。
//
// 现在"整库"只有一条构造路径：AllScope()。它显式、grep 得到；RunScope 与零值都造不出它——
// RunScope 对非正 id 返回一个标记为**无效**的范围（id 保留下来，好让错误消息说出它），零值的
// 标记同样是无效。validate 与 scopeWhere 都会显式拒绝无效范围；scopeWhere 尤其重要，它以前
// 正是用 `runID == 0` 表示"不加 WHERE"（零值 = 整库的实现）。
//
// # 与读侧的 `0 = 没有批次` 恰好相反，两者不许混用
//
// 读侧 loader（LoadRequests / LoadHosts / LoadFindings）收的是裸 int64：HTTP 列表端点用
// store.LatestRunID 取"最近一批"，空库上拿到 0，于是 `LoadRequests(db, 0)` 过滤 run_id=0、
// 返回一份空页。那是**只读**的"没有"，从来不表示"全部"。
//
// 本类型的零值是**无效**，既不表示"没有"也不表示"全部"。两者能共存，是因为它们回答不同的
// 问题（"读哪一批" vs "删哪一批"），而删除侧不需要"0 = 没有"这个值：清空一个不存在的 run
// 是 RunScope(id) 在库层面的空操作（见 PurgeScope 的说明），不是一个哨兵值。
type Scope struct {
	kind  scopeKind
	runID int64
}

// scopeKind 是 Scope 的标签。零值 scopeInvalid 是刻意的：一个没有构造过的 Scope 不是一个
// 范围，而不是"整库"。
type scopeKind uint8

const (
	scopeInvalid scopeKind = iota // 零值：不是一个范围
	scopeAll
	scopeRun
)

// AllScope 是整库范围，也是唯一能构造出它的入口。
func AllScope() Scope { return Scope{kind: scopeAll} }

// RunScope 是单个批次的范围。id 必须为正；非正值得到一个**无效**范围（不是整库），
// CountScope / PurgeScope / VerifyPurge / Inspect 都会因此显式失败。
func RunScope(id int64) Scope {
	if id <= 0 {
		return Scope{kind: scopeInvalid, runID: id}
	}
	return Scope{kind: scopeRun, runID: id}
}

// IsAll 报告这个范围是不是整库。只有 AllScope() 为真。
func (s Scope) IsAll() bool { return s.kind == scopeAll }

// RunID 是这个范围指向的 run id；整库范围返回 0，无效范围返回构造时给的那个非正 id。
//
// 它刻意不是一个字段：字段能被复合字面量直接写成 0，而"读出来是 0"正是这条缺陷的起点。
func (s Scope) RunID() int64 { return s.runID }

// String 是范围在错误消息与输出里的写法。
func (s Scope) String() string {
	switch s.kind {
	case scopeAll:
		return "the whole database"
	case scopeRun:
		return fmt.Sprintf("run %d", s.runID)
	}
	return fmt.Sprintf("an invalid scope (run id %d)", s.runID)
}

// validate 拒绝一个不是范围的值：零值，或 RunScope 拿到的非正 id。
func (s Scope) validate() error {
	switch s.kind {
	case scopeAll:
		return nil
	case scopeRun:
		// RunScope 已经拒绝过非正 id；这里复查一次，因为包内还可以用复合字面量直接造一个
		// scopeRun。两道检查都在，读者不必依赖"没有别的代码那样写"这个假设。
		if s.runID > 0 {
			return nil
		}
	}
	return fmt.Errorf("purge scope: %s is not a range: build one with store.AllScope() or "+
		"store.RunScope(id) with a positive id; refusing to use it", s)
}

// CountScope 数出这个范围下四张表各有多少行，不动任何数据。
func CountScope(db *sql.DB, sc Scope) (map[string]int64, error) {
	if err := sc.validate(); err != nil {
		return nil, err
	}
	return countScoped(db, sc)
}

// PurgeScope 删除这个范围内的数据（四张表，见 purgeTableOrder），返回自报结果。
//
// 范围不存在时不算错误：四张表都删 0 行，报告如实写 0。这是**库层面**的决定：清空命令要能
// 被重复执行，而"这个 id 已经没有数据可删"与"这次删除失败"是两件事。
//
// 无效范围（零值、RunScope 的非正 id）不是"范围不存在"：它在删任何一行之前就被 validate
// 拒绝，返回的错误里带着那个值。
//
// 呈现层负起另一半责任：`vhk purge --run N` 在删除之前先问 RunExists，不存在的范围会被报成
// "no run with id N exists" 并返回非零退出码——那不是在重复这里的判断，而是在回答一个库层
// 回答不了的问题："操作者是不是打错了"。
func PurgeScope(db *sql.DB, sc Scope) (PurgeReport, error) {
	if err := sc.validate(); err != nil {
		return PurgeReport{}, err
	}
	return purge(db, sc)
}

// freedTolerance 是"自报的释放字节数"与"两次独立测量之差"允许的偏差。
//
// 两边数的是**同一组文件**（db + -wal，不含 -shm，见 durableBytes），所以剩下的偏差只可能
// 来自"打开库本身产生的一个 WAL 帧"——实测 4152 字节（WAL 头 + 一帧）。8 KiB 是它的两倍，
// 足够，又比"几乎什么都放过"的 64 KiB 小得多。以前 64 KiB 恰好是那条口径偏差的两倍，于是
// 一次口径错误被容差掩盖了。
const FreedTolerance = 8 << 10

// PurgeBaseline 是清空**之前**的两次计数加文件尺寸：范围内有多少、整库有多少、磁盘上多大。
//
// 两个 map 都来自清空进程与删除同一个连接（CountScope），所以它们描述的是删除前的同一个瞬间。
// FreedMeasured 为 false 表示"这次清空没能量出自己的释放量"（rep.FreedBytes 是 0 的占位值），
// 此时不做字节对照——拿一个占位的 0 去比只会伪造一个一致或不一致出来。
type PurgeBaseline struct {
	Scope         map[string]int64
	Total         map[string]int64
	Sizes         DBSizes
	FreedMeasured bool
}

// TableVerdict 是一张表的逐项判决。字段名就是判据的四个数，读的人不用再去代码里找。
type TableVerdict struct {
	Table string
	// Purged 为 false 表示这张表不在清空范围内（目前只有 meta）。
	Purged bool
	// 范围内的行：删前 / 自报删掉 / 删后（删后由另一次独立读取数出来）。
	ScopeBefore, Deleted, ScopeNow int64
	// 范围外的行（整库 - 范围）：删前 / 删后。它是"这次只动了这个范围"的判据。
	TotalBefore, TotalNow           int64
	ComplementBefore, ComplementNow int64
}

// VerifyReport 是一次清空的独立核对结果。
//
// **它区分两件一直混在一起的事**：
//   - ScopeEmpty：这个范围现在是空的。删错了范围（删了同样行数的另一个 run）会在这里露馅——
//     被清的那个范围仍然是满的。
//   - ComplementUnchanged：范围之外的行数没变。它在"删对了范围、但顺手删了别人几行"时露馅。
//
// 旧实现只有一个判据：`before - deleted == now`（整库）。那个等式对"删了同样行数的错误 run"
// 无动于衷——它是一个计数守恒检查，问的是"少了这么多行吗"，不是"少的是这几行吗"。有了这两个
// 字段，两种错误各有自己的名字。
//
// 它仍然**只是一次计数级核对**，这条边界要说清：范围外如果删掉一行又加回一行，计数守恒，
// 这里看不出区别；范围的"空"是按行数判的，不是按行身份。要做到行身份级别的核对，得导出
// 范围外的每一行并逐行比较——M1 不做，也不声称做了。
type VerifyReport struct {
	Scope  Scope
	Tables []TableVerdict

	// 四条判据，各自独立成立。
	DeletedMatchesPlan  bool // 自报删除数 == 计划里这个范围的行数（逐表）
	ScopeEmpty          bool // 四张被清空的表在这个范围下都是 0 行
	ComplementUnchanged bool // 每张表"整库 - 范围"的行数删前删后相同
	MetaSurvived        bool // meta 还在，而且 schema_version 等于本 build 写的那个

	SchemaVersion string // 核对时读回来的 schema_version（空串表示 meta 里没有这一行）

	// 文件与残留。
	DBBytes, WALBytes, SHMBytes int64
	Leftovers                   []string // <data>/raw 下的直接条目

	// 释放字节：自报数、独立测量数、是否做了对照、是否在容差内。
	FreedReported int64
	FreedMeasured int64
	FreedChecked  bool
	FreedAgrees   bool

	// 压缩结果（来自 PurgeReport，带过来是为了让"已提交但没压缩成"只有一个出口）。
	Compacted  bool
	CompactErr string
}

// OK 是"这次清空得到了确认"的判据：四件必答题都对、字节对照（做了的话）在容差内、压缩做成。
//
// 它不掩盖任何一项：每一项在报告里都有自己的字段，打印层逐项说出来。之所以还要一个整判据，
// 是因为退出码只能有一个 0——而"没得到确认"必须是一个能被脚本看见的非零。
func (r VerifyReport) OK() bool {
	if !r.DeletedMatchesPlan || !r.ScopeEmpty || !r.ComplementUnchanged || !r.MetaSurvived {
		return false
	}
	if r.FreedChecked && !r.FreedAgrees {
		return false
	}
	return r.Compacted
}

// VerifyPurge 按路径重开库，独立核对一次已经提交的清空。
//
// 顺序与 Inspect 相同并且理由相同：先量尺寸、再打开（打开本身会建 -wal/-shm，量到的就成了
// 核对者自己的脚印），行数与 schema_version 在打开之后读（那是唯一的读法）。
//
// 前提：rep.Committed 必须为 true。没提交的事务什么都没删（回滚了），对它做"删后核对"只会
// 得到一堆看起来像证据的数字。这一条是显式错误，不是静默返回。
//
// 出错时返回**已经填好的报告**加错误：调用方可以把已经拿到的部分打出来，不必因为"残留列不
// 出来"就丢掉"行数是多少"这个已经获得的证据。
func VerifyPurge(dbPath, dataDir string, sc Scope, before PurgeBaseline, rep PurgeReport) (VerifyReport, error) {
	if err := sc.validate(); err != nil {
		return VerifyReport{}, err
	}
	if !rep.Committed {
		return VerifyReport{}, fmt.Errorf("verify: the purge did not commit, so there is nothing to verify " +
			"(a rolled-back transaction deleted no rows)")
	}
	// 基线不完整就没有判据可言：少一张表的计划计数会让那条 `deleted == before` 永远失败
	// （missing key 读成 0），于是一次正确的清空被报成错误。显式拒绝比沉默地误判好。
	for _, table := range purgeTableOrder {
		if _, ok := before.Scope[table]; !ok {
			return VerifyReport{}, fmt.Errorf("verify: the baseline has no planned count for table %q", table)
		}
		if _, ok := before.Total[table]; !ok {
			return VerifyReport{}, fmt.Errorf("verify: the baseline has no whole-database count for table %q", table)
		}
		if _, ok := rep.DeletedRows[table]; !ok {
			return VerifyReport{}, fmt.Errorf("verify: the purge reports no deletion count for table %q", table)
		}
	}

	insp, err := Inspect(dbPath, dataDir, sc)
	ver := VerifyReport{
		Scope:         sc,
		SchemaVersion: insp.SchemaVersion,
		DBBytes:       insp.DBBytes,
		WALBytes:      insp.WALBytes,
		SHMBytes:      insp.SHMBytes,
		Leftovers:     insp.Leftovers,
		Compacted:     rep.Compacted,
		CompactErr:    rep.CompactErr,
	}
	if err != nil {
		return ver, fmt.Errorf("verify: %w", err)
	}

	ver.DeletedMatchesPlan = true
	ver.ScopeEmpty = true
	ver.ComplementUnchanged = true
	for _, table := range inspectTables {
		v := TableVerdict{Table: table, Purged: table != "meta"}
		v.TotalBefore, v.TotalNow = before.Total[table], insp.Rows[table]
		if v.Purged {
			v.ScopeBefore, v.Deleted, v.ScopeNow = before.Scope[table], rep.DeletedRows[table], insp.ScopeRows[table]
			if v.Deleted != v.ScopeBefore {
				ver.DeletedMatchesPlan = false
			}
			if v.ScopeNow != 0 {
				ver.ScopeEmpty = false
			}
			v.ComplementBefore, v.ComplementNow = v.TotalBefore-v.ScopeBefore, v.TotalNow-v.ScopeNow
			if v.ComplementBefore != v.ComplementNow {
				ver.ComplementUnchanged = false
			}
		}
		// meta 没有范围（它根本不在删除范围里），所以"范围外的行数"对它没有定义：它的整库
		// 行数就是它自己。基线里也没有 meta 的计数（CountScope 只数四张可删除的表），于是
		// 这里不做补集比较——meta 的判据是 MetaSurvived 那一条，见下面。
		ver.Tables = append(ver.Tables, v)
	}

	// meta 不在删除范围里，但它必须活着：schema_version 没了，下一次 serve 打开的就是一个
	// 没有版本的库。判据是"读回来的值等于本 build 写的版本"，不是"meta 这一行还在"。
	ver.MetaSurvived = insp.Rows["meta"] > 0 && insp.SchemaVersion == schemaVersion

	if before.FreedMeasured {
		beforeTotal := durableBytes(before.Sizes)
		afterTotal := insp.DBBytes + insp.WALBytes
		ver.FreedReported = rep.FreedBytes
		ver.FreedMeasured = beforeTotal - afterTotal
		ver.FreedChecked = true
		diff := ver.FreedReported - ver.FreedMeasured
		ver.FreedAgrees = diff <= FreedTolerance && diff >= -FreedTolerance
	}
	return ver, nil
}
