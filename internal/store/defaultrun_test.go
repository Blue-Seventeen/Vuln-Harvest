package store

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// 本文件钉住"默认批次"这一个动作的**原子性**：`vhk serve` 与 `vhk mcp` 同时往一个空库里
// 导入时，库里只许出现一条 run，两条请求都落在它下面。
//
// 以前批次是"先查 MAX(id)、没有就建"的两步，而两步之间没有事务：两个句柄各自读到 0，各建
// 一条 run，LatestRunID 只看得见后建的那一条——报告与查询少说一半，而两边都看不出异常。
// 现在批次解析与插入在同一个写事务里（见 InsertOrMergeIntoDefaultRun 的注释）。

// TestTwoHandlesIngestingIntoAnEmptyDatabaseShareOneRun 是两个并发首导入的判据。
//
// 两个**独立的 *sql.DB** 各持一条连接，与两个进程等价（同一条连接上的两个事务已经被 SQLite
// 串行化，测不出问题）。两个 goroutine 在同一个 channel 上放行，尽量让"先查后建"的窗口真的
// 重叠；判据是结果形状：每次重放都必须只有一个批次、两条请求都在它下面。
//
// 变异（把批次解析移回插入事务之外，即"先 LatestRunID、没有就 EnsureRun"）：两次查询会各自
// 看到 0，于是出现 2 条 run，这条用例红。
func TestTwoHandlesIngestingIntoAnEmptyDatabaseShareOneRun(t *testing.T) {
	for round := 0; round < 5; round++ {
		dbPath := filepath.Join(t.TempDir(), "vh.db")

		// 先建库并迁移（生产上这一步是 `vhk serve`），然后关掉这个句柄：被测的是"两个句柄"。
		setup, err := Open(dbPath)
		if err != nil {
			t.Fatalf("round %d: open: %v", round, err)
		}
		if err := Migrate(setup); err != nil {
			setup.Close()
			t.Fatalf("round %d: migrate: %v", round, err)
		}
		if err := setup.Close(); err != nil {
			t.Fatalf("round %d: close: %v", round, err)
		}

		handles := make([]*sql.DB, 2)
		for i := range handles {
			db, err := Open(dbPath)
			if err != nil {
				t.Fatalf("round %d: open handle %d: %v", round, i, err)
			}
			handles[i] = db
			t.Cleanup(func() { db.Close() })
		}

		recs := []httpreq.Record{sampleRec("/a"), sampleRec("/b")}
		errs := make([]error, len(handles))
		runIDs := make([]int64, len(handles))
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(len(handles))
		for i := range handles {
			i := i
			go func() {
				defer wg.Done()
				<-start
				_, runIDs[i], _, errs[i] = InsertOrMergeIntoDefaultRun(handles[i], "", "import", recs[i], RawRefInline)
			}()
		}
		close(start)
		wg.Wait()

		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d: handle %d could not ingest: %v", round, i, err)
			}
		}
		if runIDs[0] != runIDs[1] {
			t.Fatalf("round %d: the two first imports landed in different runs (%d and %d): the "+
				"read side can only see one of them", round, runIDs[0], runIDs[1])
		}

		var runs int64
		if err := handles[0].QueryRow(`SELECT COUNT(*) FROM run`).Scan(&runs); err != nil {
			t.Fatalf("round %d: count runs: %v", round, err)
		}
		if runs != 1 {
			t.Fatalf("round %d: %d runs exist after two concurrent first imports, want exactly 1 "+
				"(the handles reported %v)", round, runs, runIDs)
		}

		latest, err := LatestRunID(handles[0])
		if err != nil {
			t.Fatalf("round %d: latest run: %v", round, err)
		}
		if latest != runIDs[0] {
			t.Fatalf("round %d: LatestRunID = %d, but the requests went into run %d", round, latest, runIDs[0])
		}

		var inRun int64
		if err := handles[0].QueryRow(`SELECT COUNT(*) FROM request WHERE run_id=?`, latest).Scan(&inRun); err != nil {
			t.Fatalf("round %d: count requests: %v", round, err)
		}
		if inRun != 2 {
			t.Fatalf("round %d: run %d holds %d requests, want both (2)", round, latest, inRun)
		}

		// 新建的那一批是本 build 的默认形状：seed_kind='session'、seed_value=''。
		var kind, value string
		if err := handles[0].QueryRow(`SELECT seed_kind, seed_value FROM run WHERE id=?`, latest).
			Scan(&kind, &value); err != nil {
			t.Fatalf("round %d: read the created run: %v", round, err)
		}
		if kind != "session" || value != "" {
			t.Fatalf("round %d: the created run is seed_kind=%q seed_value=%q, want session/\"\"", round, kind, value)
		}
	}
}

// TestInsertOrMergeIntoDefaultRunUsesTheLatestRun 钉住单进程下的默认行为（这条没变）：
// 没有批次时建一条，之后每次都写进库里最近的一批；同一请求再导一次是合并，不是新行。
func TestInsertOrMergeIntoDefaultRunUsesTheLatestRun(t *testing.T) {
	db, _ := openTestDBIn(t, t.TempDir())

	firstID, firstRun, merged, err := InsertOrMergeIntoDefaultRun(db, "", "import", sampleRec("/one"), RawRefInline)
	if err != nil {
		t.Fatalf("first ingest: %v", err)
	}
	if merged {
		t.Fatal("the first ingest reports merged=true; there was nothing to merge into")
	}

	againID, againRun, againMerged, err := InsertOrMergeIntoDefaultRun(db, "", "import", sampleRec("/one"), RawRefInline)
	if err != nil {
		t.Fatalf("second ingest: %v", err)
	}
	if againRun != firstRun || againID != firstID || !againMerged {
		t.Fatalf("re-ingesting the same request = (id %d, run %d, merged %v), want (%d, %d, true): "+
			"the default is the most recent run, and the same request merges",
			againID, againRun, againMerged, firstID, firstRun)
	}

	// 显式新建一批之后，默认批次跟着走。
	newer, err := EnsureRun(db, "url", "explicit")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	_, thirdRun, thirdMerged, err := InsertOrMergeIntoDefaultRun(db, "", "import", sampleRec("/two"), RawRefInline)
	if err != nil {
		t.Fatalf("third ingest: %v", err)
	}
	if thirdRun != newer || thirdMerged {
		t.Fatalf("after creating run %d, the ingest went into %d (merged=%v); want the newest run",
			newer, thirdRun, thirdMerged)
	}
}
