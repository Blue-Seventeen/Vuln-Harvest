// 本文件是"记录一次实战命中"的**写侧**：POST /api/kb/dict/hit。
//
// 为什么单独一个文件：internal/httpapi/reads_test.go 逐行扫读侧源码、拒绝任何写库入口。
// 把写端点塞进 kb_dict.go（纯读）会让那条守卫对整份文件弃权，于是下次有人往 GET 里加一句
// 写库，守卫还是绿的。这里同时把它登记进 writeSideFiles，让"它真的在写"也被反向验证。
//
// 这个端点是权重那 90 分唯一的来源。在它之前 success_count 在产品里没有任何写入点，线上
// 恒为 0，所以权重实际只由"被几份文件收录"决定、最高不到 10 分（100 分里的 10）。
package httpapi

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
)

// dictHitInput 是 POST /api/kb/dict/hit 的请求体。
//
// Delta 缺省为 1。允许一次记多次是为了"同一个值在三个目标上都打中了"这种场景，不需要
// 点三次；上限见 kb.MaxHitDelta。
type dictHitInput struct {
	ValueID int64 `json:"value_id"`
	Delta   int   `json:"delta"`
}

// handleKbDictHit 给一个值加一次（或几次）实战命中。
//
// 状态码：400 形状不对 / 404 没有这个值 / 422 delta 越界 / 500 写失败。
func (s *Server) handleKbDictHit(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in dictHitInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.ValueID <= 0 {
		writeErr(w, http.StatusBadRequest, "value_id 必须是正整数")
		return
	}
	if in.Delta > kb.MaxHitDelta {
		writeErr(w, http.StatusUnprocessableEntity,
			"一次最多记 "+strconv.Itoa(kb.MaxHitDelta)+" 次命中")
		return
	}
	db, err := s.dictDB(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	defer db.Close()

	rule, _ := s.weightRule()
	v, err := db.RecordHit(r.Context(), rule, in.ValueID, in.Delta, time.Now().UTC())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if v == nil {
		// RecordHit 用 (nil, nil) 表示"没有这一行"，与"写失败"分开。
		writeErr(w, http.StatusNotFound, "没有 id 为 "+strconv.FormatInt(in.ValueID, 10)+" 的值")
		return
	}
	noStore(w)
	writeJSON(w, v)
}
