// 本文件是字典值的**编辑写侧**：改一个值的备注/分类/标签，以及配置"配套值"关联。
//
// # 为什么这些必须能写
//
// `dict_value_category` / `dict_value_tag` / `dict_association` 三张表如果只有读、没有写，
// 页面上的"分类 / 标签"与"关联值"就永远是 "—"。那是最坏的一种界面：它看起来支持这件事，
// 实际上从来没有数据。原始 Fuzz Armory 文档里 `admin : 123456` 这种配套关系是核心诉求之一，
// 所以它得能配。
//
// # 为什么分成两个端点而不是一个大 PATCH
//
// "改这个值的属性"与"连一条边"是两件事：前者是一个值的字段，后者是**两个**值之间的关系。
// 混在一个请求里，失败时说不清是哪一半没成。
package httpapi

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
)

// dictValueEditInput 是 POST /api/kb/dict/value 的请求体。
//
// 指针字段表示"没给就不改"：改一个备注不该把分类一起清空。这是本项目其它写端点的
// 同一套三态约定（对比 createProjectInput 里"都是字符串"的理由：那里每次都是新建一行）。
type dictValueEditInput struct {
	ValueID    int64     `json:"value_id"`
	Comment    *string   `json:"comment"`
	Categories *[]string `json:"categories"` // 整组替换，不是增量
	Tags       *[]string `json:"tags"`
	// Remove = true 时**删除这个值**（其余字段忽略）。
	//
	// 和关联那个端点同一个约定（`remove: true`），因为"改一个值的字段"和"删掉这个值"是
	// 同一个资源上的两种写，分成两个路径只会让路由表更长。
	Remove bool `json:"remove"`
}

// dictAssocInput 是 POST /api/kb/dict/association 的请求体。
type dictAssocInput struct {
	ValueID      int64 `json:"value_id"`
	AssociatedID int64 `json:"associated_id"`
	// AssociatedValue 是"按值文本关联"：给了它就不需要 id。
	//
	// 让用户填 id 是把存储细节推给他——id 只在页面上一个地方看得到，而且每次重新导入
	// 都会变。文本才是人认识的标识。要的值不存在时**会新建一条**（见 kb.ResolveOrCreateValue）。
	AssociatedValue string `json:"associated_value"`
	Comment         string `json:"comment"`
	Remove          bool   `json:"remove"` // true = 删掉这条关联
}

// handleKbDictValueEdit 改一个值的作者态字段。
//
// 状态码：400 形状不对 / 404 没有这个值 / 422 值不合法（权重越界、名字太长）/ 500 写失败。
func (s *Server) handleKbDictValueEdit(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in dictValueEditInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.ValueID <= 0 {
		writeErr(w, http.StatusBadRequest, "value_id 必须是正整数")
		return
	}
	db, err := s.dictDB(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	defer db.Close()

	if in.Remove {
		ok, err := db.DeleteValue(r.Context(), in.ValueID)
		if err != nil {
			writeDictWriteError(w, err)
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "没有这个值")
			return
		}
		noStore(w)
		writeJSON(w, map[string]any{"removed": true, "value_id": in.ValueID})
		return
	}

	if err := db.UpdateValue(r.Context(), kb.ValueEdit{
		ValueID:    in.ValueID,
		Comment:    in.Comment,
		Categories: in.Categories,
		Tags:       in.Tags,
	}); err != nil {
		writeDictWriteError(w, err)
		return
	}
	rule, _ := s.weightRule()
	v, err := db.GetValue(r.Context(), rule, in.ValueID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, v)
}

// handleKbDictAssociation 连一条"配套值"关系，或删掉一条。
func (s *Server) handleKbDictAssociation(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in dictAssocInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.ValueID <= 0 {
		writeErr(w, http.StatusBadRequest, "value_id 必须是正整数")
		return
	}
	// 两种给法二选一：按 id（删除只能用它），或按值文本（新增走这条）。
	byText := strings.TrimSpace(in.AssociatedValue) != ""
	if in.AssociatedID <= 0 && (!byText || in.Remove) {
		writeErr(w, http.StatusBadRequest, "要给出 associated_id，或给 associated_value（删除必须用 id）")
		return
	}
	db, err := s.dictDB(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	defer db.Close()

	if in.Remove {
		if err := db.RemoveAssociation(r.Context(), in.ValueID, in.AssociatedID); err != nil {
			writeDictWriteError(w, err)
			return
		}
		noStore(w)
		writeJSON(w, map[string]any{"removed": true,
			"value_id": in.ValueID, "associated_id": in.AssociatedID})
		return
	}
	// 按文本关联：先查，没有就建。created 要回给页面——新建出来的值没有来源文件，
	// 在统计里是一个孤儿值，这件事必须让人看见，不能悄悄建。
	created := false
	if byText && in.AssociatedID <= 0 {
		id, wasCreated, rerr := db.ResolveOrCreateValue(r.Context(), in.AssociatedValue)
		if rerr != nil {
			writeDictWriteError(w, rerr)
			return
		}
		in.AssociatedID = id
		created = wasCreated
	}

	if err := db.AddAssociation(r.Context(), in.ValueID, in.AssociatedID, in.Comment); err != nil {
		writeDictWriteError(w, err)
		return
	}
	assoc, err := db.AssociationsOf(r.Context(), in.ValueID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, map[string]any{
		"associations":     assoc,
		"associated_id":    in.AssociatedID,
		"associated_value": strings.TrimSpace(in.AssociatedValue),
		"created":          created,
	})
}

// writeDictWriteError 把存储层的错误翻成状态码。守着"哪种错该让用户改什么"这条线：
//   - 输入不合法（权重越界、名字太长、自关联）→ 422，用户改一下就好；
//   - 目标不存在 → 404，用户找错了对象；
//   - 其余 → 500。
func writeDictWriteError(w http.ResponseWriter, err error) {
	var notFound *kb.DictNotFoundError
	var invalid *kb.DictInvalidError
	switch {
	case errors.As(err, &notFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.As(err, &invalid):
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, kb.ErrDictValueMissing):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}
