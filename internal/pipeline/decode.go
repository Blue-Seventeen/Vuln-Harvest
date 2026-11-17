package pipeline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
)

// 本文件是**两个门的 JSON 解码器**：POST /api/import、POST /api/analyze 的请求体与 MCP 的
// ingest.request、analyze.run 的 arguments 都走这一份。
//
// 为什么必须共用一份：两个门以前各有一个解码器（HTTP 用裸 json.Decoder，MCP 用
// DisallowUnknownFields + 错误改写），于是同一个拼错的键在 HTTP 上被静默忽略、在 MCP 上被
// 拒绝——一个客户端把 resp_body_b64 拼成 resp_body_64 时，HTTP 返回 200 并**存下一条没有
// 响应证据的请求**，而同一个负载从 MCP 进来会得到一句明确的拒绝。这种"哪个门更宽容"的差异
// 不会体现在功能测试里，只会体现在有人丢了一半证据却以为导入成功的时候。
//
// 两个决定：
//   - 未知字段**报错**而不是忽略。一个把 run_id 拼成 runs_id 的客户端，如果键被静默丢掉，
//     工具会照默认范围回答，于是"查第 11 批"变成一个自信的错答案；
//   - 错误说人话：不把 Go 的结构体名与 json 包的措辞漏给调用方（`json: cannot unmarshal
//     string into Go struct field importInput.resp_status of type int` 里没有一个字是给用户看的）。
//     两个门给出**逐字相同**的文本，所以从错误消息里看不出请求是从哪个门进来的。

// DecodeStrict 把一个 JSON 对象严格解进 dst：未知字段与类型不符都返回一句能照做的话。
//
// dst 必须是带 json 标签的结构体指针：错误消息里"接受的字段有哪些"是从 dst 的标签里读出来
// 的，所以它不可能与结构体本身漂开（手写一份字段清单迟早会少一列）。
func DecodeStrict(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if name, ok := unknownField(err); ok {
			return fmt.Errorf("unknown field %q; the accepted fields are: %s", name, strings.Join(JSONFieldNames(dst), ", "))
		}
		if field, reason, ok := DescribeTypeMismatch(err); ok {
			return fmt.Errorf("field %q %s", field, reason)
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("the input is empty or truncated: it must be one JSON object")
		}
		// 语法错误：json 的话术里没有 Go 的标识符，原样带上比只说"不合法"有用。
		return fmt.Errorf("the input is not valid JSON: %v", err)
	}
	return nil
}

// JSONFieldNames 读出一个结构体指针的 JSON 字段名（按字段声明顺序）。
//
// 它是"接受的字段有哪些"那条消息的唯一来源：清单来自结构体，所以两个门（以及将来第三个门）
// 不可能各自维护一份。internal/mcp 的 schema 用例也用它，把 tools/list 里公布的参数集合与
// 真正会被解出来的字段集合钉在一起。
func JSONFieldNames(dst any) []string {
	t := reflect.TypeOf(dst)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	names := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		names = append(names, name)
	}
	return names
}

// unknownField 认出 encoding/json 的"未知字段"错误，并取出字段名。
//
// json 包没有为这一种错误导出类型，只有一句固定措辞；与其依赖"只要解码失败就当未知字段"，
// 不如把这句措辞验一遍，配上 HasPrefix 与引号剥除，认不出就退回类型错误/通用消息。
func unknownField(err error) (string, bool) {
	const prefix = `json: unknown field `
	msg := err.Error()
	if !strings.HasPrefix(msg, prefix) {
		return "", false
	}
	name := strings.TrimPrefix(msg, prefix)
	return strings.Trim(name, `"`), true
}

// DescribeTypeMismatch 把 encoding/json 的类型错误折成"哪个字段 + 应该是什么"。
//
// 它导出是因为 internal/mcp 的信封解码（一个 JSON-RPC 请求对象）也要把同一类错误说成人话：
// 同一句话术在一处维护，两个面（工具参数与信封）不会各说一套。
func DescribeTypeMismatch(err error) (field, reason string, ok bool) {
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) || typeErr.Field == "" {
		return "", "", false
	}
	return typeErr.Field, fmt.Sprintf("must be %s, got %s", jsonTypeArticle(typeErr.Type), typeErr.Value), true
}

// jsonTypeArticle 描述一个 Go 类型在 JSON 里对应的东西。只覆盖两个门用到的
// （integer、string、boolean），其余给一句不猜的兜底。
func jsonTypeArticle(t reflect.Type) string {
	if t == nil {
		return "of the right type"
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Bool:
		return "a boolean"
	case reflect.Slice, reflect.Array:
		return "an array"
	case reflect.Struct, reflect.Map:
		return "an object"
	default:
		return "of the right type"
	}
}
