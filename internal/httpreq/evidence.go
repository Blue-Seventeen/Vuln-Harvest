package httpreq

// Raw 是"某条记录所依据的输入中的一段字节"。
//
// 本包里证据只有这一个表示：Raw。被重新渲染或重新编码过的值——u.String()、http.Header 的
// 反渲染、url.QueryEscape、以及任何"解析再拼回去"的往返——在**类型上**就写不成 Raw：它们没有
// 可以指向的输入缓冲区。这不是风格偏好。证据库的全部价值在于"存下来的字节就是抓到的字节"，
// 而"把解析/归一后的视图当成证据"这一类缺陷在本分支已经复发过五次（scheme 被常量覆盖、
// 凭据消失、# 变成 %23、请求行根本没存）。四次单点修复都没能拦住第五次，所以第五次改成
// 让它在类型层面不可表达。
//
// 零值合法，含义是"这段证据不存在"：只抓到请求、没抓到响应的观测就是 RespStatus=0 且
// 响应头/体都是零值 Raw。**空与不存在不是一回事**：Slice(in, k, k) 是"抓到了、就是空的"，
// 零值是"没抓到"。这个区别在落库侧是零长 BLOB 与 NULL 的区别（见 store 的合并语义），
// 合并时不能把两者混为一谈。
//
// # 这个保证有多强，以及它管不到哪里
//
// Raw 只保证"这段字节是某个缓冲区的连续一段"，**不保证那个缓冲区就是抓到的报文**。它的强度
// 完全取决于构造时交进来的 in 是什么：解析器交的是收到的原始字节，所以 ParseRaw/ParseCurl
// 产出的证据是真的；而只要有调用方交进来一段**解码后的**字节，得到的 Raw 同样"合法"，却是
// 一次有损变换的结果。
//
// 典型的反例是 JSON 解码，机制要说准：encoding/json 把 JSON 字符串解成 Go string 时，
// **只**替换非法的**原始 UTF-8 字节**（每个非法字节换成 U+FFFD，实测抓到的 ff fe 41 到列里
// 是 ef bf bd ef bf bd 41）；而 `\ufffe` 这样的转义**不是**被替换——它按 JSON 的规则解成
// U+FFFE，落库是 ef bf be，一个字节都没变。两种都说明同一件事：**JSON 解码不是抓包**，
// 前一种还会静默改写字节。
//
// 入口有两个，而且都走同一份实现：internal/httpapi 的 `POST /api/import` 与 MCP 的
// `ingest.request` 解的是同一个结构（pipeline.IngestInput），折合证据的是同一个函数
// （pipeline 的 evidenceField）。两个门各有一条逐字节通道与一条文本通道：
//   - `resp_body_b64` / `resp_headers_b64`（标准 base64）：解码出来的缓冲区就是证据，
//     逐字节保真，非 UTF-8 的响应只能走这条；
//   - `resp_body` / `resp_headers`（JSON 文本）：按上面那段机制有损，只适合"人眼里是文本"
//     的响应；两个字段不许同时出现（歧义，两个门都会拒绝）。
//
// 留在这里是为了让这个类型**不要看起来比实际更可靠**：类型挡住的是"从解析结构重新渲染"，
// 挡不住"把一次解码当成一次抓包"。
type Raw struct {
	in     []byte
	lo, hi int
}

// Slice 是**输入缓冲区**的唯一构造入口：in 是解析时读到的原始字节，[lo, hi) 指明这段证据
// 在其中的位置。
//
// 它刻意不校验、不夹取、不 panic：越界调用得到的 Raw 是 Valid()==false 的，由落库侧
// （store.InsertOrMergeRequest）显式拒绝并点名是哪个字段。改成"夹到合法范围"会把一个编程
// 错误变成一条看起来正常的证据——那正是本类型要消灭的那类幽灵。
func Slice(in []byte, lo, hi int) Raw { return Raw{in: in, lo: lo, hi: hi} }

// RawFromColumn 是**读路径**的构造入口：把从数据库列里读回来的字节包成 Raw。
//
// 读回来的一行没有"原始输入缓冲区"——库里只有这一段字节本身，没有它曾经指向的整包。所以
// 这个构造器不构成"这段证据来自输入"的证明，它只用于 loadRecord 这种"把库里的值搬进 Record
// 交给分析器"的地方。**也正因为如此，写路径不能靠构造器把关，必须自己校验**：见
// store.InsertOrMergeRequest 对每个证据字段的校验（含 url_raw 必须落在 request_line 之内）。
func RawFromColumn(b []byte) Raw { return Slice(b, 0, len(b)) }

// Valid 报告 r 是否真的描述了某个输入缓冲区里的一段字节。
//
// 零值合法（不存在），负的下界、颠倒的边界、超出缓冲区的上界都是非法。
func (r Raw) Valid() bool { return r.lo >= 0 && r.lo <= r.hi && r.hi <= len(r.in) }

// Bytes 返回这段证据的字节。
//
// 非法 Raw 返回 nil：它到不了这里——写路径在它落库之前就拒绝了。这里不 panic 也不夹取，
// 是因为读侧（分析器、报告）拿到的一定是列里的字节，而写侧的错误必须由写侧报出来。
func (r Raw) Bytes() []byte {
	if !r.Valid() {
		return nil
	}
	return r.in[r.lo:r.hi]
}

// String 是 Bytes 的字符串形态，给文本列与正则匹配用。
func (r Raw) String() string { return string(r.Bytes()) }

// Len 返回字节数；非法 Raw 返回 0（同 Bytes，见其说明）。
func (r Raw) Len() int {
	if !r.Valid() {
		return 0
	}
	return r.hi - r.lo
}

// IsAbsent 报告这段证据是不是"不存在"（零值），而不是"抓到了、但是空的"。
//
//   - IsAbsent() == true：没抓到（落库为 NULL）；
//   - IsAbsent() == false 且 Len() == 0：抓到了空的（落库为零长 BLOB）。
//
// 合并语义依赖这个区别：一条只抓到请求的观测不该把它没抓到的响应体覆盖成空。
// Raw 里含切片，所以不能用 == 比较；判断"不存在"请用这个函数，别去看 Len()。
func (r Raw) IsAbsent() bool { return r.in == nil && r.lo == 0 && r.hi == 0 }
