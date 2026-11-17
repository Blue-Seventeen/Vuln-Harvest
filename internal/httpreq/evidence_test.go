package httpreq

import "testing"

// TestRawZeroValueIsAbsentNotEmbodyingEvidence 钉住 Raw 的两种"空"：
//
//   - 零值 Raw{} 是"这段证据不存在"（只抓到请求、没抓到响应的观测），落库为 NULL；
//   - Slice(buf, k, k) 是"抓到了、就是空的"，落库为零长 BLOB。
//
// 合并语义靠这个区别（见 store 的响应证据守卫），所以两者都必须合法，且不能相等。
func TestRawZeroValueIsAbsent(t *testing.T) {
	var absent Raw
	if !absent.Valid() {
		t.Fatal("the zero Raw must be valid: it means this piece of evidence does not exist")
	}
	if absent.Bytes() != nil || absent.String() != "" || absent.Len() != 0 {
		t.Fatalf("the zero Raw must have no bytes, got %q", absent.String())
	}

	buf := []byte("evidence")
	empty := Slice(buf, 3, 3)
	if !empty.Valid() || empty.Len() != 0 || empty.Bytes() == nil {
		t.Fatalf("Slice(buf, 3, 3) must be a valid empty slice of the buffer, got %+v", empty)
	}
}

// TestSliceOutOfRangeIsInvalidNotClamped 钉住"越界就是非法，不夹取也不 panic"：
// 夹到合法范围会把一个编程错误变成一条看起来正常的证据。
func TestSliceOutOfRangeIsInvalidNotClamped(t *testing.T) {
	buf := []byte("abc")
	for _, c := range []struct {
		name   string
		lo, hi int
	}{
		{"low below zero", -1, 1},
		{"high past the buffer", 0, 4},
		{"reversed bounds", 2, 1},
		{"both past the end", 5, 6},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := Slice(buf, c.lo, c.hi)
			if r.Valid() {
				t.Fatalf("Slice(%d,%d) of a %d-byte buffer reported Valid()", c.lo, c.hi, len(buf))
			}
			if r.Bytes() != nil || r.Len() != 0 {
				t.Fatalf("an invalid Raw must not hand out bytes, got %q", r.String())
			}
		})
	}
	// 一个 nil 缓冲区上唯一合法的区间是 [0,0)（也就是零值）。
	if Slice(nil, 0, 0).Valid() != true {
		t.Fatal("Slice(nil, 0, 0) must be valid")
	}
	if Slice(nil, 1, 1).Valid() {
		t.Fatal("Slice(nil, 1, 1) must not be valid")
	}
}

// TestRawStringRoundTripsTheInputBytes 是最小的一句话版本：Raw 拿到什么字节就还什么字节，
// 与原缓冲区共享同一份内存（改原缓冲区，证据跟着变——它本来就不是副本）。
func TestRawStringRoundTripsTheInputBytes(t *testing.T) {
	buf := []byte("GET /a HTTP/1.1")
	r := Slice(buf, 4, 6)
	if got := r.String(); got != "/a" {
		t.Fatalf("String() = %q, want %q", got, "/a")
	}
	buf[5] = 'b'
	if got := r.String(); got != "/b" {
		t.Fatalf("Raw must be a view of the input, not a copy; got %q", got)
	}
}

// TestRawFromColumnIsJustASlice 钉住读路径构造器的行为：它把列里的字节当成一个完整的缓冲区，
// 因此总是合法。它证明不了"这些字节来自输入"——那件事由写路径校验（store 的 validateEvidence）。
func TestRawFromColumn(t *testing.T) {
	r := RawFromColumn([]byte("Host: h\r\n"))
	if !r.Valid() || r.String() != "Host: h\r\n" {
		t.Fatalf("RawFromColumn = %q valid=%v", r.String(), r.Valid())
	}
	if got := RawFromColumn(nil); !got.Valid() || got.Bytes() != nil {
		t.Fatalf("RawFromColumn(nil) must be the absent value, got %+v", got)
	}
}
