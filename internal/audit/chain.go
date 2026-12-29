package audit

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"time"
)

// chainDomain đứng đầu mọi mã băm, để mã của một dòng kiểm toán không trùng được với mã băm của thứ khác, và
// để đổi công thức sau này là đổi số ở đuôi.
const chainDomain = "siem-audit-v1"

// hashSize là số byte của một mã băm trong chuỗi.
const hashSize = sha256.Size

// Hash là mã băm của một dòng. Ở JSON nó là 64 ký tự hex.
type Hash [hashSize]byte

// String trả hex chữ thường.
func (h Hash) String() string { return hex.EncodeToString(h[:]) }

// MarshalText cài encoding.TextMarshaler, để encoding/json ghi hex thay vì một mảng 32 số.
func (h Hash) MarshalText() ([]byte, error) { return []byte(h.String()), nil }

// UnmarshalText cài encoding.TextUnmarshaler. Lỗi khi text không phải đúng 64 ký tự hex.
func (h *Hash) UnmarshalText(text []byte) error {
	b, err := hex.DecodeString(string(text))
	if err != nil || len(b) != hashSize {
		return fmt.Errorf("an audit hash is %d hex characters", 2*hashSize)
	}
	*h = Hash(b)
	return nil
}

// storedHash đổi một cột băm thành Hash. Cột sai độ dài chỉ có khi người có quyền quản trị đã bỏ ràng buộc của bảng;
// nó thành toàn byte 0xff, thứ không khớp băm của dòng nào, nên phép kiểm chuỗi báo gãy ở đúng dòng đó.
func storedHash(b []byte) Hash {
	if len(b) == hashSize {
		return Hash(b)
	}
	var bad Hash
	for i := range bad {
		bad[i] = 0xff
	}
	return bad
}

// Row là một dòng đã ghi, đúng như nằm trong bảng.
type Row struct {
	Seq       int64
	At        time.Time // độ chính xác micro giây, như PostgreSQL giữ
	Actor     string
	Action    string
	Object    string
	Result    Result
	ClientIP  string // "" khi không có (siemctl)
	RequestID string
	Detail    string // JSON dạng chữ
}

// Record là một dòng cùng hai mã băm lưu trong nó: của dòng trước, và của chính nó.
type Record struct {
	Row
	Prev, Hash Hash
}

// Mark là một chỗ trong chuỗi: số thứ tự và băm của dòng ở đó. Giá trị zero là trước dòng đầu tiên. Biết Mark là đủ để
// kiểm tiếp phần sau mà không phải đọc lại phần trước, vì băm của một dòng gói cả mọi dòng đứng trước nó.
type Mark struct {
	Seq  int64 `json:"seq"`
	Hash Hash  `json:"hash"`
}

// Break là chỗ chuỗi gãy đầu tiên. Seq 0 là không gãy.
type Break struct {
	Seq    int64
	Reason string // gãy thế nào, cho người đọc
}

// step kiểm rằng r đứng ngay sau m trong chuỗi và trả chỗ đứng mới. Gãy thì trả m nguyên như cũ cùng chỗ gãy.
func (m Mark) step(r Record) (Mark, Break) {
	switch {
	case r.Seq != m.Seq+1:
		return m, Break{m.Seq + 1, "the row is missing"}
	case r.Prev != m.Hash:
		return m, Break{r.Seq, "it does not follow the row before it"}
	case rowHash(r.Row, r.Prev[:]) != r.Hash:
		return m, Break{r.Seq, "its content no longer matches its hash"}
	}
	return Mark{r.Seq, r.Hash}, Break{}
}

// rowHash băm một dòng cùng mã của dòng trước: chainDomain, seq, giờ tính bằng micro giây, rồi từng trường
// chữ kèm độ dài 8 byte đứng trước, rồi prev. Mọi số là 8 byte big-endian. Có độ dài nên hai cách chia cùng
// một dãy byte, như ("ab","c") và ("a","bc"), ra hai mã khác nhau. Công thức là hợp đồng với mọi dòng đã ghi:
// TestAudit_HashGolden_T07 giữ nó.
func rowHash(r Row, prev []byte) Hash {
	h := sha256.New()
	// hash.Hash không bao giờ trả lỗi khi ghi.
	_, _ = io.WriteString(h, chainDomain)
	writeInt(h, r.Seq)
	writeInt(h, r.At.UnixMicro())
	for _, field := range []string{r.Actor, r.Action, r.Object, string(r.Result), r.ClientIP, r.RequestID, r.Detail} {
		writeInt(h, int64(len(field)))
		_, _ = io.WriteString(h, field)
	}
	_, _ = h.Write(prev)
	var out Hash
	h.Sum(out[:0])
	return out
}

// writeInt ghi n vào h bằng 8 byte big-endian.
func writeInt(h hash.Hash, n int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n)) //nolint:gosec // G115: chỉ cần đúng các bit, số âm vẫn ra một dãy byte riêng
	_, _ = h.Write(b[:])
}
