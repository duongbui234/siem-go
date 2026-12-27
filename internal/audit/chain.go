package audit

import (
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io"
	"time"
)

// chainDomain đứng đầu mọi mã băm, để mã của một dòng kiểm toán không trùng được với mã băm của thứ khác, và
// để đổi công thức sau này là đổi số ở đuôi.
const chainDomain = "siem-audit-v1"

// hashSize là số byte của một mã băm trong chuỗi.
const hashSize = sha256.Size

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

// rowHash băm một dòng cùng mã của dòng trước: chainDomain, seq, giờ tính bằng micro giây, rồi từng trường
// chữ kèm độ dài 8 byte đứng trước, rồi prev. Mọi số là 8 byte big-endian. Có độ dài nên hai cách chia cùng
// một dãy byte, như ("ab","c") và ("a","bc"), ra hai mã khác nhau. Công thức là hợp đồng với mọi dòng đã ghi:
// TestAudit_HashGolden_T07 giữ nó.
func rowHash(r Row, prev []byte) [hashSize]byte {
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
	var out [hashSize]byte
	h.Sum(out[:0])
	return out
}

// writeInt ghi n vào h bằng 8 byte big-endian.
func writeInt(h hash.Hash, n int64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(n)) //nolint:gosec // G115: chỉ cần đúng các bit, số âm vẫn ra một dãy byte riêng
	_, _ = h.Write(b[:])
}
