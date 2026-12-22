// Package batch quyết định ranh giới của các lô ghi kho: gom bản ghi theo partition tới ngưỡng
// dòng, byte hoặc thời gian (LLD 06-5 mục 3.1), và giữ nguyên ranh giới của lô đã khai báo trước
// khi sập (mục 3.4). Không có I/O và không đọc đồng hồ: giờ là tham số.
package batch

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
)

// Range là dải offset [First..Last] của một lô, tính cả hai đầu. Nó, chứ không phải các bản ghi
// đọc được, quyết định token: vài bản ghi trong dải có thể đã hết hạn lưu khi ghi lại.
type Range struct {
	First, Last int64
}

// Token trả insert_deduplication_token của dải: hex SHA-256 của
// "{topic}|{partition}|{offset đầu}|{offset cuối}|{shard}" (HLD mục 8.3, 06-5 mục 3.1).
func (r Range) Token(topic string, partition int32, shard int) string {
	s := strings.Join([]string{
		topic, strconv.Itoa(int(partition)),
		strconv.FormatInt(r.First, 10), strconv.FormatInt(r.Last, 10), strconv.Itoa(shard),
	}, "|")
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Halves chia dải làm hai theo offset. Chỉ gọi khi First < Last. Chia theo offset chứ không theo số
// bản ghi để chạy lại sau khi sập luôn ra đúng các nửa cũ, tức đúng các token cũ.
func (r Range) Halves() (first, second Range) {
	mid := r.First + (r.Last-r.First)/2
	return Range{r.First, mid}, Range{mid + 1, r.Last}
}

const (
	intentName    = "siem-sink-batch/"
	intentVersion = "1"
)

// ErrBadIntent báo metadata mang đúng tiền tố của Event Sink nhưng không đọc được dải.
var ErrBadIntent = errors.New("unreadable batch intent in committed metadata")

// Intent trả metadata khai báo dải này, ghi cạnh offset commit trước khi INSERT (06-5 mục 3.4).
func (r Range) Intent() string {
	return intentName + intentVersion + "|" + strconv.FormatInt(r.First, 10) + "|" + strconv.FormatInt(r.Last, 10)
}

// ParseIntent đọc lại khai báo. ok = false khi metadata không phải của Event Sink: rỗng, hoặc do
// client khác ghi. Đúng tiền tố mà sai phần còn lại (kể cả phiên bản lạ) là ErrBadIntent: bỏ qua
// nó là gom lô mới với token mới, tức chấp nhận ghi trùng.
func ParseIntent(metadata string) (r Range, ok bool, err error) {
	rest, ours := strings.CutPrefix(metadata, intentName)
	if !ours {
		return Range{}, false, nil
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 3 || parts[0] != intentVersion {
		return Range{}, false, ErrBadIntent
	}
	first, err1 := strconv.ParseInt(parts[1], 10, 64)
	last, err2 := strconv.ParseInt(parts[2], 10, 64)
	if err1 != nil || err2 != nil || first < 0 || last < first {
		return Range{}, false, ErrBadIntent
	}
	return Range{first, last}, true, nil
}
