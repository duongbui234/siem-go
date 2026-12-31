package archive

import (
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// manifestVersion là phiên bản dạng của bản kê. Thêm trường thì giữ nguyên; đổi nghĩa một trường thì tăng.
const manifestVersion = 1

// Schema là số migration ClickHouse mới nhất đổi cột của bảng events: người nạp lại tệp dựng bảng tới đúng số đó.
// TestSchema_MatchesMigrations đỏ khi có migration mới mà chưa ai xem lại số này.
const Schema = 12

// Prefix đứng đầu tên mọi tệp của bản lưu sự kiện.
const Prefix = "events/"

const (
	fileSuffix     = ".parquet.age"
	manifestSuffix = ".json"
)

// Digest là một băm SHA-256, viết ra dạng hex.
type Digest [32]byte

// String trả 64 ký tự hex.
func (d Digest) String() string { return hex.EncodeToString(d[:]) }

// MarshalText cho encoding/json viết băm dạng hex.
func (d Digest) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// UnmarshalText đọc lại dạng hex; sai độ dài hay ký tự lạ là lỗi.
func (d *Digest) UnmarshalText(text []byte) error {
	raw, err := hex.DecodeString(string(text))
	if err != nil || len(raw) != len(d) {
		return fmt.Errorf("want %d hex characters", 2*len(d))
	}
	copy(d[:], raw)
	return nil
}

// Manifest là bản kê của một tệp, nằm cạnh nó trên kho đối tượng. Đủ để dựng lại kho mà không cần PostgreSQL: có bản kê
// nghĩa là phiên bản VersionID của tệp đã nằm trọn ở đó và khớp SHA256Stored.
//
// Bản kê không mã hoá, nên không trường nào lấy từ nội dung log.
type Manifest struct {
	Version   int       `json:"version"`
	Install   uuid.UUID `json:"install_id"`
	TopicID   uuid.UUID `json:"topic_id"`
	Partition int32     `json:"partition"`
	offsets.Range
	Rows     int64 `json:"rows"`      // số dòng Parquet, mỗi offset một dòng
	EventIDs int64 `json:"event_ids"` // số event_id khác nhau
	// Excused là phần của dải mà đối soát ghi là thiếu có lý do. Vài dòng trong đó vẫn có thể có mặt trong tệp, nên
	// Rows cộng độ dài của nó không nhỏ hơn độ dài dải, nhưng có thể lớn hơn.
	Excused []Excuse `json:"excused"`
	// Ba giờ là zero, và vắng trong JSON, khi tệp không có dòng nào.
	MinTime       time.Time `json:"min_time,omitzero"`
	MaxTime       time.Time `json:"max_time,omitzero"`
	MaxIngestTime time.Time `json:"max_ingest_time,omitzero"`
	Schema        int       `json:"schema"`
	VersionID     string    `json:"version_id"`
	Bytes         int64     `json:"bytes"`         // cỡ tệp trên kho, đã mã hoá
	SHA256Plain   Digest    `json:"sha256_plain"`  // của Parquet
	SHA256Stored  Digest    `json:"sha256_stored"` // của tệp trên kho
}

// Excuse là một dải thiếu có lý do.
type Excuse struct {
	offsets.Range
	Reason reconcile.Reason `json:"reason"`
}

// excuses trải phần có lý do thành danh sách xếp theo offset; không bao giờ nil, để JSON là [] chứ không phải null.
func excuses(by map[reconcile.Reason]offsets.Set) []Excuse {
	out := []Excuse{}
	for why, set := range by {
		for _, r := range set.Ranges() {
			out = append(out, Excuse{Range: r, Reason: why})
		}
	}
	slices.SortFunc(out, func(a, b Excuse) int { return cmp.Compare(a.From, b.From) })
	return out
}

// File là một tệp đã được ghi nhận: tên của nó và bản kê.
type File struct {
	Key string
	Manifest
	fresh bool // lượt này vừa xuất nó, chứ không phải nhận lại tệp có sẵn
}

// fileKey đặt tên tệp. day là ngày UTC dòng đầu tiên được nhận. Tám ký tự đầu của mã topic nằm trong tên vì topic bị xoá rồi
// tạo lại trong cùng ngày thì offset đếm lại từ 0.
func fileKey(day time.Time, topicID uuid.UUID, partition int32, r offsets.Range) string {
	return fmt.Sprint(filePrefix(day, topicID, partition, r.From), r.To, fileSuffix)
}

// filePrefix là phần tên chung của mọi tệp có dải bắt đầu ở from, trong ngày day.
func filePrefix(day time.Time, topicID uuid.UUID, partition int32, from int64) string {
	return fmt.Sprintf("%sdt=%s/p=%d/%s-%d-", Prefix, day.UTC().Format(time.DateOnly), partition, topicID.String()[:8], from)
}

// manifestKey đổi tên tệp thành tên bản kê của nó.
func manifestKey(key string) string { return strings.TrimSuffix(key, fileSuffix) + manifestSuffix }

// fileOf là chiều ngược của manifestKey.
func fileOf(name string) string { return strings.TrimSuffix(name, manifestSuffix) + fileSuffix }

// dayOf đọc ngày trong một tên tệp hay bản kê; zero khi tên không đúng dạng.
func dayOf(name string) time.Time {
	n, _ := ParseName(name)
	return n.Day
}

// Name là những gì tên một tệp của bản lưu nói về nó.
type Name struct {
	Day       time.Time // ngày UTC
	Partition int32
	Topic     string // tám ký tự đầu của mã topic
	offsets.Range
}

// ParseName đọc tên một tệp hay bản kê; ok = false khi tên không đúng dạng của fileKey.
func ParseName(key string) (n Name, ok bool) {
	parts := nameForm.FindStringSubmatch(key)
	if parts == nil {
		return Name{}, false
	}
	day, errDay := time.Parse(time.DateOnly, parts[1])
	partition, errPartition := strconv.ParseInt(parts[2], 10, 32)
	from, errFrom := strconv.ParseInt(parts[4], 10, 64)
	to, errTo := strconv.ParseInt(parts[5], 10, 64)
	if errors.Join(errDay, errPartition, errFrom, errTo) != nil {
		return Name{}, false
	}
	return Name{Day: day, Partition: int32(partition), Topic: parts[3], From: from, To: to}, true
}

// nameForm là dạng của một tên: ngày, partition, topic, đầu dải, cuối dải.
var nameForm = regexp.MustCompile(`^events/dt=(\d{4}-\d{2}-\d{2})/p=(\d+)/([0-9a-f]{8})-(\d+)-(\d+)\.(?:parquet\.age|json)$`)
