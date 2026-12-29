package ids_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/ids"
)

// install là mã bản cài dùng chung cho mọi bài, cùng giá trị với testdata/ids.json.
var install = uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")

// golden là testdata/ids.json: giá trị mẫu của mọi công thức, tính độc lập bằng Python chứ không
// bằng gói này. Để ở tệp JSON để công cụ ngoài Go (và người đọc) kiểm được cùng một bảng.
type golden struct {
	InstallID uuid.UUID    `json:"install_id"`
	SourceID  string       `json:"source_id"`
	Line      string       `json:"line"`
	Cases     []goldenCase `json:"cases"`
}

// goldenCase là một hàng: hàm nào, đầu vào riêng của nó, và kết quả dạng hex. Trường vắng mặt thì
// dùng giá trị chung của golden.
type goldenCase struct {
	Name     string  `json:"name"`
	Func     string  `json:"func"`
	SourceID string  `json:"source_id"` // rỗng là dùng source_id chung
	Content  *string `json:"content"`   // nil là dùng dòng log chung
	ConnID   string  `json:"conn_id"`
	BatchID  string  `json:"batch_id"`
	RecordID string  `json:"record_id"`
	Parent   string  `json:"parent"`   // mã sự kiện cha, hex
	Number   uint64  `json:"number"`   // số bản ghi, số dòng, số phần tử hay số kiểm toán
	RowHash  string  `json:"row_hash"` // băm của dòng kiểm toán, 64 ký tự hex

	RuleID string        `json:"rule_id"`
	Entity []entityField `json:"entity"`
	Time   time.Time     `json:"time"` // đầu cửa sổ hay đầu khoảng gộp

	TopicID   uuid.UUID `json:"topic_id"`
	Partition int32     `json:"partition"`
	First     int64     `json:"first"`
	Last      int64     `json:"last"`
	Shard     uint32    `json:"shard"`
	Refill    uint32    `json:"refill"`

	Want string `json:"want"`
}

// entityField là dạng JSON của ids.EntityField; kiểu của gói không mang thẻ json vì nó không đi qua
// JSON ở đâu khác.
type entityField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// entity đổi danh sách trong tệp thành kiểu của gói, giữ nguyên thứ tự khai.
func (c goldenCase) entity() []ids.EntityField {
	out := make([]ids.EntityField, len(c.Entity))
	for i, f := range c.Entity {
		out[i] = ids.EntityField(f)
	}
	return out
}

// loadGolden đọc testdata/ids.json. Trường lạ là lỗi, để gõ sai tên một đầu vào không lặng lẽ
// thành giá trị rỗng.
func loadGolden(t *testing.T) golden {
	t.Helper()
	raw, err := os.ReadFile("testdata/ids.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&g); err != nil {
		t.Fatalf("testdata/ids.json: %v", err)
	}
	return g
}

// compute gọi hàm mà hàng c nêu tên và trả kết quả dạng hex.
func (c goldenCase) compute(t *testing.T, g golden) string {
	t.Helper()
	source, content := g.SourceID, g.Line
	if c.SourceID != "" {
		source = c.SourceID
	}
	if c.Content != nil {
		content = *c.Content
	}
	switch c.Func {
	case "SyslogEventID":
		return ids.SyslogEventID(g.InstallID, source, c.ConnID, c.Number).String()
	case "HTTPEventID":
		return ids.HTTPEventID(g.InstallID, source, c.BatchID, c.Number, []byte(content)).String()
	case "ConnectorEventID":
		return ids.ConnectorEventID(g.InstallID, source, c.RecordID, []byte(content)).String()
	case "SplitEventID":
		return ids.SplitEventID(parseEventID(t, c.Parent), c.Number).String()
	case "AuditEventID":
		return ids.AuditEventID(g.InstallID, c.Number, parseRowHash(t, c.RowHash)).String()
	case "InstantSignalID":
		return ids.InstantSignalID(g.InstallID, c.RuleID, parseEventID(t, c.Parent)).String()
	case "ScheduledSignalID":
		return ids.ScheduledSignalID(g.InstallID, c.RuleID, c.entity(), c.Time).String()
	case "NewAlertID":
		return ids.NewAlertID(g.InstallID, c.RuleID, c.entity(), c.Time).String()
	case "BlockToken":
		return ids.BlockToken(c.TopicID, c.Partition, c.First, c.Last, c.Shard, c.Refill)
	default:
		t.Fatalf("testdata/ids.json: hàm lạ %q", c.Func)
		return ""
	}
}

// parseEventID đổi 32 ký tự hex thành EventID.
func parseEventID(t *testing.T, s string) ids.EventID {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(ids.EventID{}) {
		t.Fatalf("mã sự kiện %q không phải 32 ký tự hex", s)
	}
	return ids.EventID(b)
}

// parseRowHash đổi 64 ký tự hex thành băm của một dòng kiểm toán.
func parseRowHash(t *testing.T, s string) [sha256.Size]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		t.Fatalf("băm %q không phải 64 ký tự hex", s)
	}
	return [sha256.Size]byte(b)
}

// TestIDs_Golden_INV11_T27 ghim đúng byte của từng công thức. Bài này đỏ nghĩa là công thức đã đổi,
// tức mọi định danh đã ghi trong kho mất nghĩa: đổi công thức cần ADR, không phải sửa giá trị mẫu.
func TestIDs_Golden_INV11_T27(t *testing.T) {
	t.Parallel()
	g := loadGolden(t)
	if g.InstallID != install {
		t.Fatalf("install_id của testdata là %s, muốn %s", g.InstallID, install)
	}
	covered := map[string]bool{}
	for _, c := range g.Cases {
		covered[c.Func] = true
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			if got := c.compute(t, g); got != c.Want {
				t.Errorf("%s = %s, muốn %s", c.Func, got, c.Want)
			}
		})
	}
	// Xoá nhầm một hàng thì công thức đó hết được canh mà bài vẫn xanh, nên đòi đủ mặt.
	for _, f := range []string{
		"SyslogEventID", "HTTPEventID", "ConnectorEventID", "SplitEventID", "AuditEventID",
		"InstantSignalID", "ScheduledSignalID", "NewAlertID", "BlockToken",
	} {
		if !covered[f] {
			t.Errorf("testdata/ids.json không có hàng nào cho %s", f)
		}
	}
}

// TestHTTPEventID_SameBatchOtherContent_T32: kẻ có token gửi lại mã lô cũ với nội dung khác thì ra
// sự kiện khác, không đè lên sự kiện cũ trong phép đếm theo event_id.
func TestHTTPEventID_SameBatchOtherContent_T32(t *testing.T) {
	t.Parallel()
	const line = "Failed password for root from 203.0.113.9 port 51122 ssh2"
	original := ids.HTTPEventID(install, "web-01", "lo-1", 0, []byte(line))
	for name, content := range map[string]string{
		"đổi một byte":   "Failed password for r00t from 203.0.113.9 port 51122 ssh2",
		"thêm một byte":  line + " ",
		"bớt một byte":   line[:len(line)-1],
		"nội dung rỗng":  "",
		"log vô hại hơn": "Accepted password for alice from 10.0.0.5 port 51122 ssh2",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := ids.HTTPEventID(install, "web-01", "lo-1", 0, []byte(content)); got == original {
				t.Errorf("cùng mã lô, nội dung %q ra cùng mã %s", content, got)
			}
		})
	}
}

// TestAuditEventID_RewrittenRow_T07: viết lại một dòng kiểm toán mà giữ số thứ tự thì ra sự kiện khác, nên ô tìm kiếm
// hiện cả bản gốc lẫn bản viết lại thay vì để bản sau che bản trước (ADR-0049).
func TestAuditEventID_RewrittenRow_T07(t *testing.T) {
	t.Parallel()
	original := ids.AuditEventID(install, 1191, sha256.Sum256([]byte("alert.close by truc-1")))
	rewritten := ids.AuditEventID(install, 1191, sha256.Sum256([]byte("alert.close by truc-2")))
	if original == rewritten {
		t.Errorf("hai nội dung cùng số 1191 ra cùng mã %s", original)
	}
}

// TestEventID_RetrySameBatch_INV11: gửi lại (hay đọc lại) ba lần thì số mã khác nhau vẫn đúng bằng
// số bản ghi, kể cả khi trong lô có hai dòng giống hệt nhau, là hai sự kiện thật.
func TestEventID_RetrySameBatch_INV11(t *testing.T) {
	t.Parallel()
	lines := []string{"Failed password for root", "Failed password for root", "session opened for user alice"}
	parent := ids.SyslogEventID(install, "web-01", "c-1", 0)
	for name, id := range map[string]func(i uint64) ids.EventID{
		"http gửi lại cả lô": func(i uint64) ids.EventID {
			return ids.HTTPEventID(install, "web-01", "lo-1", i, []byte(lines[i]))
		},
		"connector đọc lại một trang": func(i uint64) ids.EventID {
			return ids.ConnectorEventID(install, "aws-trail", fmt.Sprintf("evt-%d", i), []byte(lines[i]))
		},
		"syslog producer thử lại":  func(i uint64) ids.EventID { return ids.SyslogEventID(install, "web-01", "c-1", i) },
		"parser tách lại một dòng": func(i uint64) ids.EventID { return ids.SplitEventID(parent, i) },
		"ghi lại dòng kiểm toán": func(i uint64) ids.EventID {
			return ids.AuditEventID(install, i, sha256.Sum256([]byte(lines[i])))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			seen := map[ids.EventID]bool{}
			for range 3 {
				for i := range uint64(len(lines)) {
					seen[id(i)] = true
				}
			}
			if len(seen) != len(lines) {
				t.Errorf("3 lần gửi %d bản ghi ra %d mã khác nhau, muốn %d", len(lines), len(seen), len(lines))
			}
		})
	}
}

// TestEntityOrder_SameKey_INV05: đảo hai trường thực thể trong tệp luật không đổi được khoá, nên
// tính lại cửa sổ cũ vẫn cập nhật đúng cảnh báo cũ. Slice của người gọi giữ nguyên thứ tự.
func TestEntityOrder_SameKey_INV05(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	ip := ids.EntityField{Name: "src_endpoint.ip", Value: "203.0.113.9"}
	user := ids.EntityField{Name: "user.name", Value: "root"}
	for name, key := range map[string]func([]ids.EntityField) string{
		"tín hiệu": func(e []ids.EntityField) string {
			return ids.ScheduledSignalID(install, "r", e, start).String()
		},
		"cảnh báo": func(e []ids.EntityField) string { return ids.NewAlertID(install, "r", e, start).String() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			declared := []ids.EntityField{user, ip}
			want := key([]ids.EntityField{ip, user})
			if got := key(declared); got != want {
				t.Errorf("đảo thứ tự: %s, muốn %s", got, want)
			}
			if !slices.Equal(declared, []ids.EntityField{user, ip}) {
				t.Errorf("slice của người gọi bị đổi thành %v", declared)
			}
			// Giá trị đổi chỗ giữa hai trường là thực thể khác, không phải đổi thứ tự khai.
			swapped := []ids.EntityField{{Name: ip.Name, Value: user.Value}, {Name: user.Name, Value: ip.Value}}
			if got := key(swapped); got == want {
				t.Errorf("đổi giá trị giữa hai trường vẫn ra %s", got)
			}
		})
	}
}

// TestWindowStart_SameInstant_INV05: cùng một thời điểm ở múi giờ khác ra cùng khoá, để máy chạy ở
// đâu cũng không đổi định danh; mili giây khác nhau thì khoá khác.
func TestWindowStart_SameInstant_INV05(t *testing.T) {
	t.Parallel()
	utc := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	entity := []ids.EntityField{{Name: "user.name", Value: "root"}}
	want := ids.NewAlertID(install, "r", entity, utc)
	if got := ids.NewAlertID(install, "r", entity, utc.In(time.FixedZone("ICT", 7*3600))); got != want {
		t.Errorf("múi giờ khác ra %s, muốn %s", got, want)
	}
	if got := ids.NewAlertID(install, "r", entity, utc.Add(time.Millisecond)); got == want {
		t.Errorf("lệch 1 ms vẫn ra %s", got)
	}
}

// BenchmarkSyslogEventID đo đường nóng của ingest syslog: một mã cho mỗi dòng log.
func BenchmarkSyslogEventID(b *testing.B) {
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		_ = ids.SyslogEventID(install, "web-01", "019ae0c4-7b1e-7c55-9f3e-5d1a2b3c4d5e", uint64(i))
	}
}

// BenchmarkHTTPEventID đo đường nóng của ingest HTTP với dòng log 1 KiB, gồm cả băm nội dung.
func BenchmarkHTTPEventID(b *testing.B) {
	b.ReportAllocs()
	line := bytes.Repeat([]byte("a"), 1<<10)
	for i := 0; b.Loop(); i++ {
		_ = ids.HTTPEventID(install, "web-01", "019ae0c4-7b1e-7c55-9f3e-5d1a2b3c4d5e", uint64(i), line)
	}
}
