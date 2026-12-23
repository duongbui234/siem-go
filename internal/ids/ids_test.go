package ids_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"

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
	Parent   string  `json:"parent"` // mã sự kiện cha, hex
	Number   uint64  `json:"number"` // số bản ghi, số dòng, số phần tử hay số kiểm toán
	Want     string  `json:"want"`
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
		return ids.AuditEventID(g.InstallID, c.Number).String()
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
	for _, f := range []string{"SyslogEventID", "HTTPEventID", "ConnectorEventID", "SplitEventID", "AuditEventID"} {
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
		"ghi lại dòng kiểm toán":   func(i uint64) ids.EventID { return ids.AuditEventID(install, i) },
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
