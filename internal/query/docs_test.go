package query_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// section trả đoạn của tài liệu từ tiêu đề from tới tiêu đề to.
func section(t *testing.T, doc, from, to string) string {
	t.Helper()
	i := strings.Index(doc, "\n### "+from)
	j := strings.Index(doc, "\n### "+to)
	if i < 0 || j <= i {
		t.Fatalf("LLD 08 không còn mục %s và %s", from, to)
	}
	return doc[i:j]
}

// Bảng hàm ở LLD 08 mục 3.6 và bảng hàm trong mã là một: thêm hàm mà quên tài liệu, hay ghi hàm chưa có, đều đỏ.
// Lệnh thì mọi lệnh đang chạy phải có trong tài liệu; tài liệu còn kể các lệnh của ticket sau.
func TestQueryDocs_MatchCode(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../docs/thiet-ke/08-tim-kiem.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)

	// Tên hàm là mọi đoạn `…` ở cột đầu của bảng, lấy phần trước "(".
	code := regexp.MustCompile("`([a-z][a-z0-9_]*)(\\([^`]*)?`")
	var documented []string
	for line := range strings.Lines(section(t, doc, "3.6", "3.7")) {
		cells := strings.Split(line, "|")
		if len(cells) < 3 || !strings.HasPrefix(line, "| `") {
			continue
		}
		for _, m := range code.FindAllStringSubmatch(cells[1], -1) {
			documented = append(documented, m[1])
		}
	}
	slices.Sort(documented)

	var implemented []string
	for _, f := range query.Functions() {
		implemented = append(implemented, f.Name)
		if !strings.HasPrefix(f.Signature, f.Name+"(") || f.Meaning == "" {
			t.Errorf("hàm %s thiếu cách gọi hay ý nghĩa: %q %q", f.Name, f.Signature, f.Meaning)
		}
	}
	if diff := cmp.Diff(documented, implemented); diff != "" {
		t.Errorf("hàm (-tài liệu +mã):\n%s", diff)
	}

	commands := section(t, doc, "3.6", "3.8")
	for _, c := range query.Commands() {
		if !strings.Contains(commands, "`"+c.Name+" ") && !strings.Contains(commands, "`"+c.Name+"`") {
			t.Errorf("lệnh %s chưa có trong LLD 08 mục 3.6, 3.7", c.Name)
		}
		if !strings.HasPrefix(c.Signature, c.Name+" ") || c.Meaning == "" {
			t.Errorf("lệnh %s thiếu cách viết hay ý nghĩa: %q %q", c.Name, c.Signature, c.Meaning)
		}
	}
}
