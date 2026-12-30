package detect_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// badIPs là một bảng tra hai cột (ip, nguon) giữ trong bộ nhớ, cài query.Tables và query.LookupTable với tên "xau".
type badIPs map[string]string

// Table trả chính nó khi hỏi "xau".
func (b badIPs) Table(name string) (query.LookupTable, bool) { return b, name == "xau" }

// Version là số bản cố định của bảng giả.
func (badIPs) Version() int64 { return 2 }

// Columns trả tên cột, cột khoá đứng đầu.
func (badIPs) Columns() []string { return []string{"ip", "nguon"} }

// Len trả số dòng.
func (b badIPs) Len() int { return len(b) }

// Row không dùng trong các bài này: chỉ "inputlookup" đọc theo dòng.
func (badIPs) Row(int) []string { return nil }

// Form: khoá là địa chỉ.
func (badIPs) Form() query.KeyForm { return query.KeyIP }

// Dictionary rỗng: bảng giả không có trong kho.
func (badIPs) Dictionary() string { return "" }

// Find tra một địa chỉ.
func (b badIPs) Find(value string) ([]string, bool) {
	source, ok := b[value]
	return []string{value, source}, ok
}

// lookupRule là luật tức thời tra bảng "xau".
const lookupRule = `id: do-mat-khau
version: 1
name: Đăng nhập hỏng từ IP xấu
severity: high
mode: record
kind: realtime
entity: [src_endpoint.ip]
query: class_uid=3002 status_id=2 | lookup xau src_endpoint.ip as x | where x.nguon=*
`

// TestRuleFile_Lookup: luật tức thời dùng được "lookup" và không bị đòi mẫu; mẫu thì bị từ chối vì chưa khai được nội
// dung bảng; luật theo lịch chưa dùng được "lookup", và không luật nào đọc bằng "inputlookup".
func TestRuleFile_Lookup(t *testing.T) {
	t.Parallel()
	r, err := detect.Check(nil)("x.yaml", []byte(lookupRule))
	if err != nil {
		t.Fatalf("Check luật có lookup: %v", err)
	}
	if names := r.Plan.TableNames(); !cmp.Equal(names, []string{"xau"}) {
		t.Errorf("bảng của luật = %v", names)
	}
	rejects(t, lookupRule+"tests:\n  - match: {class_uid: 3002, status_id: 2}\n",
		`x.yaml:10: tests: sample events cannot check a rule that uses "lookup" yet`)
	rejects(t, strings.Replace(lookupRule, "kind: realtime", "every: 1m\nwindow: 5m", 1),
		`other commands are not available in rules yet`)
	for _, q := range []string{"'| inputlookup xau'", "'| inputlookup xau | where nguon=*'"} {
		source := strings.Replace(lookupRule, "query: class_uid=3002 status_id=2 | lookup xau src_endpoint.ip as x | where x.nguon=*", "query: "+q, 1)
		for _, text := range []string{source, strings.Replace(source, "kind: realtime", "every: 1m\nwindow: 5m", 1)} {
			if _, err := detect.Parse("x.yaml", []byte(text)); err == nil || !strings.Contains(err.Error(), "reads a lookup table") {
				t.Errorf("luật %q = %v, muốn bị từ chối", q, err)
			}
		}
	}
}

// TestBacktest_Lookup: lần thử của luật tra bảng gắn bảng trước khi đọc kho, nên chỉ đếm sự kiện có địa chỉ trong bảng.
// Không có nơi đọc bảng, hay bảng không có, thì lần thử là lỗi chứ không phải một bảng toàn số 0.
func TestBacktest_Lookup(t *testing.T) {
	t.Parallel()
	b := backtester(&fakeEvents{events: threeDays()})
	b.Tables = func(context.Context, []string) (query.Tables, error) { return badIPs{"10.0.0.2": "thu"}, nil }
	got, err := b.Run(t.Context(), job(t, lookupRule), past(), query.AllSources(), hanoi)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := [][]string{{"2026-12-23", "0", "0", "0", "0"}, {"2026-12-24", "0", "0", "0", "0"}, {"2026-12-25", "2", "1", "0", "1"}}
	if diff := cmp.Diff(want, got.Rows); diff != "" {
		t.Errorf("bảng kết quả (-muốn +được):\n%s", diff)
	}

	missing := strings.Replace(lookupRule, "lookup xau", "lookup khac", 1)
	var syntax *query.SyntaxError
	if _, err := b.Run(t.Context(), job(t, missing), past(), query.AllSources(), hanoi); !errors.As(err, &syntax) {
		t.Errorf("bảng không có: %v, muốn *query.SyntaxError", err)
	}
	b.Tables = nil
	if _, err := b.Run(t.Context(), job(t, lookupRule), past(), query.AllSources(), hanoi); err == nil {
		t.Error("không có nơi đọc bảng mà vẫn chạy được")
	}
}
