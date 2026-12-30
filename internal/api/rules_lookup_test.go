package api_test

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
)

// oneRowTable đứng thay rulesample.ReadTable và bảng nó dựng: một bảng hai cột (ip, nguon) có đúng một địa chỉ, lấy từ
// dòng dữ liệu đầu của CSV.
type oneRowTable struct{ key, source string }

// readOneRow là detect.ReadTable của bài thử.
func readOneRow(_, _, csv string) (query.LookupTable, error) {
	_, rest, _ := strings.Cut(csv, "\n")
	key, source, ok := strings.Cut(strings.TrimSpace(rest), ",")
	if !ok {
		return nil, errors.New("cannot read the CSV")
	}
	return oneRowTable{key, source}, nil
}

// Version thực hiện query.LookupTable.
func (oneRowTable) Version() int64 { return 1 }

// Columns thực hiện query.LookupTable.
func (oneRowTable) Columns() []string { return []string{"ip", "nguon"} }

// Len thực hiện query.LookupTable.
func (oneRowTable) Len() int { return 1 }

// Row thực hiện query.LookupTable.
func (t oneRowTable) Row(int) []string { return []string{t.key, t.source} }

// Form thực hiện query.LookupTable.
func (oneRowTable) Form() query.KeyForm { return query.KeyIP }

// Dictionary thực hiện query.LookupTable: bảng giả không có trong kho.
func (oneRowTable) Dictionary() string { return "" }

// Find thực hiện query.LookupTable.
func (t oneRowTable) Find(value string) ([]string, bool) {
	return []string{t.key, t.source}, value == t.key
}

// TestRules_TableSamples_ADR0060: lưu một luật tra bảng chạy mẫu của nó trên bảng ở test_tables. Mẫu đúng thì luật tới
// kho; mẫu trượt, hay tiến trình không có bộ đọc bảng, thì 400 nêu dòng và không gì được ghi. detect.Parse chỉ kiểm dạng
// của những mẫu này, nên không có bước lưu thì một bộ lọc sai lọt qua.
func TestRules_TableSamples_ADR0060(t *testing.T) {
	t.Parallel()
	// rule là một nháp tức thời tra bảng; địa chỉ của mẫu match là sample.
	rule := func(sample string) string {
		return "id: moi\nversion: 1\nname: Luật mới\nseverity: low\nmode: draft\nkind: realtime\nentity: [src_endpoint.ip]\n" +
			"query: 'class_uid=3002 | lookup xau src_endpoint.ip as x | where x.nguon=*'\n" +
			"test_tables:\n  xau: \"ip,nguon\\n45.9.1.2,thu\"\n" +
			"tests:\n  - match: {class_uid: 3002, src_endpoint.ip: " + sample + "}\n"
	}
	for _, tt := range []struct {
		name, body string
		read       detect.ReadTable
		want       string // đoạn phải có trong lời từ chối; rỗng là được lưu
	}{
		{name: "mẫu đúng", body: rule("45.9.1.2"), read: readOneRow},
		{name: "mẫu trượt", body: rule("10.0.0.1"), read: readOneRow, want: "the filter does not match this event"},
		{name: "không có bộ đọc bảng", body: rule("45.9.1.2"), want: "no table reader"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeRules{}
			h := newHandler(t, &fakeStore{}, func(c *api.HandlerConfig) {
				c.Rules = f
				c.Denials = &fakeDenials{}
				c.Samples = detect.Runner{
					Raw:   func(detect.RawSample) ([]*query.Row, error) { return nil, errors.New("không dùng") },
					Table: tt.read,
				}
				c.Session = func(*http.Request) (auth.Principal, error) { return builtin("qt-1", auth.RoleAdmin), nil }
			})
			w := ruleRequest(t, h, http.MethodPost, "/v1/rules", tt.body)
			created := slices.ContainsFunc(f.calls, func(c string) bool { return !strings.HasPrefix(c, "get ") })
			if tt.want == "" {
				if w.Code != http.StatusCreated || !created {
					t.Errorf("mã = %d, lời gọi = %v, muốn 201 và luật tới kho: %s", w.Code, f.calls, w.Body)
				}
				return
			}
			wantProblem(t, w, http.StatusBadRequest, "invalid-rule")
			if !strings.Contains(w.Body.String(), tt.want) || created {
				t.Errorf("lời gọi = %v, muốn thân có %q và không gì được ghi: %s", f.calls, tt.want, w.Body)
			}
		})
	}
}
