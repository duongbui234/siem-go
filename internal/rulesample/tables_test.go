package rulesample_test

import (
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/query"
	"github.com/duongbui234/siem-go/internal/rulesample"
)

// TestReadTable_ADR0060: bảng của mẫu được đọc đúng như "siemctl lookup load". Bảng đi kèm không cần khai loại và không
// được khai khác; bảng của người dùng phải khai; loại quyết cách khoá khớp.
func TestReadTable_ADR0060(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, table, kind, csv string
		want                   string        // đoạn phải có trong lỗi; rỗng là đọc được
		form                   query.KeyForm // dạng khoá khi đọc được
		hit                    string        // giá trị phải khớp khi đọc được
	}{
		{name: "bảng đi kèm", table: "ip_xau", csv: "dia_chi,nguon\n45.9.1.0/24,x\n", form: query.KeyIP, hit: "45.9.1.7"},
		{name: "bảng đi kèm khai đúng loại", table: "ip_xau", kind: "ip", csv: "dia_chi\n45.9.1.2\n", form: query.KeyIP, hit: "45.9.1.2"},
		{name: "bảng đi kèm khai sai loại", table: "ip_xau", kind: "text", csv: "dia_chi\n45.9.1.2\n", want: `holds ip keys, not "text"`},
		{name: "bảng đi kèm sai cột khoá", table: "ip_xau", csv: "ip\n45.9.1.2\n", want: `is named "dia_chi"`},
		{name: "bảng của người dùng", table: "may_xau", kind: "domain", csv: "ten_may\nDB-01.Example\n", form: query.KeyDomain, hit: "db-01.example."},
		{name: "thiếu loại", table: "may_xau", csv: "ten_may\ndb-01\n", want: "does not ship with siem-go, so write {kind:"},
		{name: "loại lạ", table: "may_xau", kind: "so", csv: "a\n1\n", want: `unknown kind "so"`},
		{name: "CSV sai", table: "ip_xau", csv: "dia_chi\nkhong-phai-dia-chi\n", want: "its CSV: line 2, column dia_chi"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			table, err := rulesample.ReadTable(tt.table, tt.kind, tt.csv)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("ReadTable = %v, muốn lỗi có %q", err, tt.want)
				}
				return
			}
			if err != nil {
				t.Fatalf("ReadTable: %v", err)
			}
			if _, ok := table.Find(tt.hit); !ok || table.Form() != tt.form {
				t.Errorf("Find(%q) = %v, Form = %d, muốn khớp và %d", tt.hit, ok, table.Form(), tt.form)
			}
		})
	}
}

// TestCheck_BindColumns_ADR0060: câu gọi một cột mà CSV của mẫu không có là lỗi của test_tables, không phải mẫu trượt.
func TestCheck_BindColumns_ADR0060(t *testing.T) {
	t.Parallel()
	const rule = `id: thu
version: 1
name: Thử
severity: low
mode: record
kind: realtime
entity: [src_endpoint.ip]
query: src_endpoint.ip=* | lookup ip_xau src_endpoint.ip as xau | where xau.nguon=*
test_tables:
  ip_xau: "dia_chi,ghi_chu\n45.9.1.2,x\n"
tests:
  - match: {src_endpoint.ip: 45.9.1.2}
  - no_match: {src_endpoint.ip: 10.0.0.1}
`
	_, err := detect.Check(rulesample.Runner())("x.yaml", []byte(rule))
	if err == nil || !strings.Contains(err.Error(), "x.yaml:9: test_tables:") || !strings.Contains(err.Error(), "nguon") {
		t.Errorf("Check = %v, muốn lỗi ở test_tables nêu cột nguon", err)
	}
}
