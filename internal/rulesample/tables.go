package rulesample

import (
	"errors"
	"fmt"
	"strings"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này dựng bảng tra cho mẫu của luật tra bảng (khoá test_tables, ADR-0060), và giữ phép đổi một bản bảng thành
// query.LookupTable mà app cũng dùng: một chỗ duy nhất, nên mẫu và sự kiện thật tra theo cùng một cách.

// Runner trả bộ chạy mẫu của sản phẩm cho detect: Run cho dòng thô, ReadTable cho bảng của test_tables.
func Runner() detect.Runner { return detect.Runner{Raw: Run, Table: ReadTable} }

// ReadTable thực hiện detect.ReadTable: đọc csv của bảng name đúng như "siemctl lookup load". Bảng đi kèm siem-go có loại
// khoá và tên cột khoá cố định (content/lookups), nên kind để rỗng được, và khai khác là lỗi; bảng khác phải khai kind.
// Lỗi nêu số dòng trong CSV và không chép nội dung. Không I/O ngoài tệp đã nhúng, gọi đồng thời được.
func ReadTable(name, kind, csv string) (query.LookupTable, error) {
	shipped, err := lookup.Shipped(content.Lookups)
	if err != nil {
		return nil, err
	}
	key := ""
	for _, d := range shipped {
		if d.Name != name {
			continue
		}
		if kind != "" && kind != string(d.Kind) {
			return nil, fmt.Errorf("the table ships with siem-go and holds %s keys, not %q", d.Kind, kind)
		}
		kind, key = string(d.Kind), d.Key
	}
	if kind == "" {
		return nil, errors.New("this table does not ship with siem-go, so write {kind: ip|domain|hash|text, csv: …}")
	}
	k, err := lookup.ParseKind(kind)
	if err != nil {
		return nil, err
	}
	table, err := lookup.ReadCSV(strings.NewReader(csv), name, k)
	if err != nil {
		return nil, fmt.Errorf("its CSV: %w", err)
	}
	if key != "" && table.Columns()[0] != key {
		return nil, fmt.Errorf("the key column of this table is named %q", key)
	}
	return BoundTable(lookup.Versioned{Table: table, Number: 1}), nil
}

// BoundTable cài query.LookupTable trên một bản của một bảng. query không import lookup, nên phép đổi nằm ở gói biết cả
// hai. Bản không đổi sau khi dựng, nên kết quả dùng đồng thời được.
func BoundTable(v lookup.Versioned) query.LookupTable { return boundTable{v} }

// boundTable là hiện thực của BoundTable.
type boundTable struct{ v lookup.Versioned }

// Version thực hiện query.LookupTable.
func (t boundTable) Version() int64 { return t.v.Number }

// Columns thực hiện query.LookupTable.
func (t boundTable) Columns() []string { return t.v.Columns() }

// Len thực hiện query.LookupTable.
func (t boundTable) Len() int { return t.v.Len() }

// Row thực hiện query.LookupTable.
func (t boundTable) Row(i int) []string { return t.v.Row(i) }

// Dictionary thực hiện query.LookupTable.
func (t boundTable) Dictionary() string { return t.v.DictionaryName() }

// Form thực hiện query.LookupTable: loại khoá của bảng quyết giá trị của sự kiện được đưa về dạng nào.
func (t boundTable) Form() query.KeyForm {
	switch t.v.Kind() {
	case lookup.KindIP:
		return query.KeyIP
	case lookup.KindDomain:
		return query.KeyDomain
	case lookup.KindHash, lookup.KindText:
		return query.KeyFold
	}
	return 0 // loại lạ: không đẩy xuống kho
}

// Find thực hiện query.LookupTable: lookup trả số dòng, câu cần các ô.
func (t boundTable) Find(value string) ([]string, bool) {
	i, ok := t.v.Find(value)
	if !ok {
		return nil, false
	}
	return t.v.Row(i), true
}
