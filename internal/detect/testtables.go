package detect

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/duongbui234/siem-go/internal/query"
)

// Tệp này là khoá test_tables của tệp luật (ADR-0060; LLD 11c mục 3.7): nội dung các bảng tra mà mẫu của một luật tra
// bảng chạy trên đó. Nội dung này chỉ sống trong lúc chạy mẫu, không bao giờ nạp vào bảng thật.
//
// Mỗi mục là tên một bảng câu tra, viết một trong hai cách: chuỗi CSV (bảng đi kèm siem-go, loại khoá đã biết), hay
// {kind, csv} (bảng của người dùng, phải nói loại khoá). CSV đúng dạng "siemctl lookup load".

// testTablesKey là tên khoá trong tệp.
const testTablesKey = "test_tables"

// ReadTable dựng một bảng tra từ CSV viết trong khoá test_tables. name là tên bảng câu tra, kind là loại khoá tệp khai
// kèm, rỗng khi không khai (bảng đi kèm biết loại của nó). detect khai kiểu này thay vì tự đọc vì nó không được import
// lookup (depguard); siemctl và app đưa rulesample.ReadTable vào. Lỗi không chép nội dung bảng.
type ReadTable func(name, kind, csv string) (query.LookupTable, error)

// testTable là một mục đúng dạng của khoá test_tables.
type testTable struct {
	name, kind, csv string
	line            int // dòng của tên bảng trong tệp
}

// testTables đọc node, giá trị của khoá test_tables nằm ở dòng line, và kiểm nó với câu của luật r: mỗi bảng câu tra có
// đúng một mục, và không mục nào thừa (tên gõ sai thì bảng thật sự được tra sẽ trống). r.Plan nil (câu sai, đã báo ở
// khoá query) thì chỉ kiểm dạng từng mục. Trả các mục đúng dạng, và mọi chỗ sai; File của chỗ sai để người gọi điền.
func testTables(node *yaml.Node, line int, r Rule) (tables []testTable, problems []*FieldError) {
	// fail ghi một chỗ sai ở dòng at.
	fail := func(at int, format string, args ...any) {
		problems = append(problems, &FieldError{Line: at, Key: testTablesKey, Err: fmt.Errorf(format, args...)})
	}
	var reads []string
	if r.Plan != nil {
		if reads = r.Plan.TableNames(); len(reads) == 0 {
			fail(line, `the query reads no lookup table: remove the key`)
			return nil, problems
		}
	}
	if node.Kind != yaml.MappingNode {
		fail(line, "must be a mapping of table names to CSV text")
		return nil, problems
	}
	var named []string
	for i := 0; i+1 < len(node.Content); i += 2 {
		k, v := node.Content[i], node.Content[i+1]
		name := k.Value
		switch {
		case slices.Contains(named, name):
			fail(k.Line, "%s: given twice", name)
		case r.Plan != nil && !slices.Contains(reads, name):
			fail(k.Line, "%s: the query does not look up this table (it reads %s)", name, strings.Join(reads, ", "))
		default:
			t, err := testTableOf(v)
			if err != nil {
				fail(k.Line, "%s: %v", name, err)
			} else {
				t.name, t.line = name, k.Line
				tables = append(tables, t)
			}
		}
		named = append(named, name)
	}
	for _, name := range reads {
		if !slices.Contains(named, name) {
			fail(line, "no CSV for lookup table %q, which the query reads", name)
		}
	}
	return tables, problems
}

// testTableOf đọc giá trị của một mục: chuỗi CSV, hay {kind, csv}.
func testTableOf(v *yaml.Node) (testTable, error) {
	shape := errors.New("must be CSV text, or {kind: ip|domain|hash|text, csv: CSV text}")
	if v.Kind == yaml.ScalarNode {
		if v.ShortTag() != "!!str" || v.Value == "" {
			return testTable{}, shape
		}
		return testTable{csv: v.Value}, nil
	}
	if v.Kind != yaml.MappingNode {
		return testTable{}, shape
	}
	var t testTable
	for i := 0; i+1 < len(v.Content); i += 2 {
		key, value := v.Content[i].Value, v.Content[i+1]
		var into *string
		switch key {
		case "kind":
			into = &t.kind
		case "csv":
			into = &t.csv
		}
		if into == nil || *into != "" || value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" || value.Value == "" {
			return testTable{}, shape
		}
		*into = value.Value
	}
	if t.csv == "" {
		return testTable{}, shape
	}
	return t, nil
}

// bindTestTables dựng các bảng của tables bằng read rồi gắn câu của r vào chúng, để mẫu chạy được. line là dòng của
// khoá test_tables, chỗ báo lỗi khi việc gắn hỏng (câu gọi một cột mà CSV không có). Trả bản sao của r mang câu đã gắn,
// hay mọi chỗ sai. read nil thì không bảng nào đọc được: một mẫu không chạy được không được tính là đạt.
func bindTestTables(r Rule, tables []testTable, line int, read ReadTable) (Rule, []*FieldError) {
	if read == nil {
		read = func(string, string, string) (query.LookupTable, error) {
			return nil, errors.New("cannot read a test table here: no table reader")
		}
	}
	var problems []*FieldError
	built := sampleTables{}
	for _, t := range tables {
		table, err := read(t.name, t.kind, t.csv)
		if err != nil {
			problems = append(problems, &FieldError{Line: t.line, Key: testTablesKey, Err: fmt.Errorf("%s: %w", t.name, err)})
			continue
		}
		built[t.name] = table
	}
	if len(problems) > 0 {
		return Rule{}, problems
	}
	plan, err := r.Plan.Bind(built)
	if err != nil {
		return Rule{}, []*FieldError{{Line: line, Key: testTablesKey, Err: err}}
	}
	r.Plan = plan
	return r, nil
}

// sampleTables cài query.Tables trên các bảng dựng từ một tệp luật.
type sampleTables map[string]query.LookupTable

// Table thực hiện query.Tables.
func (m sampleTables) Table(name string) (query.LookupTable, bool) {
	t, ok := m[name]
	return t, ok
}
