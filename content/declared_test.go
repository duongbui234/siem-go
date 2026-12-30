package content_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/gate"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// headerKeys là ba khoá unmapped mà header syslog ghi vào Base Event. Chúng không phải trường của bộ đọc nên ca không
// khai chúng.
var headerKeys = []string{"app_name", "proc_id", "msg_id"}

// TestContent_DeclaredFields: mỗi khoá unmapped mà một mẫu sinh ra đã được ca của nó khai (set hay keeps), và mỗi khoá
// đã khai có trong ít nhất một mẫu của ca đó. Kho luật và bộ dịch Sigma tin Program.Schema(), nên khai thiếu là luật bị
// từ chối oan, khai thừa là luật được nhận mà không bao giờ kêu (LLD 13 mục 3.1).
func TestContent_DeclaredFields(t *testing.T) {
	t.Parallel()
	files, err := content.Parsers.ReadDir("parsers")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		id := strings.TrimSuffix(file.Name(), ".yaml")
		t.Run(id, func(t *testing.T) {
			t.Parallel()
			checkDeclared(t, id)
		})
	}
}

// checkDeclared chạy mọi mẫu của parser id và so khoá unmapped của từng sự kiện với Schema của ca mà dòng đó rơi vào.
// Parser gộp bằng include (windows) không có mẫu cho mọi ca của phần được gộp, nên chỉ xét chiều "sinh ra thì đã khai".
func checkDeclared(t *testing.T, id string) {
	src, err := content.Parsers.ReadFile("parsers/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	program, err := decl.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := content.Parsers.ReadFile("parsers/samples/" + id + ".ndjson")
	if err != nil {
		t.Fatal(err)
	}
	samples, err := gate.ParseSamples(raw)
	if err != nil {
		t.Fatal(err)
	}

	declared := map[string]map[string]bool{} // tên ca → khoá unmapped đã khai
	for _, c := range program.Schema() {
		set := map[string]bool{}
		for _, field := range c.Fields {
			if key, ok := strings.CutPrefix(field, "unmapped."); ok {
				set[key] = true
			}
		}
		declared[c.Case] = set
	}
	seen := map[string]map[string]bool{} // tên ca → khoá mà mẫu sinh ra
	missing := map[string]map[string]bool{}
	for _, s := range samples {
		var hit string
		payload, _ := program.Mask([]byte(s.Line))
		ev, err := program.Trace(t.Context(), parsers.Input{Payload: payload, Location: time.UTC, ReceivedAt: s.ReceivedAt},
			func(branch string) {
				if name, ok := strings.CutPrefix(branch, "case "); ok && !strings.Contains(name, ": ") {
					hit = strings.Trim(name, `"`)
				}
			})
		if err != nil {
			continue // dòng bị bỏ; dòng hỏng thì cổng 3 đã đỏ
		}
		if seen[hit] == nil {
			seen[hit], missing[hit] = map[string]bool{}, map[string]bool{}
		}
		for key := range ev.Unmapped {
			seen[hit][key] = true
			if !declared[hit][key] && !slices.Contains(headerKeys, key) {
				missing[hit][key] = true
			}
		}
	}
	var problems []string
	for name, keys := range missing {
		if len(keys) > 0 {
			problems = append(problems, fmt.Sprintf("ca %s chưa khai: [%s]", name, strings.Join(slices.Sorted(maps.Keys(keys)), ", ")))
		}
	}
	if id != "windows" {
		for name, keys := range declared {
			var unseen []string
			for key := range keys {
				if !seen[name][key] {
					unseen = append(unseen, key)
				}
			}
			if len(unseen) > 0 {
				slices.Sort(unseen)
				problems = append(problems, fmt.Sprintf("ca %s khai mà không mẫu nào có: [%s]", name, strings.Join(unseen, ", ")))
			}
		}
	}
	slices.Sort(problems)
	for _, p := range problems {
		t.Error(p)
	}
}
