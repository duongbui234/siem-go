package app

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/query"
)

// storedTable dựng dòng của bản chụp cho một bảng tên miền từ CSV, như lookup.Store.Image đọc ra.
func storedTable(t *testing.T, name string, version int64, csv string) lookup.Stored {
	t.Helper()
	table, err := lookup.ReadCSV(strings.NewReader(csv), name, lookup.KindDomain)
	if err != nil {
		t.Fatal(err)
	}
	body, err := table.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sum := table.Sum()
	return lookup.Stored{Name: name, Kind: lookup.KindDomain, Version: version, Columns: table.Columns(), Sum: sum[:], Body: body}
}

// TestTableName_MatchesLookup: query không import lookup nên tự khai dạng tên bảng; hai nơi phải nhận đúng cùng một tập,
// nếu không thì có bảng nạp được mà câu không viết ra được, hay ngược lại.
func TestTableName_MatchesLookup(t *testing.T) {
	t.Parallel()
	for _, name := range []string{
		"a", "ip_xau", "t2", strings.Repeat("a", 63), strings.Repeat("a", 64), "", "2t", "_a", "A", "ip-xau", "ip.xau",
		"bảng", "a b", "a\n",
	} {
		if got, want := query.ValidTableName(name), lookup.ValidName(name); got != want {
			t.Errorf("tên %q: query nhận = %v, lookup nhận = %v", name, got, want)
		}
	}
}

// TestBindRules: luật tra bảng được gắn với bản trong bản chụp; bảng vắng thì chỉ luật đó bị bỏ, có một dòng log mang mã
// luật; identity đổi khi nội dung bảng đổi dù số bản giữ nguyên (khôi phục PostgreSQL), và bảng không đổi được dùng lại.
func TestBindRules(t *testing.T) {
	t.Parallel()
	rule := func(id, q string) match.Rule {
		plan, err := query.Compile(q)
		if err != nil {
			t.Fatal(err)
		}
		return match.Rule{ID: id, Version: 1, Plan: plan}
	}
	rules := func() []match.Rule {
		return []match.Rule{
			rule("thuong", "class_uid=1003"),
			rule("tra", "class_uid=1003 | lookup may device.hostname as m | where m.ghi_chu=*"),
			rule("thieu", "class_uid=1003 | lookup khong_co device.hostname as m"),
		}
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	image := &lookup.Image{Tables: []lookup.Stored{storedTable(t, "may", 3, "may,ghi_chu\ndc-01,x\n")}}

	out, tables, identity := bindRules(rules(), image, nil, "goc\n", log)
	ids := make([]string, len(out))
	for i, r := range out {
		ids[i] = r.ID
	}
	if !slices.Equal(ids, []string{"thuong", "tra"}) {
		t.Fatalf("luật khớp được = %v", ids)
	}
	if uses := out[1].Plan.TableUses(); !slices.Equal(uses, []query.TableUse{{Table: "may", Version: 3}}) {
		t.Errorf("bảng của luật = %v", uses)
	}
	if !strings.Contains(logs.String(), "rule_id=thieu") || strings.Contains(logs.String(), "khong_co") {
		t.Errorf("log phải nêu mã luật và không chép chữ của câu: %s", logs.String())
	}

	_, again, same := bindRules(rules(), image, tables, "goc\n", log)
	if same != identity || again["may"].Table != tables["may"].Table {
		t.Errorf("bản chụp đọc lại mà không đổi gì: identity đổi = %v, bảng dựng lại = %v", same != identity, again["may"].Table != tables["may"].Table)
	}

	restored := &lookup.Image{Tables: []lookup.Stored{storedTable(t, "may", 3, "may,ghi_chu\ndc-02,x\n")}}
	_, fresh, other := bindRules(rules(), restored, again, "goc\n", log)
	if other == identity || fresh["may"].Table == tables["may"].Table {
		t.Errorf("cùng số bản, nội dung khác: identity đổi = %v, bảng dựng lại = %v", other != identity, fresh["may"].Table != tables["may"].Table)
	}

	// Không luật nào tra bảng thì không giữ bảng nào trong bộ nhớ.
	_, none, plain := bindRules([]match.Rule{rule("thuong", "class_uid=1003")}, image, tables, "goc\n", log)
	if none != nil || plain != "goc\n" {
		t.Errorf("không luật nào tra bảng: bảng = %v, identity = %q", none, plain)
	}
}

// TestLookupUses: số bản đi từ tín hiệu tới sự kiện finding; mục sai dạng bị bỏ riêng nó, không quá bốn mục.
func TestLookupUses(t *testing.T) {
	t.Parallel()
	use := func(table string, version uint64) *alertv1.LookupUse {
		return &alertv1.LookupUse{Table: table, Version: version}
	}
	got := decodeLookups([]*alertv1.LookupUse{use("ip_xau", 8), use("Sai Tên", 1), use("qua_lon", 1<<63), use("may", 0), use("thua", 1)})
	want := []query.TableUse{{Table: "ip_xau", Version: 8}, {Table: "may", Version: 0}}
	if !slices.Equal(got, want) {
		t.Errorf("decodeLookups = %v, muốn %v", got, want)
	}
	if text := tableUses(got); text != "ip_xau@8,may@0" {
		t.Errorf("tableUses = %q", text)
	}
	if text := tableUses(nil); text != "" {
		t.Errorf("tableUses(nil) = %q, muốn rỗng", text)
	}
}
