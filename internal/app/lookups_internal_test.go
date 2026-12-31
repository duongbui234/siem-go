package app

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"

	alertv1 "github.com/duongbui234/siem-go/gen/siem/alert/v1"
	"github.com/duongbui234/siem-go/internal/detect"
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

// TestReservedName_MatchesSeenPrefix: tên câu dành cho lịch sử lần đầu thấy đúng là tên lookup không cho đặt. Lệch nhau
// thì người dùng nạp được một bảng mà không câu nào đọc tới.
func TestReservedName_MatchesSeenPrefix(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		query.SeenPrefix + "domain": true, query.SeenPrefix + "bang_cua_toi": true, "first_seen": false, "ip_xau": false,
	} {
		if got := lookup.ReservedName(name); got != want {
			t.Errorf("ReservedName(%q) = %v, muốn %v", name, got, want)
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

// TestFeedHits_Decode_T82: dòng danh sách tải đi cùng tín hiệu được kiểm trước khi vào sự kiện: tên bảng hay khoá sai thì
// bỏ riêng mục đó, chữ lạ ở nguồn hay ngày thì bỏ riêng ô đó, không quá bốn mục; sự kiện ghi chúng thành một chuỗi.
func TestFeedHits_Decode_T82(t *testing.T) {
	t.Parallel()
	hit := func(table, key, sources, added string) *alertv1.FeedHit {
		return &alertv1.FeedHit{Table: table, Key: key, Sources: sources, Added: added}
	}
	got := decodeFeedHits([]*alertv1.FeedHit{
		hit("ip_xau", "45.9.1.0/24", "spamhaus_drop,spamhaus_dropv6", "2026-12-30"),
		hit("Sai Tên", "45.9.1.1", "a", "2026-12-30"),
		hit("ip_xau", "không phải địa chỉ", "a", "2026-12-30"),
		hit("ip_xau", "2001:db9::1", "<script>", "hôm qua"),
		hit("ip_xau", "45.9.9.9", "a", "2026-12-30"), // mục thứ năm: quá trần
	})
	want := []detect.FeedHit{
		{Table: "ip_xau", Key: "45.9.1.0/24", Sources: "spamhaus_drop,spamhaus_dropv6", Added: "2026-12-30"},
		{Table: "ip_xau", Key: "2001:db9::1"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("decodeFeedHits = %+v, muốn %+v", got, want)
	}
	text := feedHitText(got[:1])
	if text != "ip_xau 45.9.1.0/24 nguon=spamhaus_drop,spamhaus_dropv6 ngay_them=2026-12-30" {
		t.Errorf("feedHitText = %q", text)
	}
	if feedHitText(nil) != "" {
		t.Errorf("không có dòng nào mà ra chữ")
	}
	// Trần cỡ: địa chỉ IPv6 mang "vùng" dài tuỳ ý vẫn đọc được như địa chỉ, nên riêng phép đọc không chặn được nó.
	long := decodeFeedHits([]*alertv1.FeedHit{
		hit("ip_xau", "fe80::1%"+strings.Repeat("z", maxFeedHitKey), "a", "2026-12-30"),
		hit("ip_xau", "45.9.1.1", strings.Repeat("a", maxFeedHitSources+1), "2026-12-30"),
	})
	if long != nil {
		t.Errorf("ô quá cỡ vẫn được nhận: %d mục", len(long))
	}
}

// TestFeedIssues: mỗi danh sách hỏng thành một sự cố có khoá theo kiểu hỏng, câu nói rõ lý do, và không gấp.
func TestFeedIssues(t *testing.T) {
	t.Parallel()
	got := feedIssues([]lookup.FeedProblem{
		{Name: "spamhaus_drop", Title: "DROP", Rejected: lookup.FeedShrunk},
		{Name: "spamhaus_dropv6", Title: "DROPv6", Failures: 4},
	})
	if len(got) != 2 || got[0].Key != "feed-rejected:spamhaus_drop" || got[1].Key != "feed-failed:spamhaus_dropv6" ||
		got[0].Urgent || got[1].Urgent {
		t.Fatalf("sự cố = %+v", got)
	}
	if !strings.Contains(got[0].Text, "mất quá nửa") || !strings.Contains(got[1].Text, "4 lần liền") {
		t.Errorf("câu sự cố = %q và %q", got[0].Text, got[1].Text)
	}
}
