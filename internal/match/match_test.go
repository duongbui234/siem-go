package match_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	"github.com/duongbui234/siem-go/internal/match"
	"github.com/duongbui234/siem-go/internal/query"
)

// rule biên dịch câu src thành một luật tức thời mã id; câu hỏng hay không chạy được trên từng dòng thì bài đỏ.
func rule(t testing.TB, id, src string) match.Rule {
	t.Helper()
	p, err := query.Compile(src)
	if err != nil {
		t.Fatalf("Compile(%q): %v", src, err)
	}
	if !p.PerRow() {
		t.Fatalf("%q không chạy được trên từng sự kiện", src)
	}
	return match.Rule{ID: id, Version: 1, Plan: p, Audit: p.Names(query.FieldSourceID, query.AuditSource)}
}

// full trả một sự kiện mà mọi cột đều có giá trị khác 0 và khác rỗng.
func full() *eventv1.NormalizedEvent {
	return &eventv1.NormalizedEvent{
		EventId: []byte("0123456789abcdef"), SourceId: "web01",
		Time:     timestamppb.New(time.Date(2026, 12, 30, 9, 1, 10, 123_456_789, time.UTC)),
		ClassUid: 3002, CategoryUid: 3, ActivityId: 1, TypeUid: 300201, SeverityId: 4, StatusId: 2,
		Parser: "sshd", ParseError: "no time", TimeSuspect: true, Truncated: true, OriginalSize: 9000,
		RawData: []byte("Failed password for root"), UnmappedJson: `{"pid":"42"}`,
		Columns: &eventv1.Columns{
			UserName: "root", SrcIp: v4(45, 9, 1, 2), SrcPort: 51234, DstIp: v4(10, 0, 0, 1), DstPort: 22,
			DeviceHostname: "bastion-01", ProcessName: "sshd", ProcessCmdLine: "/usr/sbin/sshd -D", DnsQuery: "evil.example.com",
			SrcCountry: "VN", SrcCity: "Hanoi", SrcAsn: 7552, SrcAsOrg: "Viettel Group",
			DstCountry: "US", DstCity: "Mountain View", DstAsn: 15169, DstAsOrg: "Google LLC",
			HttpUrl: "/admin", HttpStatus: 404, FileSha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		},
	}
}

// v4 trả địa chỉ IPv4 ở dạng 16 byte như normalizer ghi vào cột.
func v4(a, b, c, d byte) []byte { return []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d} }

// Thêm một trường vào query mà EventRow không điền thì luật trên trường đó không bao giờ khớp lúc tới, trong khi câu
// tìm trên kho vẫn thấy: bài này đỏ ngay (INV-08).
func TestEventRow_EveryField_INV08(t *testing.T) {
	t.Parallel()
	var row query.Row
	match.EventRow(&row, full())
	for _, f := range append(query.Fields(), query.FieldUnmapped) {
		if row.Values[f] == "" {
			t.Errorf("trường %s (%d) bỏ trống dù sự kiện có đủ cột", f, f)
		}
	}
}

// Ô của dòng viết đúng như kho đưa lên: số 0 ở cổng là thiếu, "::" là thiếu, IPv4 bọc IPv6 được gỡ, giờ cắt tới
// mili giây, và dòng dùng lại không giữ gì của sự kiện trước.
func TestEventRow_AsStored_INV08(t *testing.T) {
	t.Parallel()
	var row query.Row
	match.EventRow(&row, full())
	if got := row.Values[query.FieldSrcIP]; got != "45.9.1.2" {
		t.Errorf("src_endpoint.ip = %q, muốn 45.9.1.2", got)
	}
	if want := time.Date(2026, 12, 30, 9, 1, 10, 123_000_000, time.UTC); !row.Time.Equal(want) {
		t.Errorf("Time = %v, muốn %v", row.Time, want)
	}
	match.EventRow(&row, &eventv1.NormalizedEvent{
		EventId: make([]byte, 16), Columns: &eventv1.Columns{SrcIp: make([]byte, 16)},
	})
	for _, f := range []query.Field{
		query.FieldSrcIP, query.FieldDstIP, query.FieldSrcPort, query.FieldDstPort, query.FieldOriginalSize,
		query.FieldUserName, query.FieldRawData, query.FieldSrcCountry, query.FieldSrcASN, query.FieldDstASN,
		query.FieldHTTPURL, query.FieldHTTPStatus,
	} {
		if got := row.Values[f]; got != "" {
			t.Errorf("trường %s = %q, muốn thiếu", f, got)
		}
	}
	for f, want := range map[query.Field]string{query.FieldClassUID: "0", query.FieldTruncated: "0", query.FieldStatusID: "0"} {
		if got := row.Values[f]; got != want {
			t.Errorf("trường %s = %q, muốn %q", f, got, want)
		}
	}
}

// matched trả mã, đã xếp, của những luật trong set khớp sự kiện ev.
func matched(set *match.Set, ev *eventv1.NormalizedEvent) []string {
	var row query.Row
	match.EventRow(&row, ev)
	var ids []string
	for _, r := range set.Match(ev.GetClassUid(), &row, nil) {
		ids = append(ids, r.ID)
	}
	slices.Sort(ids)
	return ids
}

// Set chọn đúng luật theo lớp, không thử một luật hai lần, không bao giờ đọc nguồn findings, và chỉ cho luật gọi tên
// nguồn audit đọc nó.
func TestSet_Match(t *testing.T) {
	t.Parallel()
	set := match.NewSet([]match.Rule{
		rule(t, "any", "user.name=root"),
		rule(t, "ssh", "class_uid=3002 user.name=root"),
		rule(t, "two", "class_uid IN (3002, 3002, 1007) user.name=root"),
		rule(t, "other", "class_uid=4001 user.name=root"),
		rule(t, "never", "class_uid=3002 class_uid=1007"),
		rule(t, "or", "(class_uid=4001 OR user.name=root)"),
		rule(t, "audit", "source_id=audit user.name=root"),
		rule(t, "eval", `* | eval u = upper(user.name) | where u="ROOT"`),
	})
	if set.Len() != 8 {
		t.Errorf("Len() = %d, muốn 8", set.Len())
	}
	event := func(class uint32, source string) *eventv1.NormalizedEvent {
		ev := full()
		ev.ClassUid, ev.SourceId = class, source
		return ev
	}
	for name, tc := range map[string]struct {
		ev   *eventv1.NormalizedEvent
		want []string
	}{
		"lớp có luật riêng":    {event(3002, "web01"), []string{"any", "eval", "or", "ssh", "two"}},
		"lớp của IN":           {event(1007, "web01"), []string{"any", "eval", "or", "two"}},
		"lớp không luật riêng": {event(6001, "web01"), []string{"any", "eval", "or"}},
		"nguồn findings":       {event(3002, query.FindingsSource), nil},
		"nguồn audit":          {event(3002, query.AuditSource), []string{"audit"}},
	} {
		if diff := cmp.Diff(tc.want, matched(set, tc.ev)); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", name, diff)
		}
	}
}

// BenchmarkSet_Match đo đường nóng của matcher: một sự kiện qua 1.000 luật "chứa, đuôi là" không giới hạn lớp.
func BenchmarkSet_Match(b *testing.B) {
	rules := make([]match.Rule, 1000)
	for i := range rules {
		rules[i] = rule(b, fmt.Sprintf("r%d", i),
			fmt.Sprintf(`process.name=*.exe OR process.cmd_line=*%s*`, strings.Repeat("x", 1+i%9)))
	}
	set := match.NewSet(rules)
	ev := full()
	var (
		row query.Row
		out []*match.Rule
	)
	b.ReportAllocs()
	for b.Loop() {
		match.EventRow(&row, ev)
		out = set.Match(ev.GetClassUid(), &row, out[:0])
	}
}
