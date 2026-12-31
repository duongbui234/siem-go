package query_test

import (
	"context"
	"errors"
	"iter"
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/query"
)

// seenStore là kho giả trả lời lệnh first_seen_*: câu trả lời của mỗi sự kiện lấy theo event_id, đúng thứ tự của
// ScanPlan.Seen, như kho thật điền Row.Seen.
type seenStore struct {
	memStore
	answers map[string][]query.SeenValue
}

// Scan là memStore.Scan có gắn thêm câu trả lời vào từng dòng.
func (s *seenStore) Scan(ctx context.Context, p query.ScanPlan) iter.Seq2[query.Row, error] {
	inner := s.memStore.Scan(ctx, p)
	return func(yield func(query.Row, error) bool) {
		for r, err := range inner {
			if err == nil {
				r.Seen = s.answers[r.Values[query.FieldEventID]]
			}
			if !yield(r, err) {
				return
			}
		}
	}
}

// domains dựng ba sự kiện DNS cùng câu trả lời của kho: một tên vừa thấy lần đầu, một tên đã thấy từ 28 ngày, một tên
// chưa nói được (lịch sử chưa đủ).
func domains() *seenStore {
	store := &seenStore{answers: map[string][]query.SeenValue{}}
	for i, c := range []struct {
		name  string
		value query.SeenValue
	}{
		{"moi.example", query.SeenValue{Known: query.SeenYes, Age: 0, HasAge: true}},
		{"cu.example", query.SeenValue{Known: query.SeenYes, Age: 2426400, HasAge: true}},
		{"chua-biet.example", query.SeenValue{Known: query.SeenNo}},
	} {
		row := ev(i+1, i, values{query.FieldDNSQuery: c.name, query.FieldDeviceHostname: "may-a"})
		store.rows = append(store.rows, row)
		store.answers[row.Values[query.FieldEventID]] = []query.SeenValue{c.value}
	}
	return store
}

// Hai cột của lệnh đến từ kho, hiện trong bảng và lọc, gom được như mọi cột khác; "chưa biết" không bao giờ khớp một
// ngưỡng tuổi, còn phủ định thì có (hệ quả đã ghi ở ADR-0061).
func TestSeenLookup_Columns(t *testing.T) {
	t.Parallel()
	const lookup = "* | lookup first_seen_domain query.hostname as fs"
	for _, tc := range []struct {
		name, src string
		want      [][]string
	}{
		{"bảng", lookup + " | table query.hostname, fs.known, fs.age", [][]string{
			{"chua-biet.example", "no", ""}, {"cu.example", "yes", "2426400"}, {"moi.example", "yes", "0"},
		}},
		{"ngưỡng tuổi", lookup + " | where fs.age < 86400 | table query.hostname", [][]string{{"moi.example"}}},
		{"phủ định đúng cả khi chưa biết", lookup + " | where not fs.age < 86400 | table query.hostname", [][]string{
			{"chua-biet.example"}, {"cu.example"},
		}},
		{"gom theo known", lookup + " | stats count() by fs.known", [][]string{{"yes", "2"}, {"no", "1"}}},
		{"ngưỡng rồi gom", lookup + " | where fs.age < 86400 | stats count() by device.hostname, query.hostname", [][]string{
			{"may-a", "moi.example", "1"},
		}},
		{"eval đọc age", lookup + " | where fs.age > 0 | eval ngay=floor(fs.age / 86400) | table query.hostname, ngay", [][]string{
			{"cu.example", "28"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := domains()
			got, err := run(t, tc.src, query.Store{Scanner: store})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.EqualFunc(got.Rows, tc.want, slices.Equal) {
				t.Errorf("Run(%q) = %v, muốn %v", tc.src, got.Rows, tc.want)
			}
			want := []query.SeenLookup{{Kind: query.SeenDomain, Known: store.got.Seen[0].Known, Age: store.got.Seen[0].Age}}
			if !slices.Equal(store.got.Seen, want) || len(store.got.Lookups) != 0 {
				t.Errorf("plan kho: Seen = %+v, Lookups = %+v; lệnh seen chỉ đi ở Seen", store.got.Seen, store.got.Lookups)
			}
		})
	}
}

// Cả bốn bảng, mỗi bảng đúng trường của nó; câu in ra đọc lại được thành chính nó, và kế hoạch gom cho kho chở lệnh ở
// danh sách lookup.
func TestSeenLookup_Plan(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		src  string
		kind query.SeenKind
		read []string // trường sự kiện mà câu đọc
	}{
		{"* | lookup first_seen_domain query.hostname as fs", query.SeenDomain, []string{"query.hostname"}},
		{"* | lookup first_seen_dst_ip dst_endpoint.ip as fs", query.SeenDstIP, []string{"dst_endpoint.ip"}},
		{"* | lookup first_seen_file_hash file.hashes.sha256 as fs", query.SeenFileHash, []string{"file.hashes.sha256"}},
		{"* | lookup first_seen_user_ip user.name, src_endpoint.ip as fs", query.SeenUserIP, []string{"src_endpoint.ip", "user.name"}},
	} {
		plan := compile(t, tc.src)
		if !plan.ReadsSeen() || len(plan.TableNames()) != 0 || !plan.PerRow() {
			t.Errorf("%q: ReadsSeen = %v, TableNames = %v, PerRow = %v", tc.src, plan.ReadsSeen(), plan.TableNames(), plan.PerRow())
		}
		if bound, err := plan.Bind(fakeTables{}); err != nil || bound != plan {
			t.Errorf("%q: Bind đổi một câu không đọc bảng tra: %v", tc.src, err)
		}
		if got := plan.Reads(); !slices.Equal(got, tc.read) {
			t.Errorf("%q: Reads() = %v, muốn %v", tc.src, got, tc.read)
		}
		if again := compile(t, plan.String()); again.String() != plan.String() || !again.ReadsSeen() {
			t.Errorf("%q in ra %q, đọc lại thành %q", tc.src, plan.String(), again.String())
		}
		agg := &fakeAgg{ok: true}
		if _, err := run(t, tc.src+" | where fs.age < 86400 | stats count() by fs.known", query.Store{Scanner: &memStore{}, Aggregator: agg}); err != nil {
			t.Fatal(err)
		}
		if agg.calls != 1 || len(agg.got.Lookups) != 1 || agg.got.Lookups[0].Seen == nil || agg.got.Lookups[0].Seen.Kind != tc.kind ||
			len(agg.got.Where) != 1 {
			t.Errorf("%q: kế hoạch gom = %d lần, lookups %+v, where %d", tc.src, agg.calls, agg.got.Lookups, len(agg.got.Where))
		}
	}
}

// Viết sai bảng, sai trường, sai chỗ hay sai tên cột đều bị từ chối lúc biên dịch: một lệnh tra bằng trường khác sẽ
// luôn ra "mới".
func TestSeenLookup_Errors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ src, want string }{
		{"* | lookup first_seen_url query.hostname as fs", "unknown first-seen table"},
		{"* | lookup first_seen_domain http_request.url.url_string as fs", "reads query.hostname"},
		{"* | lookup first_seen_dst_ip src_endpoint.ip as fs", "reads dst_endpoint.ip"},
		{"* | lookup first_seen_user_ip user.name as fs", "needs user.name and src_endpoint.ip"},
		{"* | lookup first_seen_user_ip src_endpoint.ip, user.name as fs", "reads user.name"},
		{"* | lookup first_seen_domain query.hostname, user.name as fs", "expected as"},
		{"* | stats count() by query.hostname | lookup first_seen_domain query.hostname as fs", "must come before stats"},
		{"* | lookup first_seen_domain query.hostname as fs | where fs.first = 1", "not a column of first_seen_domain"},
		{"| inputlookup first_seen_domain", "not a table that inputlookup can read"},
		{"* | lookup first_seen_domain query.hostname as a | lookup first_seen_domain query.hostname as b" +
			" | lookup first_seen_domain query.hostname as c | lookup first_seen_domain query.hostname as d" +
			" | lookup t user.name as e", "at most 4"},
		{"* | lookup first_seen_domain query.hostname as fs | lookup t user.name as fs", "already used"},
	} {
		if _, err := query.Compile(tc.src); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Compile(%q) = %v, muốn lỗi chứa %q", tc.src, err, tc.want)
		}
	}
}

// Bảng gom từ mọi nguồn, nên người bị giới hạn nguồn không hỏi được, và kho không bị đọc (T-89). Loại findings và audit
// thì vẫn là "mọi nguồn": đó là dữ liệu của chính siem-go, bảng không đếm chúng.
func TestSeenLookup_NeedsAllSources_T89(t *testing.T) {
	t.Parallel()
	const src = "* | lookup first_seen_domain query.hostname as fs"
	for _, tc := range []struct {
		name    string
		sources query.Sources
		denied  bool
	}{
		{"mọi nguồn", query.AllSources(), false},
		{"bỏ tín hiệu và nhật ký", query.AllSources(query.FindingsSource, query.AuditSource), false},
		{"bỏ một nguồn", query.AllSources("bastion"), true},
		{"chỉ vài nguồn", query.OnlySources([]string{"bastion", "web-01"}), true},
		{"không nguồn nào", query.Sources{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			plan := compile(t, src)
			store := domains()
			_, err := query.Run(t.Context(), query.Store{Scanner: store}, plan, hour, tc.sources, query.DefaultLimits())
			_, matchErr := query.Matches(t.Context(), store, plan, hour, tc.sources, nil, 10, func(*query.Row) {})
			for where, got := range map[string]error{"Run": err, "Matches": matchErr} {
				if tc.denied != errors.Is(got, query.ErrNeedAllSources) {
					t.Errorf("%s = %v, bị từ chối phải là %v", where, got, tc.denied)
				}
			}
			if tc.denied && store.calls != 0 {
				t.Errorf("kho bị đọc %d lần dù không đủ quyền", store.calls)
			}
		})
	}
}

// Mẫu của luật chạy trên bản StubSeen: khoá có giá trị được coi là mới thấy, thiếu khoá thì không khớp. Câu gốc không
// đổi, nên trên một sự kiện chưa có ai điền cột nó không khớp ngưỡng nào.
func TestSeenLookup_StubSeen(t *testing.T) {
	t.Parallel()
	plan := compile(t, "class_uid=3002 | lookup first_seen_user_ip user.name, src_endpoint.ip as fs | where fs.age < 86400 and fs.known=yes")
	stub := plan.StubSeen()
	for _, tc := range []struct {
		name  string
		event map[string]string
		want  bool
	}{
		{"đủ khoá", map[string]string{"class_uid": "3002", "user.name": "an", "src_endpoint.ip": "203.0.113.7"}, true},
		{"thiếu tên", map[string]string{"class_uid": "3002", "src_endpoint.ip": "203.0.113.7"}, false},
		{"thiếu địa chỉ", map[string]string{"class_uid": "3002", "user.name": "an"}, false},
		{"lớp khác", map[string]string{"class_uid": "4001", "user.name": "an", "src_endpoint.ip": "203.0.113.7"}, false},
	} {
		got, err := stub.MatchEvent(tc.event)
		if err != nil || got != tc.want {
			t.Errorf("%s: MatchEvent = %v, %v; muốn %v", tc.name, got, err, tc.want)
		}
		if orig, err := plan.MatchEvent(tc.event); err != nil || orig {
			t.Errorf("%s: câu gốc khớp mà không ai điền cột: %v, %v", tc.name, orig, err)
		}
	}
	other := compile(t, "class_uid=3002")
	if other.StubSeen() != other {
		t.Error("câu không đọc bảng seen phải trả chính nó")
	}
}
