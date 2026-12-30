//go:build integration

package lookup_test

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/lookup/lookuptest"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Downloader bằng tài khoản siem_app và Store bằng siem_api trên PostgreSQL thật, nguồn là một HTTP client giả.
// Đăng nhập đúng tài khoản của từng bên, nên quyền theo cột của migration 00055 được thử cùng lúc (ADR-0056).

// feedLab là một database đã cài, ba kết nối của ba tài khoản, và một nguồn giả mà bài đổi nội dung giữa các lượt.
type feedLab struct {
	t               *testing.T
	admin, app, api *pgx.Conn
	now             time.Time
	// answers là câu trả lời của từng địa chỉ; địa chỉ vắng trả 503.
	answers map[string]string
	asked   []string
}

// newFeedLab dựng feedLab trên một database mới.
func newFeedLab(t *testing.T) *feedLab {
	t.Helper()
	dsn := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, dsn)
	as := func(user string) *pgx.Conn {
		return connect(t, testkit.PostgresDSNAs(t, dsn, user, testkit.PostgresServicePassword))
	}
	return &feedLab{
		t: t, admin: connect(t, dsn), app: as("siem_app"), api: as("siem_api"),
		now: time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC), answers: map[string]string{},
	}
}

// Do cài lookup.Doer: ghi lại địa chỉ được hỏi rồi trả nội dung đã đặt cho nó.
func (l *feedLab) Do(r *http.Request) (*http.Response, error) {
	address := r.URL.String()
	l.asked = append(l.asked, address)
	body, ok := l.answers[address]
	if !ok {
		return answer(http.StatusServiceUnavailable, strings.NewReader(""), ""), nil
	}
	return answer(http.StatusOK, strings.NewReader(body), ""), nil
}

// downloader dựng Downloader của feeds, đọc và ghi bằng siem_app, giờ là l.now. openKey nil là bản cài không có khoá.
func (l *feedLab) downloader(openKey func(string, []byte) (logging.Secret, error), feeds ...lookup.Feed) *lookup.Downloader {
	l.t.Helper()
	shipped, err := lookup.Shipped(content.Lookups)
	if err != nil {
		l.t.Fatal(err)
	}
	d, err := lookup.NewDownloader(lookup.DownloaderConfig{
		DB: l.app, Feeds: feeds, Shipped: shipped, Client: l, OpenKey: openKey, Log: slog.New(slog.DiscardHandler),
		Now: func() time.Time { return l.now },
	})
	if err != nil {
		l.t.Fatal(err)
	}
	return d
}

// step chạy một lượt của d, ghi bằng siem_app, rồi đưa bản mới (nếu có) lên "ready" như việc lookup-publish. Trả các sự cố
// dạng "tên=lý do" hay "tên=số lần".
func (l *feedLab) step(d *lookup.Downloader) []string {
	l.t.Helper()
	commit := func(ctx context.Context, f func(pgx.Tx) error) error { return pgx.BeginFunc(ctx, l.app, f) }
	problems, err := d.Step(l.t.Context(), commit)
	if err != nil {
		l.t.Fatalf("Step: %v", err)
	}
	lookuptest.Promote(l.t, l.app)
	var out []string
	for _, p := range problems {
		why := string(p.Rejected)
		if why == "" {
			why = strings.Repeat("x", p.Failures)
		}
		out = append(out, p.Name+"="+why)
	}
	return out
}

// table đọc bản đang chạy của ip_xau như api đọc: số bản, và mỗi dòng nối bằng "|".
func (l *feedLab) table() (int64, []string) {
	l.t.Helper()
	got, err := lookup.NewCache(newStore(l.t, l.api)).Load(l.t.Context(), []string{"ip_xau"})
	if err != nil {
		l.t.Fatal(err)
	}
	v := got["ip_xau"]
	var rows []string
	for i := range v.Len() {
		rows = append(rows, strings.Join(v.Row(i), "|"))
	}
	return v.Number, rows
}

// enable bật danh sách bằng tài khoản của api.
func (l *feedLab) enable(names ...string) {
	l.t.Helper()
	for _, name := range names {
		if err := newStore(l.t, l.api).EnableFeed(l.t.Context(), name, "truc-1", "dau-dieu-khoan"); err != nil {
			l.t.Fatalf("EnableFeed: %v", err)
		}
	}
}

// labFeed là một khai danh sách của bài, đổ vào ip_xau, địa chỉ https://nguon.test/<tên>.
func labFeed(name string) lookup.Feed {
	f := feedAt("https://nguon.test/" + name)
	f.Name, f.Title = name, "Danh sách "+name
	return f
}

// TestFeed_Download_T36: bật rồi một lượt là bảng có dữ liệu mang tên nguồn và ngày thêm; chưa tới hạn thì không hỏi lại;
// bản đổi thì khoá cũ giữ ngày; tệp bị đầu độc và nguồn chết giữ nguyên bảng và thành sự cố; bản tốt xoá sự cố; tắt hết
// thì bảng còn 0 dòng.
func TestFeed_Download_T36(t *testing.T) {
	t.Parallel()
	l := newFeedLab(t)
	d := l.downloader(nil, labFeed("a"), labFeed("b"))
	const a, b = "https://nguon.test/a", "https://nguon.test/b"
	l.answers[a], l.answers[b] = drop("45.9.1.0/24", "45.9.2.0/24"), drop("45.9.1.0/24")

	if problems := l.step(d); problems != nil || len(l.asked) != 0 {
		t.Fatalf("chưa ai bật mà đã hỏi %v, sự cố %v", l.asked, problems)
	}
	l.enable("a", "b")
	l.step(d)
	version, rows := l.table()
	want := []string{"45.9.1.0/24|a,b|2026-12-30", "45.9.2.0/24|a|2026-12-30"}
	if version != 1 || !slices.Equal(rows, want) {
		t.Fatalf("lượt đầu: bản %d, %v; muốn bản 1, %v", version, rows, want)
	}

	asked := len(l.asked)
	l.now = l.now.Add(23 * time.Hour)
	l.step(d)
	if len(l.asked) != asked {
		t.Errorf("chưa tới hạn mà đã hỏi lại: %v", l.asked[asked:])
	}

	l.now = l.now.Add(2 * time.Hour)
	l.answers[a] = drop("45.9.1.0/24", "45.9.3.0/24")
	l.step(d)
	version, rows = l.table()
	want = []string{"45.9.1.0/24|a,b|2026-12-30", "45.9.3.0/24|a|2026-12-31"}
	if version != 2 || !slices.Equal(rows, want) {
		t.Fatalf("sau khi nguồn đổi: bản %d, %v; muốn bản 2, %v", version, rows, want)
	}

	// Một nguồn trả dải nội bộ, nguồn kia chết.
	l.now = l.now.Add(25 * time.Hour)
	l.answers[a] = drop("45.9.1.0/24", "10.0.0.0/8")
	delete(l.answers, b)
	if problems := l.step(d); !slices.Equal(problems, []string{"a=" + string(lookup.FeedInternalRange)}) {
		t.Errorf("sự cố = %v, muốn chỉ a bị từ chối: b mới hỏng một lần", problems)
	}
	for range 2 {
		l.now = l.now.Add(61 * time.Minute)
		l.step(d)
	}
	l.now = l.now.Add(time.Minute) // lượt không tải gì vẫn phải còn sự cố
	if problems := l.step(d); !slices.Equal(problems, []string{"a=" + string(lookup.FeedInternalRange), "b=xxx"}) {
		t.Errorf("sau ba lần = %v", problems)
	}
	if after, kept := l.table(); after != version || !slices.Equal(kept, rows) {
		t.Errorf("bản hỏng đã đổi bảng: bản %d, %v", after, kept)
	}
	states, err := newStore(t, l.api).FeedStates(t.Context())
	if err != nil || states["a"].Rejected != lookup.FeedInternalRange || states["b"].Failures != 3 || states["a"].Ranges != 2 {
		t.Errorf("trạng thái = %+v, %v", states, err)
	}

	l.answers[a], l.answers[b] = drop("45.9.1.0/24", "45.9.3.0/24"), drop("45.9.1.0/24")
	l.now = l.now.Add(61 * time.Minute)
	if problems := l.step(d); problems != nil {
		t.Errorf("nguồn đã tốt mà còn sự cố: %v", problems)
	}

	changed, err := newStore(t, l.api).DisableFeed(t.Context(), "a")
	if err != nil || !changed {
		t.Fatalf("DisableFeed = %v, %v", changed, err)
	}
	l.step(d)
	if _, rows := l.table(); !slices.Equal(rows, []string{"45.9.1.0/24|b|2026-12-30"}) {
		t.Errorf("sau khi tắt a: %v", rows)
	}
	if _, err := newStore(t, l.api).DisableFeed(t.Context(), "b"); err != nil {
		t.Fatal(err)
	}
	l.step(d)
	if _, rows := l.table(); len(rows) != 0 {
		t.Errorf("tắt hết mà bảng còn: %v", rows)
	}
}

// TestFeed_NoCopyKeepsTable_T36: danh sách vừa bật mà chưa bản nào được nhận (máy không ra được Internet) không đè bảng
// đang có, ở đây là bảng ip_xau người vận hành nạp tay từ trước khi có danh sách. Ghép "không có gì" rồi ghi sẽ làm luật
// đang tra bảng thành mù đúng lúc nguồn hỏng.
func TestFeed_NoCopyKeepsTable_T36(t *testing.T) {
	t.Parallel()
	l := newFeedLab(t)
	if _, err := newStore(t, l.admin).Publish(t.Context(), load(t, "ip_xau", lookup.KindIP, "dia_chi,ghi_chu\n192.0.2.7,tay\n")); err != nil {
		t.Fatal(err)
	}
	lookuptest.Promote(t, l.app)
	d := l.downloader(nil, labFeed("a")) // không đặt câu trả lời nào: nguồn trả 503
	l.enable("a")
	l.step(d)
	if len(l.asked) != 1 {
		t.Fatalf("đã hỏi %v, muốn đúng một lần", l.asked)
	}
	if version, rows := l.table(); version != 1 || !slices.Equal(rows, []string{"192.0.2.7|tay"}) {
		t.Errorf("chưa nhận được bản nào mà bảng đã đổi: bản %d, %v", version, rows)
	}
}

// TestFeed_KeyInAddress: danh sách đòi khoá không có khoá thì không hỏi ra ngoài; có khoá niêm thì khoá đi vào địa chỉ, và
// không nằm trong cột lỗi khi nguồn từ chối.
func TestFeed_KeyInAddress(t *testing.T) {
	t.Parallel()
	l := newFeedLab(t)
	keyed := labFeed("a")
	keyed.URL = "https://nguon.test/{key}/list"
	const key = "KHOA-BI-MAT-42"
	d := l.downloader(func(name string, sealed []byte) (logging.Secret, error) {
		if name != "a" || string(sealed) != "niem" {
			return "", errors.New("sai chỗ niêm")
		}
		return key, nil
	}, keyed)
	l.enable("a")
	l.step(d)
	if len(l.asked) != 0 {
		t.Fatalf("thiếu khoá mà vẫn hỏi: %v", l.asked)
	}
	if err := newStore(t, l.api).SetFeedKey(t.Context(), "a", []byte("niem")); err != nil {
		t.Fatalf("SetFeedKey: %v", err)
	}
	l.step(d) // nguồn trả 503
	if want := []string{"https://nguon.test/" + key + "/list"}; !slices.Equal(l.asked, want) {
		t.Errorf("hỏi %v, muốn %v", l.asked, want)
	}
	states, err := newStore(t, l.api).FeedStates(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if s := states["a"]; !s.HasKey || s.Failures != 2 || s.Error == "" || strings.Contains(s.Error, key) {
		t.Errorf("trạng thái = %+v", s)
	}
}

// TestFeed_Grants_T13: jobs không ghi thẳng được bảng tra nào, hàm của nó từ chối bảng của người vận hành, và nó không bật
// được danh sách; api không đọc lại được khoá và không gọi được hàm.
func TestFeed_Grants_T13(t *testing.T) {
	t.Parallel()
	l := newFeedLab(t)
	l.enable("a")
	call := func(table string, columns ...string) string {
		return "SELECT siem.lookup_load_feed('" + table + "', 0, '{" + strings.Join(columns, ",") + "}', sha256(''), ''::bytea)"
	}
	const insufficient = "42501"
	for _, tt := range []struct {
		name string
		conn *pgx.Conn
		sql  string
		code string
	}{
		{"jobs ghi thẳng một bản", l.app, `INSERT INTO siem.lookup_versions (name, version, state, rows, columns, sha256, body)
			VALUES ('ip_xau', 9, 'loading', 0, '{dia_chi}', sha256(''), '')`, insufficient},
		{"jobs tạo bảng", l.app, "INSERT INTO siem.lookups (name, kind) VALUES ('dia_chi_mien', 'ip')", insufficient},
		{"hàm với bảng miễn trừ", l.app, call("dia_chi_mien", "dia_chi"), insufficient},
		{"hàm với cột khoá khác", l.app, call("ip_xau", "ghi_chu"), ""},
		{"jobs khai thêm bảng được nạp", l.app, "INSERT INTO siem.feed_tables VALUES ('dia_chi_mien', 'ip', 'dia_chi')", insufficient},
		{"jobs bật danh sách", l.app, "UPDATE siem.feeds SET enabled = true", insufficient},
		{"jobs thêm danh sách", l.app, "INSERT INTO siem.feeds (name, enabled) VALUES ('b', true)", insufficient},
		{"jobs đổi khoá", l.app, "UPDATE siem.feeds SET key_sealed = 'x'", insufficient},
		{"api đọc khoá", l.api, "SELECT key_sealed FROM siem.feeds", insufficient},
		{"api đọc bản tải", l.api, "SELECT body FROM siem.feeds", insufficient},
		{"api ghi bản tải", l.api, "UPDATE siem.feeds SET body = 'x'", insufficient},
		{"api gọi hàm nạp", l.api, call("ip_xau", "dia_chi", "nguon", "ngay_them"), insufficient},
	} {
		_, err := tt.conn.Exec(t.Context(), tt.sql)
		e, ok := errors.AsType[*pgconn.PgError](err)
		if !ok || (tt.code != "" && e.Code != tt.code) {
			t.Errorf("%s: %v; muốn PostgreSQL từ chối %s", tt.name, err, tt.code)
		}
	}
	if n := scalar(t, l.admin, "SELECT count(*) FROM siem.lookup_versions"); n != 0 {
		t.Errorf("có %d bản được ghi qua các đường bị cấm", n)
	}
}
