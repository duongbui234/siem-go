package web_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/net/html"

	"github.com/duongbui234/siem-go/deploy/collectors"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/pgdb"
	"github.com/duongbui234/siem-go/internal/web"
)

// Seam: api.Handler → web.Site → api.SourceDesk thật → kho nguồn giả. Kho giả giữ đúng ba luật của bản thật mà trang dựa
// vào: chỉ ghi trường khác was, cấp token chỉ khi số danh tính bằng have, và token của nguồn khác là không có. Bản thật
// trên PostgreSQL có bài ở gói app.

// fakeSources là api.SourceStore giả.
type fakeSources struct {
	mu      sync.Mutex
	records []api.SourceRecord
	tokens  []string // token đã cấp, theo thứ tự
	writes  []string // việc ghi đã tới kho
	unknown bool     // CreateToken đã ghi nhưng báo không rõ
	senders []api.UndeclaredSender
	weakErr error // lỗi của WeakSources
}

// Options cài api.SourceStore.
func (f *fakeSources) Options(context.Context) (api.SourceOptions, error) {
	return api.SourceOptions{
		Parsers: []string{"sshd", "rfc5424"}, Classes: map[int]int{0: 30, 1: 365}, DefaultSilentAfter: 8 * time.Minute,
		DefaultMaxBytesPerSecond: 2_000_000,
	}, nil
}

// Sources cài api.SourceStore.
func (f *fakeSources) Sources(context.Context) ([]api.SourceRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.records)
	for i := range out {
		out[i].Identities = slices.Clone(out[i].Identities)
	}
	return out, nil
}

// find trả chỉ số của nguồn id; -1 là không có. Người gọi giữ khoá.
func (f *fakeSources) find(id string) int {
	return slices.IndexFunc(f.records, func(r api.SourceRecord) bool { return r.ID == id })
}

// Create cài api.SourceStore.
func (f *fakeSources) Create(_ context.Context, _ api.Caller, in api.SourceSettings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(in.ID) < 2:
		return &api.SourceError{Field: "id", Msg: "want 2 to 32 characters"}
	case f.find(in.ID) >= 0:
		return api.ErrSourceExists
	}
	f.writes = append(f.writes, fmt.Sprintf("create %+v", in))
	f.records = append(f.records, api.SourceRecord{SourceSettings: in, CreatedAt: time.Now()})
	return nil
}

// Update cài api.SourceStore.
func (f *fakeSources) Update(_ context.Context, _ api.Caller, was, in api.SourceSettings) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.find(in.ID)
	if i < 0 {
		return api.ErrNoSource
	}
	var changed []string
	r := &f.records[i]
	if in.Parser != was.Parser {
		r.Parser, changed = in.Parser, append(changed, "parser="+in.Parser)
	}
	if in.Timezone != was.Timezone {
		r.Timezone, changed = in.Timezone, append(changed, "timezone="+in.Timezone)
	}
	if in.StorageClass != was.StorageClass {
		r.StorageClass, changed = in.StorageClass, append(changed, fmt.Sprintf("class=%d", in.StorageClass))
	}
	if in.SilentAfter != was.SilentAfter {
		r.SilentAfter, changed = in.SilentAfter, append(changed, "silent="+in.SilentAfter.String())
	}
	if in.MaxBytesPerSecond != was.MaxBytesPerSecond {
		r.MaxBytesPerSecond, changed = in.MaxBytesPerSecond, append(changed, fmt.Sprintf("limit=%d", in.MaxBytesPerSecond))
	}
	f.writes = append(f.writes, "update "+in.ID+" "+strings.Join(changed, " "))
	return nil
}

// CreateToken cài api.SourceStore.
func (f *fakeSources) CreateToken(_ context.Context, _ api.Caller, id string, have int) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.find(id)
	switch {
	case i < 0:
		return "", "", api.ErrNoSource
	case len(f.records[i].Identities) != have:
		return "", "", api.ErrSourceStale
	}
	n := len(f.tokens) + 1
	token, short := fmt.Sprintf("sgo_bi-mat-%d", n), fmt.Sprintf("%012d", n)
	f.tokens = append(f.tokens, token)
	f.records[i].Identities = append(f.records[i].Identities, api.SourceIdentity{Kind: "token", ID: short, CreatedAt: time.Now()})
	if f.unknown {
		return token, short, pgdb.ErrCommitUnknown
	}
	return token, short, nil
}

// RevokeToken cài api.SourceStore.
func (f *fakeSources) RevokeToken(_ context.Context, _ api.Caller, id, short string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.find(id)
	if i < 0 {
		return api.ErrNoSource
	}
	for k := range f.records[i].Identities {
		if x := &f.records[i].Identities[k]; x.ID == short && x.Kind == "token" {
			x.RevokedAt = new(time.Now())
			f.writes = append(f.writes, "revoke "+id+" "+short)
			return nil
		}
	}
	return api.ErrNoIdentity
}

// errStore là lỗi của một kho đang hỏng.
var errStore = errors.New("kho hỏng")

// AddAddress cài api.SourceStore. Chữ "router-7" đóng vai chữ kho không đọc được.
func (f *fakeSources) AddAddress(_ context.Context, _ api.Caller, id, channel, cidr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.find(id)
	switch {
	case i < 0:
		return api.ErrNoSource
	case cidr == "router-7":
		return &api.SourceError{Field: "cidr", Msg: "bad address"}
	}
	f.writes = append(f.writes, "address add "+id+" "+channel+" "+cidr)
	f.records[i].Addresses = append(f.records[i].Addresses, api.SourceAddress{Channel: channel, CIDR: cidr, CreatedAt: time.Now()})
	return nil
}

// RemoveAddress cài api.SourceStore.
func (f *fakeSources) RemoveAddress(_ context.Context, _ api.Caller, id, channel, cidr string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.find(id)
	if i < 0 {
		return api.ErrNoSource
	}
	k := slices.IndexFunc(f.records[i].Addresses, func(a api.SourceAddress) bool { return a.Channel == channel && a.CIDR == cidr })
	if k < 0 {
		return api.ErrNoAddress
	}
	f.writes = append(f.writes, "address remove "+id+" "+channel+" "+cidr)
	f.records[i].Addresses = slices.Delete(slices.Clone(f.records[i].Addresses), k, k+1)
	return nil
}

// Undeclared cài api.SourceStore.
func (f *fakeSources) Undeclared(context.Context) ([]api.UndeclaredSender, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.senders), nil
}

// WeakSources cài api.SourceStore.
func (f *fakeSources) WeakSources(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, r := range f.records {
		if len(r.Addresses) > 0 {
			out = append(out, r.ID)
		}
	}
	return out, f.weakErr
}

// noSources là bàn làm việc nguồn cho những bài không nói về nguồn.
func noSources() *api.SourceDesk { return api.NewSourceDesk(&fakeSources{}, nil, 300, noDenials{}) }

// sourceFixture là cổng có trang nguồn trên kho giả.
type sourceFixture struct {
	h       *api.Handler
	store   *fakeSources
	denials *fakeDenials
	logs    *bytes.Buffer // mọi dòng log của trang và cổng, mức thấp nhất
}

// newSources dựng cổng có trang cho who trên store, với số sự kiện hỏng lấy từ errs.
func newSources(t *testing.T, who auth.Principal, store *fakeSources, errs api.SourceErrorsFunc) sourceFixture {
	t.Helper()
	f := sourceFixture{store: store, denials: &fakeDenials{}, logs: &bytes.Buffer{}}
	log := slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Auth: sessions, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, f.denials), Exceptions: noExceptions(),
		Sources: api.NewSourceDesk(store, errs, 300, f.denials), Parsers: noParsers(), Health: noHealth(), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		InstallID: install, Metrics: prometheus.NewRegistry(), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.h, err = api.NewHandler(api.HandlerConfig{
		Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: f.denials, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// sourceRecord dựng một nguồn đang có một token còn dùng, gửi lần cuối cách đây ago (âm là chưa gửi).
func sourceRecord(id string, silent, ago time.Duration) api.SourceRecord {
	r := api.SourceRecord{
		ID: id, Parser: "sshd", Timezone: "UTC", SilentAfter: silent, MaxBytesPerSecond: 2_000_000,
		CreatedAt: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC),
		Identities: []api.SourceIdentity{
			{Kind: "token", ID: "abcdef012345", CreatedAt: time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)},
		},
	}
	if ago >= 0 {
		r.LastSeen = new(time.Now().Add(-ago))
	}
	return r
}

// cells trả chữ từng ô của dòng bảng có liên kết tới href.
func cells(t *testing.T, doc string, h http.Handler, href string) []string {
	t.Helper()
	_, tree, _ := page(t, h, doc)
	for _, row := range elements(tree, "tr") {
		links := elements(row, "a")
		if len(links) == 0 || attr(links[0], "href") != href {
			continue
		}
		var out []string
		for _, td := range elements(row, "td") {
			out = append(out, strings.TrimSpace(text(td)))
		}
		return out
	}
	t.Fatalf("%s không có dòng của %s", doc, href)
	return nil
}

// TestWeb_Source_TokenShownOnce: tạo nguồn rồi cấp token ngay trên trang. Token chỉ có trong đúng phản hồi của lần cấp,
// phản hồi đó cấm giữ lại, gửi lại form (tải lại trang) không cấp thêm, và không dòng log nào mang nó (F-11).
func TestWeb_Source_TokenShownOnce(t *testing.T) {
	t.Parallel()
	f := newSources(t, admin(), &fakeSources{}, nil)
	code, location, _, body := post(t, f.h, "/sources", url.Values{
		"id": {"web-1"}, "parser": {"sshd"}, "timezone": {"Asia/Ho_Chi_Minh"}, "class": {"1"}, "silent_after": {"38h"}, "max_bytes_per_second": {"3000000"},
	})
	if code != http.StatusSeeOther || location != "/sources/web-1?created=1" {
		t.Fatalf("tạo nguồn = %d %q %s", code, location, body)
	}
	want := []string{"create {ID:web-1 Parser:sshd Timezone:Asia/Ho_Chi_Minh StorageClass:1 SilentAfter:38h0m0s NoMask:false MaxBytesPerSecond:3000000}"}
	if diff := cmp.Diff(want, f.store.writes); diff != "" {
		t.Errorf("kho nhận (-muốn +có):\n%s", diff)
	}
	code, doc, body := page(t, f.h, location)
	if code != http.StatusOK || !strings.Contains(body, "chưa có token hay chứng chỉ") {
		t.Fatalf("trang nguồn = %d %s", code, body)
	}
	have := hiddenValue(t, doc, "/sources/web-1/tokens", "have")
	if !slices.Equal(have, []string{"0"}) {
		t.Fatalf("form cấp token mang have = %v", have)
	}

	form := url.Values{"have": {"0"}}
	w := serve(f.h, request(t, http.MethodPost, "/sources/web-1/tokens", form, signedIn))
	if w.Code != http.StatusOK || len(f.store.tokens) != 1 {
		t.Fatalf("cấp token = %d %s, đã cấp %d", w.Code, w.Body, len(f.store.tokens))
	}
	token := f.store.tokens[0]
	if n := strings.Count(w.Body.String(), token); n != 1 {
		t.Errorf("token hiện %d lần, muốn 1:\n%s", n, w.Body)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}

	// Tải lại trang kết quả là trình duyệt gửi lại đúng form đó.
	code, _, _, body = post(t, f.h, "/sources/web-1/tokens", form)
	if code != http.StatusConflict || len(f.store.tokens) != 1 || !strings.Contains(body, "form này đã gửi rồi") {
		t.Errorf("gửi lại = %d, đã cấp %d token:\n%s", code, len(f.store.tokens), body)
	}
	_, _, after := page(t, f.h, "/sources/web-1")
	for name, seen := range map[string]string{"trang gửi lại": body, "trang nguồn": after, "log": f.logs.String()} {
		if strings.Contains(seen, token) {
			t.Errorf("%s có token", name)
		}
	}
	if !strings.Contains(after, "000000000001") {
		t.Errorf("trang nguồn không liệt kê mã của token vừa cấp:\n%s", after)
	}
	// Không có phần nào cần JavaScript: mọi việc là form thường.
	if strings.Contains(w.Body.String(), "<script") || strings.Contains(after, "<script") {
		t.Error("trang nguồn có script")
	}
}

// TestWeb_Source_TokenCommitUnknown: kho không biết đã ghi chưa thì token vẫn phải hiện, kèm mã để người dùng tự kiểm.
func TestWeb_Source_TokenCommitUnknown(t *testing.T) {
	t.Parallel()
	f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{sourceRecord("web-1", 0, -1)}, unknown: true}, nil)
	code, _, _, body := post(t, f.h, "/sources/web-1/tokens", url.Values{"have": {"1"}})
	if code != http.StatusServiceUnavailable || !strings.Contains(body, "sgo_bi-mat-1") ||
		!strings.Contains(body, "Không chắc token đã được ghi") || !strings.Contains(body, "000000000001") {
		t.Errorf("= %d\n%s", code, body)
	}
}

// TestWeb_Sources_List: danh sách nói mỗi nguồn đang ra sao, bao nhiêu sự kiện đọc không ra, bao nhiêu sự kiện đọc được
// mà chưa có lớp (hai số đứng riêng, ADR-0050), bao nhiêu lô không có mã và định dạng log có đổi không (LLD 11e); trang một
// nguồn nói cả hai số và định dạng; kho sự kiện hỏng thì vẫn ra, chỉ thiếu số đó.
func TestWeb_Sources_List(t *testing.T) {
	t.Parallel()
	revoked := sourceRecord("thu-hoi", time.Hour, time.Minute)
	revoked.Identities[0].RevokedAt = new(time.Now())
	sending := sourceRecord("dang-gui", 8*time.Minute, time.Minute)
	sending.Batches, sending.Unnamed = 10, 3
	sending.Format, sending.FormatBad = "đã đổi: user.name", true
	store := &fakeSources{records: []api.SourceRecord{
		sending,
		sourceRecord("im-lang", 8*time.Minute, time.Hour),
		sourceRecord("chua-gui", 8*time.Minute, -1),
		sourceRecord("khong-canh", 0, 3*time.Hour),
		revoked,
	}}
	errs := func(context.Context, time.Duration) (map[string]api.SourceErrorCount, error) {
		return map[string]api.SourceErrorCount{
			"dang-gui": {Events: 1000, Broken: 1, NoClass: 499, Kind: "parse_error"},
			"im-lang":  {Events: 8, NoClass: 8},
		}, nil
	}
	f := newSources(t, admin(), store, errs)
	want := map[string][]string{
		"dang-gui":   {"dang-gui", "sshd", "đang gửi", "đã đổi: user.name", "1 phút trước", "1 trên 1000 sự kiện (0.1%), hay gặp nhất: parse_error", "499 trên 1000 sự kiện (49.9%)", "3 trên 10 lô"},
		"im-lang":    {"im-lang", "sshd", "im, quá ngưỡng 8m", "—", "1 giờ trước", "0 trên 8 sự kiện", "8 trên 8 sự kiện (100.0%)", "không có lô HTTP nào"},
		"chua-gui":   {"chua-gui", "sshd", "chưa gửi lần nào", "—", "—", "chưa có sự kiện", "chưa có sự kiện", "không có lô HTTP nào"},
		"khong-canh": {"khong-canh", "sshd", "không im quá ngưỡng", "—", "3 giờ trước", "chưa có sự kiện", "chưa có sự kiện", "không có lô HTTP nào"},
		"thu-hoi":    {"thu-hoi", "sshd", "đã thu hồi hết", "—", "1 phút trước", "chưa có sự kiện", "chưa có sự kiện", "không có lô HTTP nào"},
	}
	got := map[string][]string{}
	for id := range maps.Keys(want) {
		got[id] = cells(t, "/sources", f.h, "/sources/"+id)
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("danh sách (-muốn +có):\n%s", diff)
	}

	_, one, _ := page(t, f.h, "/sources/dang-gui")
	var facts []string
	for _, dd := range elements(one, "dd") {
		facts = append(facts, strings.TrimSpace(text(dd)))
	}
	if all := strings.Join(facts, "\n"); !strings.Contains(all, "1 trên 1000 sự kiện (0.1%)") || !strings.Contains(all, "499 trên 1000 sự kiện (49.9%)") {
		t.Errorf("trang một nguồn thiếu một trong hai số:\n%s", all)
	}
	if !strings.Contains(strings.Join(facts, "\n"), "đã đổi: user.name") {
		t.Errorf("trang một nguồn thiếu định dạng log:\n%s", strings.Join(facts, "\n"))
	}

	broken := newSources(t, admin(), store, func(context.Context, time.Duration) (map[string]api.SourceErrorCount, error) {
		return nil, context.DeadlineExceeded
	})
	if row := cells(t, "/sources", broken.h, "/sources/dang-gui"); row[5] != "không đếm được" || row[6] != "không đếm được" {
		t.Errorf("kho sự kiện hỏng: ô số hỏng, chưa có lớp = %q, %q", row[5], row[6])
	}
}

// TestWeb_Sources_Permissions: ai không xem được một nguồn thì không thấy nó, cả trong danh sách lẫn theo địa chỉ; ai
// không có quyền ghi thì không thấy form và gửi tay bị 403, có dòng kiểm toán, kho không bị chạm.
func TestWeb_Sources_Permissions(t *testing.T) {
	t.Parallel()
	records := []api.SourceRecord{sourceRecord("web-1", 0, -1), sourceRecord("db-1", 0, -1)}
	writes := map[string]url.Values{
		"/sources":              {"id": {"moi-1"}, "parser": {"sshd"}, "class": {"0"}},
		"/sources/web-1":        {"parser": {"rfc5424"}, "class": {"0"}},
		"/sources/web-1/tokens": {"have": {"1"}},
		"/sources/web-1/tokens/abcdef012345/revoke": {},
		"/source-addresses":                         {"source": {"web-1"}, "channel": {"syslog_tcp"}, "cidr": {"10.0.0.1"}},
		"/source-addresses/remove":                  {"source": {"web-1"}, "channel": {"syslog_tcp"}, "cidr": {"10.0.0.1/32"}},
	}
	for name, who := range map[string]auth.Principal{
		"analyst":                     analyst(),
		"analyst chỉ xem web-1":       principal("truc-2", auth.RoleAnalyst, "web-1"),
		"admin bị giới hạn một nguồn": principal("qt-2", auth.RoleAdmin, "web-1"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newSources(t, who, &fakeSources{records: slices.Clone(records)}, nil)
			_, doc, body := page(t, f.h, "/sources")
			restricted := !who.Scope.All()
			if got := strings.Contains(body, `href="/sources/db-1"`); got == restricted {
				t.Errorf("danh sách có db-1 = %v", got)
			}
			if len(elements(doc, "form")) != 1 { // chỉ còn form đăng xuất
				t.Errorf("người không được ghi vẫn thấy form:\n%s", body)
			}
			code, one, _ := page(t, f.h, "/sources/web-1")
			if code != http.StatusOK || len(elements(one, "form")) != 1 {
				t.Errorf("trang web-1 = %d, %d form", code, len(elements(one, "form")))
			}
			code, _, missing := page(t, f.h, "/sources/khong-co")
			if code != http.StatusNotFound {
				t.Errorf("nguồn không có = %d", code)
			}
			if restricted {
				// Nguồn ngoài phạm vi trả lời y như nguồn không có.
				if code, _, hidden := page(t, f.h, "/sources/db-1"); code != http.StatusNotFound || hidden != missing {
					t.Errorf("nguồn ngoài phạm vi = %d\n%s\nnguồn không có:\n%s", code, hidden, missing)
				}
			}
			for target, form := range writes {
				if code, _, _, _ := post(t, f.h, target, form); code != http.StatusForbidden {
					t.Errorf("POST %s = %d, muốn 403", target, code)
				}
			}
			if len(f.store.writes)+len(f.store.tokens) != 0 {
				t.Errorf("kho vẫn bị ghi: %v %v", f.store.writes, f.store.tokens)
			}
			actions := []string{}
			for _, line := range f.denials.lines {
				action, _, _ := strings.Cut(line, " ")
				actions = append(actions, action)
			}
			slices.Sort(actions)
			want := []string{"address.add", "address.remove", "source.create", "source.update", "token.create", "token.revoke"}
			if diff := cmp.Diff(want, actions); diff != "" {
				t.Errorf("dòng kiểm toán bị từ chối (-muốn +có):\n%s", diff)
			}
		})
	}
	// Viewer không có sources.read: không có mục trên thanh đầu, và trang bị 403.
	f := newSources(t, principal("xem-1", auth.RoleViewer), &fakeSources{records: records}, nil)
	if code, _, body := page(t, f.h, "/sources"); code != http.StatusForbidden || strings.Contains(body, `href="/sources`) {
		t.Errorf("viewer = %d %s", code, body)
	}
}

// TestWeb_Source_NoMask_T39: ô "không che" đi tới kho ở cả form tạo lẫn form sửa, và trang nguồn đang che nói rõ che theo
// mẫu chứ không che hết.
func TestWeb_Source_NoMask_T39(t *testing.T) {
	t.Parallel()
	f := newSources(t, admin(), &fakeSources{}, nil)
	code, _, _, body := post(t, f.h, "/sources", url.Values{
		"id": {"web-1"}, "parser": {"sshd"}, "timezone": {"UTC"}, "class": {"0"}, "max_bytes_per_second": {"2000000"}, "no_mask": {"on"},
	})
	if code != http.StatusSeeOther {
		t.Fatalf("tạo nguồn = %d %s", code, body)
	}
	want := []string{"create {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:0s NoMask:true MaxBytesPerSecond:2000000}"}
	if diff := cmp.Diff(want, f.store.writes); diff != "" {
		t.Errorf("kho nhận (-muốn +có):\n%s", diff)
	}

	on := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{sourceRecord("web-1", 8*time.Minute, -1)}}, nil)
	_, doc, body := page(t, on.h, "/sources/web-1")
	if !strings.Contains(body, "không phải che hết") {
		t.Errorf("trang nguồn không nói che theo mẫu:\n%s", body)
	}
	if got := hiddenValue(t, doc, "/sources/web-1", "was_no_mask"); !slices.Equal(got, []string{""}) {
		t.Errorf("was_no_mask = %v", got)
	}
}

// TestWeb_Source_Skipped: trang nguồn chỉ nói về dòng parser không giữ khi có, và nói cả hai con số.
func TestWeb_Source_Skipped(t *testing.T) {
	t.Parallel()
	quiet := sourceRecord("web-1", 0, -1)
	noisy := sourceRecord("web-2", 0, -1)
	noisy.Dropped, noisy.Sampled = 12, 340
	f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{quiet, noisy}}, nil)
	if _, _, body := page(t, f.h, "/sources/web-1"); strings.Contains(body, "Parser không giữ") {
		t.Errorf("nguồn không bỏ dòng nào mà trang vẫn nói:\n%s", body)
	}
	if _, _, body := page(t, f.h, "/sources/web-2"); !strings.Contains(body, "12 dòng bỏ, 340 dòng loại khi lấy mẫu") {
		t.Errorf("trang không nói số dòng bỏ:\n%s", body)
	}
}

// TestWeb_Source_Quota: trang nguồn nói hạn mức bằng đơn vị người đọc hiểu, ước ra sự kiện mỗi giây, nói số đó đếm ở đâu, và số
// lần chạm; gói UDP đã mất thì tô đậm. Form tạo điền sẵn hạn mức của bản cài, form sửa điền số đang lưu.
func TestWeb_Source_Quota(t *testing.T) {
	t.Parallel()
	quiet, noisy := sourceRecord("yen", 0, -1), sourceRecord("on", 0, -1)
	noisy.MaxBytesPerSecond, noisy.QuotaHits, noisy.QuotaDropped = 2_500_000, 12_017, 240
	f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{quiet, noisy}}, nil)
	for id, want := range map[string]struct {
		limit, hits, strong, input string
	}{
		"yen": {"2 MB mỗi giây, khoảng 6.700 sự kiện mỗi giây", "không lần nào", "", "2000000"},
		"on":  {"2,5 MB mỗi giây, khoảng 8.300 sự kiện mỗi giây", "12.017 lần; 240 gói UDP đã mất", "12.017 lần; 240 gói UDP đã mất", "2500000"},
	} {
		_, tree, body := page(t, f.h, "/sources/"+id)
		values := elements(tree, "dd")
		for i, label := range elements(tree, "dt") {
			switch strings.TrimSpace(text(label)) {
			case "Hạn mức":
				if got := text(values[i]); !strings.HasPrefix(got, want.limit) || !strings.Contains(got, "tổng của mọi bản ingest") {
					t.Errorf("%s: hạn mức = %q, muốn %q và câu nói nó đếm ở đâu", id, got, want.limit)
				}
			case "Chạm hạn mức, 24 giờ":
				bold := ""
				for _, strong := range elements(values[i], "strong") {
					bold += text(strong)
				}
				if got := text(values[i]); got != want.hits || bold != want.strong {
					t.Errorf("%s: chạm hạn mức = %q, tô đậm %q; muốn %q, %q", id, got, bold, want.hits, want.strong)
				}
			}
		}
		if !strings.Contains(body, "<dt>Hạn mức</dt>") || !strings.Contains(body, "<dt>Chạm hạn mức, 24 giờ</dt>") {
			t.Errorf("%s: trang thiếu dòng hạn mức:\n%s", id, body)
		}
		if got := attr(byName(t, tree, "input", "name", "max_bytes_per_second"), "value"); got != want.input {
			t.Errorf("%s: ô hạn mức = %q, muốn %q", id, got, want.input)
		}
	}
	_, tree, _ := page(t, f.h, "/sources")
	if got := attr(byName(t, tree, "input", "name", "max_bytes_per_second"), "value"); got != "2000000" {
		t.Errorf("ô hạn mức của form tạo = %q, muốn 2000000", got)
	}
}

// TestWeb_Source_FactNotes: mỗi ghi chú của trang một nguồn đứng dưới đúng ô của nó. Ghi chú về Idempotency-Key chỉ có
// khi nguồn gửi lô không mã, và không đè lên câu giải thích của ô "chưa có lớp OCSF".
func TestWeb_Source_FactNotes(t *testing.T) {
	t.Parallel()
	named := sourceRecord("co-ma", 0, time.Minute)
	named.Batches = 10
	unnamed := sourceRecord("thieu-ma", 0, time.Minute)
	unnamed.Batches, unnamed.Unnamed = 10, 3
	f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{named, unnamed}}, nil)
	for id, want := range map[string]bool{"co-ma": false, "thieu-ma": true} {
		_, tree, _ := page(t, f.h, "/sources/"+id)
		facts := map[string]string{}
		values := elements(tree, "dd")
		for i, label := range elements(tree, "dt") {
			facts[strings.TrimSpace(text(label))] = text(values[i])
		}
		if got := strings.Contains(facts["Gửi không có mã lô, 7 ngày"], "Idempotency-Key"); got != want {
			t.Errorf("%s: ghi chú ở ô mã lô = %v, muốn %v (%q)", id, got, want, facts["Gửi không có mã lô, 7 ngày"])
		}
		class := facts["Sự kiện chưa có lớp OCSF, 24 giờ"]
		if !strings.Contains(class, "không phải lỗi") || strings.Contains(class, "Idempotency-Key") {
			t.Errorf("%s: ô chưa có lớp = %q", id, class)
		}
	}
}

// TestWeb_Source_Update: nút lưu chỉ ghi trường người dùng đổi, nên thay đổi người khác vừa làm ở trường khác còn nguyên;
// chữ sai thì ở lại ô và kho không bị chạm.
func TestWeb_Source_Update(t *testing.T) {
	t.Parallel()
	f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{sourceRecord("web-1", 8*time.Minute, -1)}}, nil)
	_, doc, _ := page(t, f.h, "/sources/web-1")
	form := url.Values{"parser": {"sshd"}, "timezone": {"UTC"}, "class": {"0"}, "silent_after": {"8m"}, "max_bytes_per_second": {"2000000"}}
	for _, name := range []string{"was_parser", "was_timezone", "was_class", "was_silent_after", "was_max_bytes_per_second"} {
		v := hiddenValue(t, doc, "/sources/web-1", name)
		if len(v) != 1 {
			t.Fatalf("ô ẩn %s = %v", name, v)
		}
		form.Set(name, v[0])
	}
	// Người khác đổi parser trong lúc form đang mở.
	f.store.records[0].Parser = "rfc5424"

	form.Set("silent_after", "tám phút")
	code, _, bad, body := post(t, f.h, "/sources/web-1", form)
	if code != http.StatusBadRequest || len(f.store.writes) != 0 {
		t.Fatalf("ngưỡng sai = %d, kho %v", code, f.store.writes)
	}
	if got := attr(byName(t, bad, "input", "name", "silent_after"), "value"); got != "tám phút" {
		t.Errorf("ô ngưỡng = %q, muốn giữ chữ đã gõ\n%s", got, body)
	}
	if got := hiddenValue(t, bad, "/sources/web-1", "was_silent_after"); !slices.Equal(got, []string{"8m"}) {
		t.Errorf("was_silent_after sau lần hỏng = %v", got)
	}

	form.Set("silent_after", "")
	form.Set("max_bytes_per_second", " 3000000 ")
	form.Set("id", "khac") // ô id giả không trỏ việc sang nguồn khác
	code, location, _, body := post(t, f.h, "/sources/web-1", form)
	if code != http.StatusSeeOther || location != "/sources/web-1?saved=1" {
		t.Fatalf("lưu = %d %q %s", code, location, body)
	}
	if diff := cmp.Diff([]string{"update web-1 silent=0s limit=3000000"}, f.store.writes); diff != "" {
		t.Errorf("kho nhận (-muốn +có):\n%s", diff)
	}
	if got := f.store.records[0].Parser; got != "rfc5424" {
		t.Errorf("thay đổi của người khác bị đè: parser = %q", got)
	}
}

// TestWeb_Source_Create_Errors: kho từ chối thì form còn nguyên chữ đã gõ (không qua bộ lọc ký tự giấu mặt, kẻo gửi lại
// là lưu chữ ⟨U+…⟩) và nói vì sao.
func TestWeb_Source_Create_Errors(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		id, class, silent, limit string // limit rỗng là 2000000
		code                     int
		say                      string
	}{
		"tên quá ngắn":          {id: "a", class: "0", code: http.StatusBadRequest, say: "want 2 to 32 characters"},
		"trùng tên":             {id: "web-1", class: "0", code: http.StatusConflict, say: "already exists"},
		"lớp không số":          {id: "web-2", class: "x", code: http.StatusBadRequest, say: "chọn một lớp thời hạn"},
		"ngưỡng âm":             {id: "web-2", class: "0", silent: "-1m", code: http.StatusBadRequest, say: "ngưỡng im lặng viết như"},
		"hạn mức không số":      {id: "web-2", class: "0", limit: "3 MB", code: http.StatusBadRequest, say: "hạn mức là một số nguyên"},
		"hạn mức âm":            {id: "web-2", class: "0", limit: "-5", code: http.StatusBadRequest, say: "hạn mức là một số nguyên"},
		"chữ có ký tự giấu mặt": {id: "web-2", class: "0", silent: "\u26a0\ufe0f 8m", code: http.StatusBadRequest, say: "ngưỡng im"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if tc.limit == "" {
				tc.limit = "2000000"
			}
			f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{sourceRecord("web-1", 0, -1)}}, nil)
			code, _, doc, body := post(t, f.h, "/sources", url.Values{
				"id": {tc.id}, "parser": {"sshd"}, "timezone": {"UTC"}, "class": {tc.class}, "silent_after": {tc.silent},
				"max_bytes_per_second": {tc.limit},
			})
			if code != tc.code || !strings.Contains(body, tc.say) {
				t.Fatalf("= %d, muốn %d và %q:\n%s", code, tc.code, tc.say, body)
			}
			for name, typed := range map[string]string{"id": tc.id, "silent_after": tc.silent, "max_bytes_per_second": tc.limit} {
				if got := attr(byName(t, doc, "input", "name", name), "value"); got != typed {
					t.Errorf("ô %s = %q, muốn %q", name, got, typed)
				}
			}
			if len(f.store.writes) != 0 {
				t.Errorf("kho bị ghi: %v", f.store.writes)
			}
		})
	}
}

// TestWeb_Source_Revoke: thu hồi xong thì token hiện là đã thu hồi và hết nút; mã lạ là 404.
func TestWeb_Source_Revoke(t *testing.T) {
	t.Parallel()
	record := sourceRecord("web-1", 0, -1)
	record.Identities = append(record.Identities, api.SourceIdentity{Kind: "cert", ID: "cccccccccccc", CreatedAt: record.CreatedAt})
	f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{record}}, nil)
	_, doc, _ := page(t, f.h, "/sources/web-1")
	// Chứng chỉ không có nút: thu hồi nó đi bằng siemctl.
	if got := strings.Count(strings.Join(buttons(t, doc), "|"), "Thu hồi"); got != 1 {
		t.Errorf("số nút thu hồi = %d", got)
	}
	code, location, _, body := post(t, f.h, "/sources/web-1/tokens/abcdef012345/revoke", url.Values{})
	if code != http.StatusSeeOther || location != "/sources/web-1?revoked=1" {
		t.Fatalf("thu hồi = %d %q %s", code, location, body)
	}
	_, doc, body = page(t, f.h, location)
	if !strings.Contains(body, "thu hồi lúc") || strings.Contains(strings.Join(buttons(t, doc), "|"), "Thu hồi") {
		t.Errorf("sau khi thu hồi:\n%s", body)
	}
	if code, _, _, body := post(t, f.h, "/sources/web-1/tokens/ffffffffffff/revoke", url.Values{}); code != http.StatusNotFound {
		t.Errorf("mã lạ = %d %s", code, body)
	}
}

// TestWeb_EvilStrings_T04_Sources: chữ lạ trong dữ liệu của kho (múi giờ, parser, mã, loại hỏng) và chữ người dùng gõ vào
// form chỉ hiện thành chữ.
func TestWeb_EvilStrings_T04_Sources(t *testing.T) {
	t.Parallel()
	for i, value := range evil {
		build := func(v string) sourceFixture {
			r := sourceRecord("web-1", 0, time.Minute)
			r.Parser, r.Timezone, r.Identities[0].ID = v, v, v
			r.Addresses = []api.SourceAddress{{Channel: v, CIDR: v, CreatedAt: r.CreatedAt}}
			senders := []api.UndeclaredSender{{Channel: v, Address: v, LastSeen: *r.LastSeen, Dropped: 1}}
			return newSources(t, admin(), &fakeSources{records: []api.SourceRecord{r}, senders: senders},
				func(context.Context, time.Duration) (map[string]api.SourceErrorCount, error) {
					return map[string]api.SourceErrorCount{"web-1": {Events: 2, Broken: 1, Kind: v}}, nil
				})
		}
		benign := "lanh"
		if strings.ContainsAny(value, "\u2028\u202E\x1b\x00") {
			benign = "lanh\u200B" // trang đổi ký tự giấu mặt thành ⟨U+…⟩; bản lành mang một cái để hình giống nhau
		}
		dirty, clean := build(value), build(benign)
		for _, target := range []string{"/sources", "/sources/web-1"} {
			code, doc, body := page(t, dirty.h, target)
			if code != http.StatusOK {
				t.Fatalf("chuỗi %d, %s = %d %s", i, target, code, body)
			}
			_, plain, _ := page(t, clean.h, target)
			wantInert(t, doc, plain, body)
		}
		// Chữ gõ vào ô, rồi bị từ chối: trả lại đúng trong ô, không thành thẻ hay thuộc tính.
		form := url.Values{"id": {value}, "parser": {"sshd"}, "timezone": {value}, "class": {"x"}, "silent_after": {value}, "max_bytes_per_second": {value}}
		_, _, doc, _ := post(t, clean.h, "/sources", form)
		for _, n := range elements(doc, "input") {
			for _, a := range n.Attr {
				if strings.HasPrefix(a.Key, "on") {
					t.Errorf("chuỗi %d sinh thuộc tính %s trong ô", i, a.Key)
				}
			}
		}
		if len(elements(doc, "script")) != 0 || len(elements(doc, "img")) != 0 {
			t.Errorf("chuỗi %d sinh thẻ từ chữ gõ vào form", i)
		}
	}
}

// TestWeb_Source_Samples: trang nguồn hiện cách gửi theo loại nguồn (token, chứng chỉ, địa chỉ), và bốn tệp mẫu hiện
// đúng từng chữ như tệp bài e2e chạy với collector thật (LLD 10 mục 3.12).
func TestWeb_Source_Samples(t *testing.T) {
	t.Parallel()
	const headHTTP, headPlain, headTLS = "<h3>Bằng token, qua HTTPS</h3>", "<h3>syslog không mã hoá", "<h3>syslog TLS</h3>"
	created := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	token := api.SourceIdentity{Kind: "token", ID: "abcdef012345", CreatedAt: created}
	cert := api.SourceIdentity{Kind: "cert", ID: "0123456789ab", CreatedAt: created}
	revoked := token
	revoked.RevokedAt = new(created.Add(time.Hour))
	address := []api.SourceAddress{{Channel: api.ChannelSyslogTCP, CIDR: "10.0.0.5/32", CreatedAt: created}}

	for name, c := range map[string]struct {
		identities []api.SourceIdentity
		addresses  []api.SourceAddress
		want       []string
	}{
		"chưa có gì":                 {want: []string{headHTTP, headPlain, headTLS}},
		"token":                      {identities: []api.SourceIdentity{token}, want: []string{headHTTP}},
		"chứng chỉ":                  {identities: []api.SourceIdentity{cert}, want: []string{headTLS}},
		"địa chỉ":                    {addresses: address, want: []string{headPlain}},
		"token thu hồi, còn địa chỉ": {identities: []api.SourceIdentity{revoked}, addresses: address, want: []string{headPlain}},
		"token và chứng chỉ":         {identities: []api.SourceIdentity{token, cert}, want: []string{headHTTP, headTLS}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			record := sourceRecord("web-1", 0, -1)
			record.Identities, record.Addresses = c.identities, c.addresses
			f := newSources(t, admin(), &fakeSources{records: []api.SourceRecord{record}}, nil)
			code, doc, body := page(t, f.h, "/sources/web-1")
			if code != http.StatusOK {
				t.Fatalf("trang nguồn = %d %s", code, body)
			}
			for _, heading := range []string{headHTTP, headPlain, headTLS} {
				if got, want := strings.Contains(body, heading), slices.Contains(c.want, heading); got != want {
					t.Errorf("mục %q hiện = %v, muốn %v", heading, got, want)
				}
			}
			// Không dùng text(): nó gộp khoảng trắng, mà thụt dòng của một tệp YAML là nội dung.
			var blocks []string
			for _, pre := range elements(doc, "pre") {
				var raw strings.Builder
				for n := range pre.Descendants() {
					if n.Type == html.TextNode {
						raw.WriteString(n.Data)
					}
				}
				blocks = append(blocks, raw.String())
			}
			for _, sample := range collectors.Samples() {
				if got, want := slices.Contains(blocks, sample.Content), slices.Contains(c.want, headHTTP); got != want {
					t.Errorf("mẫu %s hiện nguyên văn = %v, muốn %v", sample.File, got, want)
				}
			}
		})
	}
}
