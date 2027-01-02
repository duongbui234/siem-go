package api_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
)

// Đường REST của nguồn: api.Handler → api.SourceDesk thật → kho giả. Trang dùng chung bàn làm việc này và có bài riêng
// ở gói web; kho thật có bài ở gói app.

// fakeSourceStore là api.SourceStore giả: ghi lại lời gọi và trả lỗi đã đặt.
type fakeSourceStore struct {
	records []api.SourceRecord
	calls   []string
	err     error // lỗi của mọi việc ghi
	unknown []api.UndeclaredSender
}

// Options cài api.SourceStore.
func (f *fakeSourceStore) Options(context.Context) (api.SourceOptions, error) {
	return api.SourceOptions{Parsers: []string{"sshd"}, Classes: map[int]int{0: 30}, DefaultSilentAfter: 8 * time.Minute}, nil
}

// Sources cài api.SourceStore.
func (f *fakeSourceStore) Sources(context.Context) ([]api.SourceRecord, error) {
	return slices.Clone(f.records), nil
}

// Create cài api.SourceStore.
func (f *fakeSourceStore) Create(_ context.Context, by api.Caller, in api.SourceSettings) error {
	f.calls = append(f.calls, fmt.Sprintf("create by %s: %+v", by.Actor, in))
	return f.err
}

// Update cài api.SourceStore.
func (f *fakeSourceStore) Update(context.Context, api.Caller, api.SourceSettings, api.SourceSettings) error {
	f.calls = append(f.calls, "update")
	return f.err
}

// CreateToken cài api.SourceStore.
func (f *fakeSourceStore) CreateToken(context.Context, api.Caller, string, int) (string, string, error) {
	f.calls = append(f.calls, "token")
	return "sgo_x", "abcdef012345", f.err
}

// RevokeToken cài api.SourceStore.
func (f *fakeSourceStore) RevokeToken(_ context.Context, by api.Caller, id, short string) error {
	f.calls = append(f.calls, "revoke by "+by.Actor+": "+id+" "+short)
	return f.err
}

// AddAddress cài api.SourceStore.
func (f *fakeSourceStore) AddAddress(_ context.Context, by api.Caller, id, channel, cidr string) error {
	f.calls = append(f.calls, "address add by "+by.Actor+": "+id+" "+channel+" "+cidr)
	return f.err
}

// RemoveAddress cài api.SourceStore.
func (f *fakeSourceStore) RemoveAddress(_ context.Context, by api.Caller, id, channel, cidr string) error {
	f.calls = append(f.calls, "address remove by "+by.Actor+": "+id+" "+channel+" "+cidr)
	return f.err
}

// Undeclared cài api.SourceStore.
func (f *fakeSourceStore) Undeclared(context.Context) ([]api.UndeclaredSender, error) {
	return slices.Clone(f.unknown), f.err
}

// WeakSources cài api.SourceStore: nguồn có ít nhất một địa chỉ trong records.
func (f *fakeSourceStore) WeakSources(context.Context) ([]string, error) {
	var out []string
	for _, r := range f.records {
		if len(r.Addresses) > 0 {
			out = append(out, r.ID)
		}
	}
	return out, f.err
}

// sourcesHandler dựng cổng có kho nguồn f, người gọi là who.
func sourcesHandler(t *testing.T, f *fakeSourceStore, who auth.Principal, denials *fakeDenials) http.Handler {
	t.Helper()
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: &fakeStore{}, Triage: &fakeStore{}, Sources: api.NewSourceDesk(f, nil, 300, denials), Denials: denials,
		Log:     slog.New(slog.DiscardHandler),
		Session: func(*http.Request) (auth.Principal, error) { return who, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestSources_List: người chỉ xem vài nguồn chỉ nhận nguồn đó; không phản hồi nào mang token.
func TestSources_List(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	f := &fakeSourceStore{records: []api.SourceRecord{
		{
			ID: "bastion", Parser: "sshd", Timezone: "UTC", SilentAfter: 8 * time.Minute,
			CreatedAt: at, LastSeen: &at, Batches: 5, Unnamed: 2,
			Identities: []api.SourceIdentity{{Kind: "token", ID: "abcdef012345", CreatedAt: at}},
		},
		{ID: "web-1", Parser: "sshd", Timezone: "UTC", CreatedAt: at},
	}}
	for name, tc := range map[string]struct {
		who  auth.Principal
		want []string
	}{
		"mọi nguồn": {builtin("truc-1", auth.RoleAnalyst), []string{"bastion", "web-1"}},
		"một nguồn": {limited("truc-2", auth.RoleAnalyst), []string{"bastion"}},
	} {
		w := ruleRequest(t, sourcesHandler(t, f, tc.who, &fakeDenials{}), http.MethodGet, "/v1/sources", "")
		var out struct{ Sources []map[string]any }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK {
			t.Fatalf("%s: GET = %d %s", name, w.Code, w.Body)
		}
		var ids []string
		for _, s := range out.Sources {
			ids = append(ids, s["id"].(string))
		}
		if diff := cmp.Diff(tc.want, ids); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", name, diff)
		}
		first := out.Sources[0]
		if first["silent_after"] != "8m0s" || first["batches_7d"] != 5.0 || first["unnamed_batches_7d"] != 2.0 ||
			first["last_seen"] != "2026-12-28T09:00:00Z" {
			t.Errorf("%s: nguồn đầu = %v", name, first)
		}
		if _, has := first["errors_24h"]; has {
			t.Errorf("%s: không có kho sự kiện mà vẫn có errors_24h: %v", name, first)
		}
	}
}

// TestSources_List_Counts: errors_24h mang hai số tách nhau, và no_class có mặt cả khi bằng 0 để bên đọc không phải đoán
// (ADR-0050).
func TestSources_List_Counts(t *testing.T) {
	t.Parallel()
	f := &fakeSourceStore{records: []api.SourceRecord{{ID: "bastion", Parser: "sshd"}, {ID: "web-1", Parser: "sshd"}}}
	counts := func(context.Context, time.Duration) (map[string]api.SourceErrorCount, error) {
		return map[string]api.SourceErrorCount{"bastion": {Events: 10, Broken: 1, NoClass: 4, Kind: "syntax"}}, nil
	}
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: &fakeStore{}, Triage: &fakeStore{}, Sources: api.NewSourceDesk(f, counts, 300, &fakeDenials{}), Denials: &fakeDenials{},
		Log:     slog.New(slog.DiscardHandler),
		Session: func(*http.Request) (auth.Principal, error) { return builtin("truc-1", auth.RoleAnalyst), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	w := ruleRequest(t, h, http.MethodGet, "/v1/sources", "")
	var out struct {
		Sources []struct {
			Errors json.RawMessage `json:"errors_24h"`
		}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Sources) != 2 {
		t.Fatalf("GET = %d %s", w.Code, w.Body)
	}
	for i, want := range []string{`{"events":10,"broken":1,"no_class":4,"kind":"syntax"}`, `{"events":0,"broken":0,"no_class":0}`} {
		if got := string(out.Sources[i].Errors); got != want {
			t.Errorf("errors_24h của nguồn %d = %s, muốn %s", i, got, want)
		}
	}
}

// TestSources_List_Quota: danh sách mang hạn mức, số lần chạm, và hạn mức đổi ra sự kiện mỗi giây, tính bằng cỡ dòng thật của
// nguồn; nguồn chưa gửi gì, hay kho không trả lời, thì tính bằng cỡ dòng mà bản cài khai (300 byte ở đây).
func TestSources_List_Quota(t *testing.T) {
	t.Parallel()
	f := &fakeSourceStore{records: []api.SourceRecord{
		{ID: "bastion", MaxBytesPerSecond: 3_000_000, QuotaHits: 17, QuotaDropped: 240},
		{ID: "web-1", MaxBytesPerSecond: 2_000_000},
	}}
	counts := map[string]api.SourceErrorCount{"bastion": {Events: 10, LineBytes: 145}}
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"đo được cỡ dòng": {want: "bastion 3000000 21000 17 240, web-1 2000000 6700 0 0"},
		"kho chết":        {err: errors.New("down"), want: "bastion 3000000 10000 17 240, web-1 2000000 6700 0 0"},
	} {
		desk := api.NewSourceDesk(f, func(context.Context, time.Duration) (map[string]api.SourceErrorCount, error) {
			return counts, tc.err
		}, 300, &fakeDenials{})
		list, err := desk.List(t.Context(), api.Caller{Scope: contract.AllSources()})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, s := range list {
			got = append(got, fmt.Sprintf("%s %d %d %d %d", s.ID, s.MaxBytesPerSecond, s.ApproxEPS, s.QuotaHits, s.QuotaDropped))
		}
		if joined := strings.Join(got, ", "); joined != tc.want {
			t.Errorf("%s:\n  có   %s\n  muốn %s", name, joined, tc.want)
		}
	}
}

// TestSources_Create: silent_after vắng là ngưỡng mặc định, "" là không canh; thân sai là 400 và không tới kho; chỉ người
// có sources.write mới tạo được.
func TestSources_Create(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ body, want string }{
		"vắng ngưỡng": {
			`{"id":"web-1","parser":"sshd"}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:8m0s NoMask:false MaxBytesPerSecond:0}",
		},
		"không canh": {
			`{"id":"web-1","parser":"sshd","timezone":"Asia/Ho_Chi_Minh","storage_class":1,"silent_after":""}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:Asia/Ho_Chi_Minh StorageClass:1 SilentAfter:0s NoMask:false MaxBytesPerSecond:0}",
		},
		"tắt che bí mật": {
			`{"id":"web-1","parser":"sshd","mask_secrets":false}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:8m0s NoMask:true MaxBytesPerSecond:0}",
		},
		"hạn mức riêng": {
			`{"id":"web-1","parser":"sshd","max_bytes_per_second":3000000}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:8m0s NoMask:false MaxBytesPerSecond:3000000}",
		},
		"ngưỡng riêng": {
			`{"id":"web-1","parser":"sshd","silent_after":"38h"}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:38h0m0s NoMask:false MaxBytesPerSecond:0}",
		},
	} {
		f := &fakeSourceStore{}
		w := ruleRequest(t, sourcesHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{}), http.MethodPost, "/v1/sources", tc.body)
		if w.Code != http.StatusCreated || strings.TrimSpace(w.Body.String()) != `{"id":"web-1"}` {
			t.Errorf("%s: POST = %d %s", name, w.Code, w.Body)
		}
		if diff := cmp.Diff([]string{tc.want}, f.calls); diff != "" {
			t.Errorf("%s (-muốn +nhận):\n%s", name, diff)
		}
	}

	f := &fakeSourceStore{}
	h := sourcesHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{})
	for _, bad := range []string{
		``, `{"id":"web-1","x":1}`, `{"id":"web-1","silent_after":"mãi"}`, `{"id":"web-1","silent_after":"-1m"}`,
		`{"id":"web-1","max_bytes_per_second":0}`, `{"id":"web-1","max_bytes_per_second":"3MB"}`,
	} {
		wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/sources", bad), http.StatusBadRequest, "invalid-parameter")
	}
	if len(f.calls) != 0 {
		t.Errorf("thân sai vẫn tới kho: %v", f.calls)
	}
	f.err = api.ErrSourceExists
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/sources", `{"id":"web-1","parser":"sshd"}`), http.StatusConflict, "conflict")

	f, denials := &fakeSourceStore{}, &fakeDenials{}
	h = sourcesHandler(t, f, builtin("truc-1", auth.RoleAnalyst), denials)
	wantProblem(t, ruleRequest(t, h, http.MethodPost, "/v1/sources", `{"id":"web-1","parser":"sshd"}`), http.StatusForbidden, "forbidden")
	if len(f.calls) != 0 || len(denials.got) != 1 || denials.got[0].Action != api.ActionSourceCreate {
		t.Errorf("kho %v, từ chối %+v", f.calls, denials.got)
	}
}

// TestSources_Revoke: thu hồi trả 204; token không thuộc nguồn là 404; không có đường REST nào cấp token.
func TestSources_Revoke(t *testing.T) {
	t.Parallel()
	f := &fakeSourceStore{}
	h := sourcesHandler(t, f, builtin("qt-1", auth.RoleAdmin), &fakeDenials{})
	if w := ruleRequest(t, h, http.MethodDelete, "/v1/sources/web-1/tokens/abcdef012345", ""); w.Code != http.StatusNoContent {
		t.Errorf("DELETE = %d %s", w.Code, w.Body)
	}
	if diff := cmp.Diff([]string{"revoke by qt-1: web-1 abcdef012345"}, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}
	f.err = api.ErrNoIdentity
	wantProblem(t, ruleRequest(t, h, http.MethodDelete, "/v1/sources/web-1/tokens/abcdef012345", ""), http.StatusNotFound, "not-found")

	f.calls = nil
	if w := ruleRequest(t, h, http.MethodPost, "/v1/sources/web-1/tokens", "{}"); w.Code != http.StatusNotFound {
		t.Errorf("cấp token qua REST = %d %s", w.Code, w.Body)
	}
	if len(f.calls) != 0 {
		t.Errorf("kho bị gọi: %v", f.calls)
	}
}

// TestSources_WeakIdentity_T35: REST nói nguồn nào có địa chỉ syslog không mã hoá, rằng đó là danh tính yếu và cổng đó
// không mã hoá. Chỉ người xem mọi nguồn khai, bỏ khai và thấy địa chỉ lạ (chúng chưa thuộc nguồn nào); Weak chỉ trả
// nguồn trong phạm vi người hỏi.
func TestSources_WeakIdentity_T35(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 29, 9, 0, 0, 0, time.UTC)
	declared := []api.SourceAddress{{Channel: api.ChannelSyslogTCP, CIDR: "10.0.0.1/32", CreatedAt: at}}
	f := &fakeSourceStore{
		records: []api.SourceRecord{
			{ID: "bastion", Addresses: declared},
			{ID: "web-1", Addresses: declared},
			{ID: "web-2"},
		},
		unknown: []api.UndeclaredSender{{Channel: api.ChannelSyslogUDP, Address: "192.0.2.1", LastSeen: at, Dropped: 3}},
	}
	w := ruleRequest(t, sourcesHandler(t, f, builtin("truc-1", auth.RoleAnalyst), &fakeDenials{}), http.MethodGet, "/v1/sources", "")
	var out struct{ Sources []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusOK || len(out.Sources) != 3 {
		t.Fatalf("GET = %d %s", w.Code, w.Body)
	}
	wantAddress := []any{map[string]any{
		"channel": "syslog_tcp", "cidr": "10.0.0.1/32", "created_at": "2026-12-29T09:00:00Z", "encrypted": false,
	}}
	if diff := cmp.Diff(wantAddress, out.Sources[0]["addresses"]); diff != "" || out.Sources[0]["weak_identity"] != true {
		t.Errorf("nguồn có địa chỉ = %v\n%s", out.Sources[0], diff)
	}
	for _, key := range []string{"addresses", "weak_identity"} {
		if _, has := out.Sources[2][key]; has {
			t.Errorf("nguồn không khai địa chỉ mà có %q: %v", key, out.Sources[2])
		}
	}

	denials := &fakeDenials{}
	desk := api.NewSourceDesk(f, nil, 300, denials)
	all := api.Caller{Principal: builtin("qt-1", auth.RoleAdmin)}
	some := api.Caller{Principal: limited("truc-2", auth.RoleAdmin)}
	ctx := t.Context()
	weak, err := desk.Weak(ctx, some, []string{"bastion", "web-1", "web-2"})
	if err != nil || !slices.Equal(weak, []string{"bastion"}) {
		t.Errorf("Weak của người chỉ xem bastion = %v, %v", weak, err)
	}
	if weak, err = desk.Weak(ctx, all, []string{"web-2", "web-1"}); err != nil || !slices.Equal(weak, []string{"web-1"}) {
		t.Errorf("Weak = %v, %v", weak, err)
	}
	if got, err := desk.Undeclared(ctx, some); err != nil || got != nil {
		t.Errorf("người bị giới hạn thấy địa chỉ lạ: %v %v", got, err)
	}
	if got, err := desk.Undeclared(ctx, all); err != nil || len(got) != 1 || got[0].Address != "192.0.2.1" {
		t.Errorf("Undeclared = %v, %v", got, err)
	}

	status := func(err error) int {
		if refused, ok := errors.AsType[*api.Refused](err); ok {
			return refused.Status()
		}
		return 0
	}
	f.calls = nil
	if err := desk.AddAddress(ctx, some, "bastion", api.ChannelSyslogTCP, "10.0.0.2"); status(err) != http.StatusForbidden {
		t.Errorf("người bị giới hạn khai được địa chỉ: %v", err)
	}
	if err := desk.RemoveAddress(ctx, some, "bastion", api.ChannelSyslogTCP, "10.0.0.1/32"); status(err) != http.StatusForbidden {
		t.Errorf("người bị giới hạn bỏ khai được địa chỉ: %v", err)
	}
	if len(f.calls) != 0 || len(denials.got) != 2 {
		t.Errorf("lời gọi tới kho = %v, dòng từ chối = %d", f.calls, len(denials.got))
	}
	if err := desk.AddAddress(ctx, all, "bastion", api.ChannelSyslogTCP, "10.0.0.2"); err != nil {
		t.Fatal(err)
	}
	if err := desk.RemoveAddress(ctx, all, "bastion", api.ChannelSyslogTCP, "10.0.0.1/32"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"address add by qt-1: bastion syslog_tcp 10.0.0.2",
		"address remove by qt-1: bastion syslog_tcp 10.0.0.1/32",
	}
	if diff := cmp.Diff(want, f.calls); diff != "" {
		t.Errorf("lời gọi (-muốn +nhận):\n%s", diff)
	}
	for stored, wantStatus := range map[error]int{
		api.ErrAddressExists: http.StatusConflict, api.ErrNoAddress: http.StatusNotFound,
	} {
		f.err = stored
		if err := desk.AddAddress(ctx, all, "bastion", api.ChannelSyslogTCP, "10.0.0.2"); status(err) != wantStatus {
			t.Errorf("%v: %v, muốn %d", stored, err, wantStatus)
		}
	}
}
