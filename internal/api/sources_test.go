package api_test

import (
	"context"
	"encoding/json"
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
)

// Đường REST của nguồn: api.Handler → api.SourceDesk thật → kho giả. Trang dùng chung bàn làm việc này và có bài riêng
// ở gói web; kho thật có bài ở gói app.

// fakeSourceStore là api.SourceStore giả: ghi lại lời gọi và trả lỗi đã đặt.
type fakeSourceStore struct {
	records []api.SourceRecord
	calls   []string
	err     error // lỗi của mọi việc ghi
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

// sourcesHandler dựng cổng có kho nguồn f, người gọi là who.
func sourcesHandler(t *testing.T, f *fakeSourceStore, who auth.Principal, denials *fakeDenials) http.Handler {
	t.Helper()
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: &fakeStore{}, Triage: &fakeStore{}, Sources: api.NewSourceDesk(f, nil, denials), Denials: denials,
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

// TestSources_Create: silent_after vắng là ngưỡng mặc định, "" là không canh; thân sai là 400 và không tới kho; chỉ người
// có sources.write mới tạo được.
func TestSources_Create(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ body, want string }{
		"vắng ngưỡng": {
			`{"id":"web-1","parser":"sshd"}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:8m0s}",
		},
		"không canh": {
			`{"id":"web-1","parser":"sshd","timezone":"Asia/Ho_Chi_Minh","storage_class":1,"silent_after":""}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:Asia/Ho_Chi_Minh StorageClass:1 SilentAfter:0s}",
		},
		"ngưỡng riêng": {
			`{"id":"web-1","parser":"sshd","silent_after":"38h"}`,
			"create by qt-1: {ID:web-1 Parser:sshd Timezone:UTC StorageClass:0 SilentAfter:38h0m0s}",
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
	for _, bad := range []string{``, `{"id":"web-1","x":1}`, `{"id":"web-1","silent_after":"mãi"}`, `{"id":"web-1","silent_after":"-1m"}`} {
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
