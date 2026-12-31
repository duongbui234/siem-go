package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// Seam: trang việc cần làm qua GET /v1/todo (LLD 13 mục 3.10), trên một HealthStore giả.

// fakeHealthStore là api.HealthStore trả số dựng sẵn và đếm số lần bị hỏi việc cần làm.
type fakeHealthStore struct {
	todo  api.TodoFacts
	err   error
	asked int
}

// Health cài api.HealthStore; bài ở tệp này không đọc nó.
func (f *fakeHealthStore) Health(context.Context) (api.HealthSnapshot, error) {
	return api.HealthSnapshot{}, f.err
}

// Todo cài api.HealthStore.
func (f *fakeHealthStore) Todo(context.Context) (api.TodoFacts, error) {
	f.asked++
	return f.todo, f.err
}

// getTodo gọi GET path với một người xem, trên một cổng đọc từ store.
func getTodo(t *testing.T, store api.HealthStore, path string) *httptest.ResponseRecorder {
	t.Helper()
	who := auth.UserPrincipal(auth.User{Login: "xem-1"}, auth.NewRole(auth.RoleViewer, nil, nil, true))
	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: &fakeStore{}, Triage: &fakeStore{}, Denials: &fakeDenials{}, Log: slog.New(slog.DiscardHandler),
		Health:  api.NewHealthDesk(store, install.Single),
		Session: func(*http.Request) (auth.Principal, error) { return who, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newRequest(t, http.MethodGet, path, nil))
	return w
}

// todoKeys trả tên các việc trong thân trả lời w.
func todoKeys(t *testing.T, w *httptest.ResponseRecorder) []string {
	t.Helper()
	var body struct {
		Items []api.TodoItem `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("thân trả lời %q: %v", w.Body, err)
	}
	keys := []string{}
	for _, item := range body.Items {
		keys = append(keys, item.Key)
		if item.Title == "" || item.Detail == "" {
			t.Errorf("việc %q thiếu tiêu đề hay lời giải thích: %+v", item.Key, item)
		}
		if item.Warning != (item.Key == "offsite-backup") {
			t.Errorf("việc %q: warning = %t", item.Key, item.Warning)
		}
	}
	return keys
}

// TestTodo_Items: mỗi việc hiện đúng khi trạng thái của nó chưa xong và biến mất khi xong. Nguồn thử của siem-go, log
// giả của bản thử và nguồn chưa gửi gì đều không phải "đã nối nguồn đầu tiên".
func TestTodo_Items(t *testing.T) {
	t.Parallel()
	seen := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	done := api.TodoFacts{
		Backup:  install.BackupPlaces{Database: true, Events: true},
		Sources: []api.HealthSource{{ID: "bastion", LastSeen: &seen}},
		Lists:   1, FromLibrary: 1,
	}
	for _, tc := range []struct {
		name string
		set  func(*api.TodoFacts)
		want []string
	}{
		{"đã xong hết", func(*api.TodoFacts) {}, []string{}},
		{
			"bản vừa cài",
			func(f *api.TodoFacts) { *f = api.TodoFacts{IdleRules: 28} },
			[]string{"offsite-backup", "first-source", "blocklist", "idle-rules"},
		},
		{"thiếu chỗ cho sự kiện", func(f *api.TodoFacts) { f.Backup.Events = false }, []string{"offsite-backup"}},
		{"thiếu chỗ cho PostgreSQL", func(f *api.TodoFacts) { f.Backup.Database = false }, []string{"offsite-backup"}},
		{
			"chỉ có nguồn thử, log giả và nguồn chưa gửi",
			func(f *api.TodoFacts) {
				f.Sources = []api.HealthSource{{ID: "smoke", LastSeen: &seen}, {ID: install.DemoSource, LastSeen: &seen}, {ID: "moi-tao"}}
			},
			[]string{"first-source"},
		},
		{"còn luật chỉ ghi nhận", func(f *api.TodoFacts) { f.IdleRules = 1 }, []string{"idle-rules"}},
		{"chưa thêm luật nào từ kho", func(f *api.TodoFacts) { f.FromLibrary = 0 }, []string{"idle-rules"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			facts := done
			tc.set(&facts)
			w := getTodo(t, &fakeHealthStore{todo: facts}, "/v1/todo")
			if w.Code != http.StatusOK {
				t.Fatalf("GET /v1/todo = %d %s", w.Code, w.Body)
			}
			if got := todoKeys(t, w); !slices.Equal(got, tc.want) {
				t.Errorf("việc = %q, muốn %q", got, tc.want)
			}
		})
	}
}

// TestTodo_IdleRules: kho luật chưa được dùng thì việc về luật dẫn tới /library và vẫn kể số luật đang nằm yên; đã thêm
// luật từ kho thì dẫn tới /rules. Một khoá cho cả hai (ADR-0066).
func TestTodo_IdleRules(t *testing.T) {
	t.Parallel()
	seen := time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name              string
		idle, fromLibrary int
		page, detail      string
	}{
		{"kho chưa dùng, còn luật nằm yên", 28, 0, "/library", "Ngoài ra 28 luật"},
		{"kho chưa dùng, không luật nào nằm yên", 0, 0, "/library", "từng cái."},
		{"đã dùng kho, còn luật nằm yên", 3, 2, "/rules", "3 luật đang chỉ ghi nhận"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			facts := api.TodoFacts{
				Backup:  install.BackupPlaces{Database: true, Events: true},
				Sources: []api.HealthSource{{ID: "bastion", LastSeen: &seen}},
				Lists:   1, IdleRules: tc.idle, FromLibrary: tc.fromLibrary,
			}
			w := getTodo(t, &fakeHealthStore{todo: facts}, "/v1/todo")
			var body struct {
				Items []api.TodoItem `json:"items"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatalf("thân trả lời %q: %v", w.Body, err)
			}
			if len(body.Items) != 1 || body.Items[0].Key != "idle-rules" || body.Items[0].Page != tc.page ||
				!strings.Contains(body.Items[0].Detail, tc.detail) {
				t.Errorf("việc = %+v, muốn idle-rules tới %s có câu %q", body.Items, tc.page, tc.detail)
			}
		})
	}
}

// TestTodo_Refused: tham số lạ bị từ chối trước khi chạm kho; kho hỏng thì 503 và không lộ lỗi bên trong.
func TestTodo_Refused(t *testing.T) {
	t.Parallel()
	store := &fakeHealthStore{}
	if w := getTodo(t, store, "/v1/todo?dismiss=offsite-backup"); w.Code != http.StatusBadRequest || store.asked != 0 {
		t.Errorf("tham số lạ = %d %s, kho bị hỏi %d lần", w.Code, w.Body, store.asked)
	}
	down := &fakeHealthStore{err: fmt.Errorf("dial tcp 10.0.0.7:5432: %w", context.DeadlineExceeded)}
	if w := getTodo(t, down, "/v1/todo"); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "10.0.0.7") {
		t.Errorf("kho hỏng = %d %s", w.Code, w.Body)
	}
}
