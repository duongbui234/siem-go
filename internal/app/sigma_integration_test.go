//go:build integration

package app_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/app"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/contract"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/query"
)

// sigmaLiveID là mã luật Sigma của bài.
const sigmaLiveID = "sigma-11111111-1111-1111-1111-111111111111"

// sigmaAuthor, sigmaReference là ghi công mà DRL 1.1 đòi đi theo mọi kết quả khớp.
const (
	sigmaAuthor    = "Florian Roth (Nextron Systems), phantom"
	sigmaReference = "https://github.com/SigmaHQ/sigma/blob/abc/rules/a.yml"
)

// sigmaLive là tệp một luật dịch từ Sigma, đang canh.
const sigmaLive = `id: ` + sigmaLiveID + `
version: 1
name: Đăng nhập hỏng (Sigma)
author: ` + sigmaAuthor + `
reference: ` + sigmaReference + `
license: DRL-1.1
severity: high
mode: alert
kind: realtime
entity: [user.name]
query: "class_uid=3002 status_id=2"
`

// noDenials là api.Denials cho bài không xét việc bị từ chối.
type noDenials struct{}

// Denied cài api.Denials.
func (noDenials) Denied(context.Context, string, audit.Entry) {}

// noEvents là kho sự kiện của bài chỉ đi đường tức thời: đường đó không đọc kho, nên gọi vào là hỏng to.
type noEvents struct{ detect.EventStore }

// noSignals là nơi ghi tín hiệu nhận rồi bỏ: bài không đọc lại tín hiệu.
type noSignals struct{}

// WriteSignals cài detect.SignalSink.
func (noSignals) WriteSignals(context.Context, []detect.Signal) error { return nil }

// TestSigma_AuthorOnAlert: tên tác giả và bản gốc của luật đi theo tới cảnh báo, tin webhook và REST, và còn nguyên sau
// khi luật đã gỡ (DRL 1.1, ADR-0058). Chạy trên PostgreSQL thật: jobs ghi bằng siem_app và báo qua app.TellAlerts.
// Bài ở gói app vì chỉ gốc ghép được thấy cả detect, api và app.
func TestSigma_AuthorOnAlert(t *testing.T) {
	t.Parallel()
	dsn := testkit.MigratedPostgres(t)
	identity := testkit.InstallPostgres(t, dsn)
	admin := poolOf(t, dsn)
	if _, err := admin.Exec(t.Context(),
		`INSERT INTO siem.notify_channels (name, kind, target) VALUES ('mail', 'email', 'x')`); err != nil {
		t.Fatal(err)
	}
	rule, err := detect.Parse("sigma.yaml", []byte(sigmaLive))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	// write chạy do trong một giao dịch của tài khoản quản trị, như siemctl.
	write := func(do func(tx pgx.Tx) error) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), admin, do); err != nil {
			t.Fatal(err)
		}
	}
	sync := func(opts detect.SyncOptions, files ...detect.Rule) {
		t.Helper()
		write(func(tx pgx.Tx) error {
			_, err := detect.Sync(t.Context(), tx, files, "siemctl", opts)
			return err
		})
	}
	// Gieo để luật canh ngay (sync không cho luật mới vào thẳng chế độ cảnh báo), rồi cho Git nhận nó để còn gỡ được.
	write(func(tx pgx.Tx) error {
		_, err := detect.Seed(t.Context(), tx, []detect.Rule{rule})
		return err
	})
	sync(detect.SyncOptions{}, rule)

	cfg := detect.Config{
		Install: identity, PostgresDSN: testkit.PostgresDSNAs(t, dsn, "siem_app", testkit.PostgresServicePassword),
		Events: noEvents{}, Tell: app.TellAlerts, Signals: noSignals{},
	}
	svc, err := detect.New(t.Context(), cfg, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("detect.New: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close(context.WithoutCancel(t.Context())) })
	// Một lần khớp của matcher: người dùng alice ở nguồn web, hai giờ trước.
	at := time.Now().Add(-2 * time.Hour).Truncate(time.Hour).UTC()
	event := ids.EventID{0xe7, 1}
	row := &query.Row{Time: at}
	row.Values[query.FieldUserName], row.Values[query.FieldSourceID] = "alice", "web"
	row.Values[query.FieldEventID] = hex.EncodeToString(event[:])
	if _, err := svc.Realtime().Apply(t.Context(), []detect.Match{{RuleID: sigmaLiveID, Version: 1, Event: event, Row: row}}); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	store := alert.NewStore(admin)
	list, err := store.List(t.Context(), contract.AllSources(), "", alert.Position{}, 10)
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %d cảnh báo, %v", len(list), err)
	}
	id := list[0].ID

	// Webhook gửi nguyên payload của hộp thư ở trường data, nên tên trong payload là tên người nhận thấy.
	var author, reference string
	if err := admin.QueryRow(t.Context(),
		"SELECT payload->>'rule_author', payload->>'rule_reference' FROM siem.outbox WHERE kind = 'alert'").
		Scan(&author, &reference); err != nil || author != sigmaAuthor || reference != sigmaReference {
		t.Errorf("tin chờ gửi mang %q %q (%v)", author, reference, err)
	}

	h, err := api.NewHandler(api.HandlerConfig{
		Alerts: store, Triage: api.NewTriage(poolOf(t, testkit.PostgresDSNAs(t, dsn, "siem_api", testkit.PostgresServicePassword))),
		Denials: noDenials{},
		Log:     slog.New(slog.DiscardHandler),
		Session: func(*http.Request) (auth.Principal, error) {
			return auth.UserPrincipal(auth.User{Login: "truc-1"}, auth.NewRole(auth.RoleAnalyst, nil, nil, true)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	// rest trả hai trường ghi công của cảnh báo như GET /v1/alerts/{id} trả.
	rest := func(when string) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/alerts/"+id, nil)
		r.Host = "localhost"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var got struct {
			Author    string `json:"rule_author"`
			Reference string `json:"rule_reference"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusOK ||
			got.Author != sigmaAuthor || got.Reference != sigmaReference {
			t.Errorf("%s: GET = %d %s (%v)", when, w.Code, w.Body, err)
		}
	}
	rest("luật đang canh")

	// Gỡ luật: tệp không còn và có -prune. Cảnh báo không đọc ghi công qua bảng luật, nên không mất gì.
	sync(detect.SyncOptions{Prune: true})
	if rules, err := detect.List(t.Context(), admin); err != nil || len(rules) != 0 {
		t.Fatalf("sau khi gỡ còn %d luật (%v)", len(rules), err)
	}
	a, err := store.Get(t.Context(), contract.AllSources(), id)
	if err != nil || a.RuleAuthor != sigmaAuthor || a.RuleReference != sigmaReference {
		t.Errorf("sau khi gỡ: cảnh báo mang %q %q (%v)", a.RuleAuthor, a.RuleReference, err)
	}
	rest("luật đã gỡ")
}
