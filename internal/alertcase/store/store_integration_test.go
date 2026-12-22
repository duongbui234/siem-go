//go:build integration

package store_test

import (
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/mini-siem/internal/alertcase/store"
	"github.com/duongbui234/mini-siem/internal/ids"
	"github.com/duongbui234/mini-siem/internal/platform/logging"
	"github.com/duongbui234/mini-siem/internal/platform/pgdb"
	"github.com/duongbui234/mini-siem/internal/platform/testkit"
	"github.com/duongbui234/mini-siem/internal/tenant"
	"github.com/duongbui234/mini-siem/internal/tenant/tenanttest"
)

// Seam: store trên PostgreSQL thật của lab (LLD 06-7 mục 9), bằng đúng role svc_alertcase.

// alertID là fixture của 06-1 mục 3.3.
const alertID = "b2112e3434e29b0b33c4fd55bbdccb96a972e848b6f0e1d61592ef497eac352b"

func openStore(t *testing.T) *store.Store {
	t.Helper()
	s, _ := openStoreAdmin(t)
	return s
}

// openStoreAdmin trả thêm DSN quản trị, cho test cần dựng trạng thái mà Store không tạo được.
func openStoreAdmin(t *testing.T) (*store.Store, logging.Secret) {
	t.Helper()
	admin := testkit.MigratedPostgres(t)
	pool, err := pgdb.Open(t.Context(), testkit.PostgresDSNAs(t, admin, "svc_alertcase", testkit.PostgresServicePassword))
	if err != nil {
		t.Fatalf("mở pool bằng svc_alertcase: %v", err)
	}
	t.Cleanup(pool.Close)
	return store.New(pool), admin
}

func mustRecord(t *testing.T, s *store.Store, tn tenant.ID, a store.Alert, sig ids.SignalID) {
	t.Helper()
	if _, err := s.Record(t.Context(), tn, a, sig); err != nil {
		t.Fatalf("Record(%s, %s): %v", tn, a.AlertID, err)
	}
}

func sampleAlert() store.Alert {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			panic(err)
		}
		return v
	}
	return store.Alert{
		AlertID:         alertID,
		RuleID:          "ssh-bruteforce",
		RuleVersion:     3,
		RuleName:        "SSH brute force",
		Origin:          "scheduled_rule",
		Severity:        store.SeverityHigh,
		EntityKey:       "ip:45.9.1.2",
		WindowStart:     at("2026-11-25T10:00:00Z"),
		FirstEventTime:  at("2026-11-25T10:00:03.12Z"),
		LastEventTime:   at("2026-11-25T10:01:41Z"),
		EventCount:      12,
		RiskScore:       60,
		SampleEventIDs:  []string{"675b1b9cc1722078e1e30a469d45718f"},
		Fields:          map[string]string{"src_ip": "45.9.1.2"},
		MITRETechniques: []string{"T1110"},
		MITRETactics:    []string{"TA0006"},
		DetectedAt:      at("2026-11-25T10:02:00Z"),
	}
}

// KT-09: hit_count là số lần phát khác nhau, không phải số bản nhận được (06-7 mục 3).
func TestRecord_HitCount_KT09(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	tests := []struct {
		name    string
		tenant  string
		signals []ids.SignalID
		want    []store.Outcome
		hits    int32
	}{
		{
			name: "ba signal_id khác nhau", tenant: "acme",
			signals: []ids.SignalID{{1}, {2}, {3}},
			want:    []store.Outcome{store.Created, store.Merged, store.Merged},
			hits:    3,
		},
		{
			name: "cùng signal_id ba lần", tenant: "globex",
			signals: []ids.SignalID{{1}, {1}, {1}},
			want:    []store.Outcome{store.Created, store.Duplicate, store.Duplicate},
			hits:    1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tn := tenanttest.New(t, tt.tenant)
			for i, sig := range tt.signals {
				got, err := s.Record(t.Context(), tn, sampleAlert(), sig)
				if err != nil || got != tt.want[i] {
					t.Errorf("Record lần %d (%s) = %v, %v; muốn %v", i+1, sig, got, err, tt.want[i])
				}
			}
			got, err := s.List(t.Context(), tn, store.Position{}, 10)
			if err != nil {
				t.Fatalf("List: %v", err)
			}
			if len(got) != 1 || got[0].HitCount != tt.hits {
				t.Errorf("List = %+v, muốn 1 cảnh báo hit_count %d", got, tt.hits)
			}
		})
	}
}

// Lần phát mới của cảnh báo đã có: gộp theo 06-7 mục 3 bước 2 và mục 3.1.
func TestRecord_MergesNewHit(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	acme := tenanttest.New(t, "acme")
	first := sampleAlert()
	first.SampleEventIDs = []string{"e2", "e1"}
	mustRecord(t, s, acme, first, ids.SignalID{1})

	second := sampleAlert()
	second.LastEventTime = first.LastEventTime.Add(5 * time.Minute)
	second.EventCount = 7 // ít hơn lần đầu: giữ 12
	second.RiskScore = 80
	second.MITRETactics = []string{"TA0001", "TA0006"}
	second.SampleEventIDs = []string{"e1"}
	for i := range 25 {
		second.SampleEventIDs = append(second.SampleEventIDs, "n"+strconv.Itoa(i))
	}
	mustRecord(t, s, acme, second, ids.SignalID{2})

	// Lần thứ ba cũ hơn (cửa sổ chạy bù): không kéo last_event_time hay điểm lùi lại.
	third := sampleAlert()
	third.LastEventTime = first.LastEventTime.Add(-time.Hour)
	third.RiskScore = 10
	third.SampleEventIDs = nil
	mustRecord(t, s, acme, third, ids.SignalID{3})

	want := first
	want.HitCount = 3
	want.LastEventTime = second.LastEventTime
	want.RiskScore = 80
	want.MITRETactics = []string{"TA0006", "TA0001"}
	want.SampleEventIDs = []string{
		"e2", "e1", "n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9",
		"n10", "n11", "n12", "n13", "n14", "n15", "n16", "n17",
	}
	got, err := s.List(t.Context(), acme, store.Position{}, 10)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if diff := cmp.Diff([]store.Alert{want}, got, cmpopts.IgnoreFields(store.Alert{}, "CreatedAt", "UpdatedAt"),
		cmpopts.EquateApproxTime(0)); diff != "" {
		t.Errorf("cảnh báo sau ba lần phát (-muốn +nhận):\n%s", diff)
	}
	if !got[0].UpdatedAt.After(got[0].CreatedAt) {
		t.Errorf("updated_at = %v, created_at = %v; muốn updated_at mới hơn", got[0].UpdatedAt, got[0].CreatedAt)
	}
}

// Giới hạn 20 mẫu giữ ngay từ lần phát đầu, không chỉ khi gộp.
func TestRecord_CapsSampleEventIDs(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	acme := tenanttest.New(t, "acme")
	a := sampleAlert()
	a.SampleEventIDs = nil
	for i := range 21 {
		a.SampleEventIDs = append(a.SampleEventIDs, "n"+strconv.Itoa(i))
	}
	mustRecord(t, s, acme, a, ids.SignalID{1})
	got, err := s.List(t.Context(), acme, store.Position{}, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("List = %+v, %v; muốn 1 cảnh báo", got, err)
	}
	if diff := cmp.Diff(a.SampleEventIDs[:20], got[0].SampleEventIDs); diff != "" {
		t.Errorf("sample_event_ids (-muốn +nhận):\n%s", diff)
	}
}

// Cảnh báo chỉ có trường bắt buộc: slice và map nil không được thành NULL (cột NOT NULL).
func TestRecord_NilCollections(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	acme := tenanttest.New(t, "acme")
	a := sampleAlert()
	a.SampleEventIDs, a.Fields, a.MITRETechniques, a.MITRETactics = nil, nil, nil, nil
	mustRecord(t, s, acme, a, ids.SignalID{1})
	mustRecord(t, s, acme, a, ids.SignalID{2})
	got, err := s.List(t.Context(), acme, store.Position{}, 10)
	if err != nil || len(got) != 1 || got[0].HitCount != 2 || len(got[0].Fields) != 0 {
		t.Errorf("List = %+v, %v; muốn 1 cảnh báo hit_count 2, không trường", got, err)
	}
}

// Hai worker cùng nhận một lần phát (rebalance giữa lô): chỉ một bên được đếm.
func TestRecord_ConcurrentSameSignal(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	acme := tenanttest.New(t, "acme")
	const n = 8
	outcomes := make([]store.Outcome, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			var err error
			if outcomes[i], err = s.Record(t.Context(), acme, sampleAlert(), ids.SignalID{1}); err != nil {
				t.Errorf("Record: %v", err)
			}
		})
	}
	wg.Wait()
	count := map[store.Outcome]int{}
	for _, o := range outcomes {
		count[o]++
	}
	if diff := cmp.Diff(map[store.Outcome]int{store.Created: 1, store.Duplicate: n - 1}, count); diff != "" {
		t.Errorf("kết quả %d lần ghi đồng thời (-muốn +nhận):\n%s", n, diff)
	}
}

// Lật trang ra đủ mọi cảnh báo, mới nhất trước, không sót không lặp kể cả khi created_at trùng.
func TestList_Pagination(t *testing.T) {
	t.Parallel()
	s, admin := openStoreAdmin(t)
	acme := tenanttest.New(t, "acme")
	id := func(c string) string { return c + alertID[1:] }
	for i, c := range []string{"1", "2", "3", "4", "5"} {
		a := sampleAlert()
		a.AlertID = id(c)
		mustRecord(t, s, acme, a, ids.SignalID{byte(i)})
	}
	// Ba cảnh báo giữa cùng một created_at; Store không đặt được giá trị này nên dùng quản trị.
	conn, err := pgx.Connect(t.Context(), admin.Reveal())
	if err != nil {
		t.Fatalf("kết nối quản trị: %v", err)
	}
	defer func() { _ = conn.Close(t.Context()) }()
	for c, at := range map[string]string{
		"1": "2026-11-25T10:00:00.000003Z", "2": "2026-11-25T10:00:00.000002Z", "3": "2026-11-25T10:00:00.000002Z",
		"4": "2026-11-25T10:00:00.000002Z", "5": "2026-11-25T10:00:00.000001Z",
	} {
		if _, err := conn.Exec(t.Context(), "UPDATE alertcase.alerts SET created_at = $1::text::timestamptz WHERE alert_id = $2", at, id(c)); err != nil {
			t.Fatalf("đặt created_at: %v", err)
		}
	}

	var got []string
	var pos store.Position
	for range 10 {
		page, err := s.List(t.Context(), acme, pos, 2)
		if err != nil {
			t.Fatalf("List sau %+v: %v", pos, err)
		}
		if len(page) == 0 {
			break
		}
		for _, a := range page {
			got = append(got, a.AlertID[:1])
		}
		last := page[len(page)-1]
		pos = store.Position{CreatedAt: last.CreatedAt, AlertID: last.AlertID}
	}
	if diff := cmp.Diff([]string{"1", "4", "3", "2", "5"}, got); diff != "" {
		t.Errorf("thứ tự qua các trang (-muốn +nhận):\n%s", diff)
	}
}

// F-03: cùng alert_id ở hai tenant là hai cảnh báo riêng; mỗi tenant chỉ thấy của mình.
func TestList_OtherTenantInvisible_F03(t *testing.T) {
	t.Parallel()
	s := openStore(t)
	acme, globex := tenanttest.New(t, "acme"), tenanttest.New(t, "globex")
	a, g := sampleAlert(), sampleAlert()
	g.RuleName = "của globex"
	mustRecord(t, s, acme, a, ids.SignalID{1})
	mustRecord(t, s, globex, g, ids.SignalID{1})

	for tn, want := range map[tenant.ID]string{acme: a.RuleName, globex: g.RuleName} {
		got, err := s.List(t.Context(), tn, store.Position{}, 10)
		if err != nil || len(got) != 1 || got[0].RuleName != want || got[0].HitCount != 1 {
			t.Errorf("List(%s) = %+v, %v; muốn đúng 1 cảnh báo %q", tn, got, err, want)
		}
	}
	if got, err := s.List(t.Context(), tenanttest.New(t, "initech"), store.Position{}, 10); err != nil || len(got) != 0 {
		t.Errorf("List(initech) = %+v, %v; muốn rỗng", got, err)
	}
	if _, err := s.List(t.Context(), tenant.ID{}, store.Position{}, 10); !errors.Is(err, store.ErrNoTenant) {
		t.Errorf("List(tenant rỗng) = %v, muốn ErrNoTenant", err)
	}
	if _, err := s.Record(t.Context(), tenant.ID{}, a, ids.SignalID{2}); !errors.Is(err, store.ErrNoTenant) {
		t.Errorf("Record(tenant rỗng) = %v, muốn ErrNoTenant", err)
	}
}
