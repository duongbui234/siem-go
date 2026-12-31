package web_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	platforminstall "github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/web"
)

// fakeHealth là api.HealthStore trả số dựng sẵn.
type fakeHealth struct {
	snapshot api.HealthSnapshot
	todo     api.TodoFacts
	err      error
}

// Health cài api.HealthStore.
func (f fakeHealth) Health(context.Context) (api.HealthSnapshot, error) { return f.snapshot, f.err }

// Todo cài api.HealthStore.
func (f fakeHealth) Todo(context.Context) (api.TodoFacts, error) { return f.todo, f.err }

// noHealth là bàn đọc sức khoẻ cho những bài không nói về nó.
func noHealth() *api.HealthDesk { return api.NewHealthDesk(fakeHealth{}, platforminstall.Single) }

// newHealth dựng cổng có trang sức khoẻ cho who, đọc từ store, trên bản cài kiểu profile.
func newHealth(t *testing.T, who auth.Principal, store api.HealthStore, profile platforminstall.Profile) (*api.Handler, *fakeDenials) {
	t.Helper()
	denials := &fakeDenials{}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	sessions := &fakeAuth{sessions: map[logging.Secret]auth.Principal{"token-cu": who}}
	site, err := web.New(web.Config{
		Dashboards: &fakeDashboards{}, Coverage: noCoverage(),
		Auth: sessions, Alerts: &fakeAlerts{}, Triage: &fakeTriage{}, History: &fakeHistory{}, Searches: &fakeSearches{},
		Rules: api.NewRuleDesk(&fakeRules{}, nil, denials), Exceptions: noExceptions(), Sources: noSources(), Parsers: noParsers(),
		Health: api.NewHealthDesk(store, profile), People: noPeople(), Channels: noChannels(), Feeds: noFeeds(), Chain: noChain{},
		InstallID: install, Metrics: prometheus.NewRegistry(), Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := api.NewHandler(api.HandlerConfig{Web: site, Alerts: emptyStore{}, Triage: emptyStore{}, Denials: denials, Log: log})
	if err != nil {
		t.Fatal(err)
	}
	return h, denials
}

// healthyJob là một việc vừa chạy tốt, mỗi period một lần.
func healthyJob(name string, period time.Duration) api.HealthJob {
	return api.HealthJob{Name: name, Period: period, Age: period / 2, LastOK: time.Now().Add(-period / 2)}
}

// fullSnapshot là một bản cài đang chạy: có sự cố, hàng đợi, đĩa, đối soát, hai nguồn và hai luật.
func fullSnapshot() api.HealthSnapshot {
	now := time.Now()
	perDay, kafkaFree := 1.5e9, int64(20e9)
	seen, stale := now.Add(-time.Minute), now.Add(-3*time.Hour)
	disk := healthyJob("disk-check", 5*time.Minute)
	return api.HealthSnapshot{
		At:    now,
		Watch: healthyJob("issues", 30*time.Second), Store: disk, Broker: healthyJob("store-check", time.Minute),
		Queue: healthyJob("queue-check", time.Minute), Reconcile: healthyJob("reconcile", 5*time.Minute),
		Issues: []api.HealthIssue{
			{Key: "disk-low", Urgent: true, Summary: "còn 3 GB trên ổ của kho", OpenedAt: now.Add(-time.Hour)},
			{Key: "source-silent:bastion", Summary: "nguồn bastion im từ 01:00", OpenedAt: now.Add(-time.Hour)},
			{Key: "source-silent:many", Summary: "3 nguồn cùng im lặng: bastion, web-01, kho-hang", OpenedAt: now.Add(-time.Hour)},
		},
		Queues: []api.HealthQueue{
			{Name: "events.raw", Measured: true, Ratio: 0.125},
			{Name: "events.norm"},
		},
		Through:    now.Add(-2 * time.Minute),
		Disk:       &api.HealthDisk{Size: 40e9, Free: 3e9, Days: 90, PerDay: &perDay, KafkaFree: &kafkaFree},
		Reconciled: &api.HealthReconcile{Excused: 7, CheckedTo: now.Add(-5 * time.Minute)},
		Sources: []api.HealthSource{
			{ID: "bastion", LastSeen: &stale, Longest: 26 * time.Hour, SilentAfter: 8 * time.Minute},
			{ID: "kho-hang", SilentAfter: 8 * time.Minute},
			{ID: "web-01", LastSeen: &seen, Longest: 4 * time.Minute, SilentAfter: 8 * time.Minute},
		},
		Rules: map[string]detect.Health{
			"do-mat-khau": {State: detect.HealthOK},
			"quet-cong": {
				State: detect.HealthBroken, Error: "limit-memory", ErrorSince: now.Add(-10 * time.Minute),
				Gaps: []detect.HealthGap{{Cause: "broken", From: now.Add(-10 * time.Minute), To: now}},
			},
		},
		Certs: []api.HealthCert{
			{Port: "ingest_http", NotAfter: now.Add(300 * 24 * time.Hour), Left: 300 * 24 * time.Hour, Age: time.Minute},
			{
				Port: "syslog_tls", NotAfter: now.Add(10*24*time.Hour + time.Hour), Left: 10*24*time.Hour + time.Hour, Age: time.Hour,
				Problem: "ingest-1: certificate x and private key y: tls: private key does not match public key",
			},
		},
		AuditExport: api.HealthJob{Name: "audit-export", Period: 15 * time.Second, LastOK: now},
		AuditCopy:   &api.HealthAuditCopy{Seq: 1190, Waiting: 14, Place: "same-host"},
		Jobs: []api.HealthJob{
			disk,
			{Name: "retention-check", Period: 24 * time.Hour, Age: time.Hour, LastOK: now.Add(-time.Hour), Crashes: 2},
			{Name: "archive", Period: time.Hour},
		},
	}
}

// sectionText trả chữ của phần mang id trên trang, hay làm hỏng bài khi không có phần đó.
func sectionText(t *testing.T, h http.Handler, id string) string {
	t.Helper()
	code, doc, body := page(t, h, "/health")
	if code != http.StatusOK {
		t.Fatalf("/health = %d %s", code, body)
	}
	for _, section := range elements(doc, "section") {
		if attr(section, "id") == id {
			return text(section)
		}
	}
	t.Fatalf("trang không có phần %q:\n%s", id, body)
	return ""
}

// wantAll kiểm rằng text có đủ mọi mảnh.
func wantAll(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("thiếu %q trong: %s", p, text)
		}
	}
}

// TestWeb_Health_Full: quản trị thấy đủ các phần, mỗi số kèm giờ của nó; ô chưa có nguồn số ghi "chưa có dữ liệu".
func TestWeb_Health_Full(t *testing.T) {
	t.Parallel()
	h, _ := newHealth(t, admin(), fakeHealth{snapshot: fullSnapshot()}, platforminstall.Single)

	wantAll(t, sectionText(t, h, "install"), "Bản cài này không chịu được mất máy")
	wantAll(t, sectionText(t, h, "issues"), "Đang mở 3 sự cố", "1 gấp", "disk-low", "còn 3 GB trên ổ của kho", "nguồn bastion im",
		"3 nguồn cùng im lặng")
	wantAll(t, sectionText(t, h, "depends"), "Kho sự kiện", "trả lời", "Kafka")
	wantAll(t, sectionText(t, h, "queues"), "events.raw", "12", "events.norm", "chưa có dữ liệu")
	wantAll(t, sectionText(t, h, "reconcile"), "7", "Thiếu không lý do")
	wantAll(t, sectionText(t, h, "disk"), "3.0 GB", "40.0 GB", "1.5 GB", "90 ngày", "20.0 GB")
	wantAll(t, sectionText(t, h, "sources"), "bastion", "3 giờ trước", "quá ngưỡng", "kho-hang", "chưa gửi lần nào", "web-01")
	wantAll(t, sectionText(t, h, "rules"), "quet-cong", "đang hỏng", "cần quá nhiều bộ nhớ")
	wantAll(t, sectionText(t, h, "jobs"), "disk-check", "retention-check", "sập 2 lần liền",
		"archive chưa có dữ liệu chưa chạy xong lượt nào")
	wantAll(t, sectionText(t, h, "certificates"), "Cửa nhận HTTP", "còn 300 ngày", "Cửa syslog TLS", "còn 10 ngày",
		"sắp hết hạn", "private key does not match", "không ai ghi", "Web và REST chưa có dữ liệu")
	wantAll(t, sectionText(t, h, "audit-copy"), "Đã chép tới dòng 1190", "Đang chờ chép 14", "bản sao đang ở cùng máy")
}

// TestWeb_Health_EmptyTable_INV06: luật chạy được mà tra một bảng chưa có dòng nào thì trang ghi "chưa có dữ liệu" chứ
// không để nó lẫn vào các luật ổn; luật đang hỏng thì cả hai câu cùng hiện.
func TestWeb_Health_EmptyTable_INV06(t *testing.T) {
	t.Parallel()
	snapshot := fullSnapshot()
	snapshot.Rules["ket-noi-ip-xau"] = detect.Health{State: detect.HealthOK, Realtime: true, EmptyTables: []string{"ip_xau"}}
	broken := snapshot.Rules["quet-cong"]
	broken.EmptyTables = []string{"ip_xau"}
	snapshot.Rules["quet-cong"] = broken
	h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)

	got := sectionText(t, h, "rules")
	wantAll(t, got, "2 luật đang bật tra một bảng chưa có dòng nào", "ket-noi-ip-xau",
		"chưa có dữ liệu: bảng ip_xau chưa có dòng nào", "đang hỏng; chưa có dữ liệu")
	if strings.Contains(got, "do-mat-khau") {
		t.Errorf("luật ổn không được kể: %s", got)
	}
}

// TestWeb_Health_AuditCopy_T07: trang nói bản sao kiểm toán có giữ được việc của nó không. Kafka chết, nhật ký bị đụng,
// chưa có chỗ ngoài máy và không biết chỗ đó ở đâu là bốn câu khác nhau, và không câu nào đọc thành "ổn".
func TestWeb_Health_AuditCopy_T07(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, tt := range []struct {
		name   string
		copied api.HealthAuditCopy
		want   []string
		not    string
	}{
		{"ổn", api.HealthAuditCopy{Seq: 9, Place: "elsewhere"}, []string{"Đã chép tới dòng 9", "khoảng 2 giờ"}, "trễ"},
		{"Kafka không nhận", api.HealthAuditCopy{Waiting: 3, Oldest: now, Place: "elsewhere"}, []string{"Bản sao trễ", "Đang chờ chép 3"}, "DỪNG"},
		{"nhật ký bị đụng", api.HealthAuditCopy{Seq: 9, Stopped: true, Place: "elsewhere"}, []string{"ĐÃ DỪNG CHÉP", "siemctl audit verify"}, "trễ"},
		{"chưa khai kho", api.HealthAuditCopy{Seq: 9, Place: "none"}, []string{"chưa có bản sao ngoài máy"}, "2 giờ"},
		{"không phân giải được", api.HealthAuditCopy{Seq: 9}, []string{"Nơi giữ chưa có dữ liệu"}, "2 giờ"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			snapshot.AuditCopy = &tt.copied
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
			got := sectionText(t, h, "audit-copy")
			wantAll(t, got, tt.want...)
			if strings.Contains(got, tt.not) {
				t.Errorf("không được nói %q: %s", tt.not, got)
			}
		})
	}
}

// TestWeb_Health_Retro: lượt dò lùi đang chạy hay đang đứng thì trang nói nó ở ngày nào, luật nào và chờ gì; không
// có lượt nào thì không có phần.
func TestWeb_Health_Retro(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		retro []api.HealthRetro
		want  []string
	}{
		{"đang chạy", []api.HealthRetro{{Table: "ip_xau", Rule: 1, Rules: 2, Day: 5, Days: 30}}, []string{"ip_xau", "ngày 5/30, luật 1/2"}},
		{
			"nhường làn",
			[]api.HealthRetro{{Table: "ip_xau", Rule: 2, Rules: 2, Day: 1, Days: 30, Waiting: "lane"}},
			[]string{"ngày 1/30, luật 2/2; đang nhường luật theo lịch bị trễ"},
		},
		{"chờ luật", []api.HealthRetro{{Table: "ip_xau", Waiting: "rule"}}, []string{"chưa luật tức thời nào đang bật tra bảng này"}},
		{"vừa hết bước", []api.HealthRetro{{Table: "ip_xau"}}, []string{"đang làm nốt"}},
		{"không có lượt nào", nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			snapshot.Retro = tt.retro
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
			if tt.retro == nil {
				_, doc, _ := page(t, h, "/health")
				for _, section := range elements(doc, "section") {
					if attr(section, "id") == "retro" {
						t.Errorf("không có lượt dò mà vẫn có phần: %s", text(section))
					}
				}
				return
			}
			wantAll(t, sectionText(t, h, "retro"), tt.want...)
		})
	}
}

// TestWeb_Health_FirstSeen: việc gom "lần đầu thấy" đã chạy thì trang nói nó gom tới đâu, lịch sử đã đủ chưa và loại nào
// đang đầy; chưa chạy lượt nào thì không có phần.
func TestWeb_Health_FirstSeen(t *testing.T) {
	t.Parallel()
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		name string
		seen *api.HealthFirstSeen
		want []string
	}{
		{"đang gom bù", &api.HealthFirstSeen{Mark: since, BackfillBefore: since}, []string{"đang gom bù, đã tới"}},
		{
			"đủ lịch sử, một loại đầy",
			&api.HealthFirstSeen{Mark: since, BackfillBefore: since, BackfillDone: true, Full: []string{"domain"}},
			[]string{"đủ, gồm cả sự kiện nhận từ", "Loại đã đầy, không ghi thêm", "domain"},
		},
		{"chưa chạy", nil, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			snapshot.FirstSeen = tt.seen
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
			if tt.seen == nil {
				_, doc, _ := page(t, h, "/health")
				for _, section := range elements(doc, "section") {
					if attr(section, "id") == "first-seen" {
						t.Errorf("việc gom chưa chạy mà vẫn có phần: %s", text(section))
					}
				}
				return
			}
			wantAll(t, sectionText(t, h, "first-seen"), tt.want...)
		})
	}
}

// TestWeb_Health_Empty: bản cài chưa có số nào thì không phần nào được nói là khoẻ (INV-06).
func TestWeb_Health_Empty(t *testing.T) {
	t.Parallel()
	h, _ := newHealth(t, admin(), fakeHealth{snapshot: api.HealthSnapshot{At: time.Now()}}, platforminstall.Single)

	wantAll(t, sectionText(t, h, "issues"), "CHƯA BIẾT")
	for _, id := range []string{"depends", "queues", "reconcile", "disk", "sources", "rules", "jobs", "certificates", "audit-copy"} {
		wantAll(t, sectionText(t, h, id), "chưa có dữ liệu")
	}
	_, doc, _ := page(t, h, "/health")
	main := elements(doc, "main")
	if len(main) != 1 {
		t.Fatalf("trang có %d thẻ main", len(main))
	}
	if body := text(main[0]); strings.Contains(body, "Không có sự cố nào") || strings.Contains(body, "Đang trả lời") {
		t.Errorf("chưa có số mà trang nói khoẻ: %s", body)
	}
}

// TestWeb_Health_StoreDown: kho chết thì trang vẫn lên, nói kho không trả lời và số cũ từ lúc nào.
func TestWeb_Health_StoreDown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		set  func(*api.HealthSnapshot)
		want []string
	}{
		{
			"việc đo đĩa hỏng",
			func(s *api.HealthSnapshot) { s.Store.LastError = "network" },
			[]string{"KHÔNG TRẢ LỜI", "network", "lượt hỏi tốt cuối"},
		},
		{
			"luật vừa không tới được kho",
			func(s *api.HealthSnapshot) {
				s.Rules["do-mat-khau"] = detect.Health{State: detect.HealthBroken, Error: "store-unavailable", ErrorSince: s.At}
			},
			[]string{"KHÔNG TRẢ LỜI", "kho sự kiện không trả lời"},
		},
		{
			"việc hỏi kho đã thôi chạy",
			func(s *api.HealthSnapshot) { s.Store.Age = time.Hour },
			[]string{"chưa rõ"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			tc.set(&snapshot)
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
			wantAll(t, sectionText(t, h, "depends"), tc.want...)
		})
	}
}

// TestWeb_Health_WatchStopped: việc canh sự cố dừng thì danh sách sự cố không còn nói về bây giờ, và trang phải nói ra.
func TestWeb_Health_WatchStopped(t *testing.T) {
	t.Parallel()
	snapshot := fullSnapshot()
	snapshot.Watch.Age, snapshot.Issues = time.Hour, nil
	h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
	got := sectionText(t, h, "issues")
	wantAll(t, got, "CHƯA BIẾT", "việc canh sự cố đã dừng")
	if strings.Contains(got, "Không có sự cố nào") {
		t.Errorf("việc canh đã dừng mà trang nói không có sự cố: %s", got)
	}
}

// TestWeb_Health_Profile: kiểu một máy và kiểu lab (ba bản trên một máy) nói thẳng là không chịu được mất máy; kiểu ba
// máy thì không, cũng không tự khoe là chịu được. Bản chụp khai đủ nơi sao lưu để lời nhắc sao lưu, cũng có chữ "mất
// máy", không lẫn vào.
func TestWeb_Health_Profile(t *testing.T) {
	t.Parallel()
	for profile, fragile := range map[platforminstall.Profile]bool{
		platforminstall.Single: true, platforminstall.Lab: true, platforminstall.Cluster: false,
	} {
		t.Run(string(profile), func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			snapshot.Backup = platforminstall.BackupPlaces{Database: true, Events: true}
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, profile)
			got := sectionText(t, h, "install")
			wantAll(t, got, "Kiểu cài:")
			if strings.Contains(got, "mất máy") != fragile {
				t.Errorf("kiểu %s: %s", profile, got)
			}
		})
	}
}

// TestWeb_Health_Scope: người chỉ xem vài nguồn thấy số của nguồn mình và số chung; không chỗ nào trên trang, kể cả
// trong tóm tắt sự cố, lộ tên nguồn khác (T-56). Người không có quyền xem luật chỉ thấy số luật đang mù.
func TestWeb_Health_Scope(t *testing.T) {
	t.Parallel()
	h, _ := newHealth(t, principal("xem-1", auth.RoleViewer, "web-01"), fakeHealth{snapshot: fullSnapshot()}, platforminstall.Single)
	code, _, body := page(t, h, "/health")
	if code != http.StatusOK {
		t.Fatalf("/health = %d %s", code, body)
	}
	for _, name := range []string{"bastion", "kho-hang", "quet-cong"} {
		if strings.Contains(body, name) {
			t.Errorf("trang lộ %q cho người chỉ xem web-01", name)
		}
	}
	got := sectionText(t, h, "issues")
	// Sự cố của riêng bastion bị bỏ; sự cố gộp còn lại nhưng không còn tên nào.
	wantAll(t, got, "Đang mở 2 sự cố", "disk-low", "source-silent", "chỉ người xem được mọi nguồn")
	wantAll(t, sectionText(t, h, "sources"), "web-01")
	wantAll(t, sectionText(t, h, "rules"), "1 luật đang mù")
	wantAll(t, sectionText(t, h, "queues"), "events.raw")
}

// TestWeb_EvilStrings_T04_Health: tóm tắt sự cố mang tên kênh, tên luật do người đặt; không chữ nào thành thẻ, thuộc
// tính hay ký tự giấu mặt.
func TestWeb_EvilStrings_T04_Health(t *testing.T) {
	t.Parallel()
	for i, value := range evil {
		build := func(v string) *api.Handler {
			snapshot := fullSnapshot()
			snapshot.Issues = []api.HealthIssue{{Key: v, Summary: v, OpenedAt: snapshot.At}}
			snapshot.Queues[0].Name, snapshot.Jobs[0].LastError, snapshot.Sources[0].ID = v, v, v
			snapshot.Store.LastError = v
			snapshot.UnlinkedKeys = []api.HealthKey{{Owner: v, Name: v}}
			h, _ := newHealth(t, admin(), fakeHealth{snapshot: snapshot}, platforminstall.Single)
			return h
		}
		benign := "lanh"
		if strings.ContainsAny(value, "\u2028\u202E\x1b\x00") {
			benign = "lanh\u200B" // trang đổi ký tự giấu mặt thành ⟨U+…⟩; bản lành mang một cái để hình giống nhau
		}
		code, doc, body := page(t, build(value), "/health")
		if code != http.StatusOK {
			t.Fatalf("chuỗi %d = %d %s", i, code, body)
		}
		_, plain, _ := page(t, build(benign), "/health")
		wantInert(t, doc, plain, body)
	}
}

// TestWeb_Health_UnlinkedKeys_INV09: khoá của người chưa nối được kể tên cho người quản người, không cho ai khác, và
// không có khoá nào thì không có mục.
func TestWeb_Health_UnlinkedKeys_INV09(t *testing.T) {
	t.Parallel()
	keys := []api.HealthKey{{Owner: "tu-cu", Name: "bot-sao-luu", Expires: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)}}
	for _, tt := range []struct {
		name  string
		who   auth.Principal
		keys  []api.HealthKey
		shown bool
	}{
		{"quản trị, có khoá", admin(), keys, true},
		{"quản trị, không khoá", admin(), nil, false},
		{"người phân tích", principal("tu-van", auth.RoleAnalyst), keys, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			snapshot := fullSnapshot()
			snapshot.UnlinkedKeys = tt.keys
			h, _ := newHealth(t, tt.who, fakeHealth{snapshot: snapshot}, platforminstall.Single)
			code, _, body := page(t, h, "/health")
			if code != http.StatusOK {
				t.Fatalf("/health = %d %s", code, body)
			}
			if !tt.shown {
				if strings.Contains(body, "tu-cu") || strings.Contains(body, "unlinked-keys") {
					t.Errorf("trang có mục khoá:\n%s", body)
				}
				return
			}
			wantAll(t, sectionText(t, h, "unlinked-keys"), "tu-cu", "bot-sao-luu", "01/03", "siemctl user link")
		})
	}
}

// TestWeb_Health_Permission: không có health.read thì 403 kèm một dòng từ chối.
func TestWeb_Health_Permission(t *testing.T) {
	t.Parallel()
	who := auth.UserPrincipal(auth.User{Login: "khac-1"}, auth.NewRole("khac", []string{"alerts.read"}, nil, false))
	h, denials := newHealth(t, who, fakeHealth{snapshot: fullSnapshot()}, platforminstall.Single)
	code, _, body := page(t, h, "/health")
	if code != http.StatusForbidden || strings.Contains(body, "disk-low") {
		t.Errorf("/health = %d %s", code, body)
	}
	if len(denials.lines) != 1 {
		t.Errorf("dòng từ chối = %q, muốn một dòng", denials.lines)
	}
}

// TestWeb_Health_PostgresDown: PostgreSQL không đọc được thì 503, không phải một trang toàn chỗ trống.
func TestWeb_Health_PostgresDown(t *testing.T) {
	t.Parallel()
	h, _ := newHealth(t, admin(), fakeHealth{err: errors.New("connection refused")}, platforminstall.Single)
	code, _, body := page(t, h, "/health")
	if code != http.StatusServiceUnavailable || strings.Contains(body, "connection refused") {
		t.Errorf("/health = %d %s", code, body)
	}
}
