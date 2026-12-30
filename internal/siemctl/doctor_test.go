package siemctl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/installer"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
)

// only đòi đúng một dòng kết quả mang mức level và chứa text.
func only(t *testing.T, got []installer.Finding, level installer.Level, text string) {
	t.Helper()
	if len(got) != 1 || got[0].Level != level || !strings.Contains(got[0].Detail, text) {
		t.Errorf("kết quả = %+v, muốn một dòng %v chứa %q", got, level, text)
	}
}

// TestDoctor_Consumers: đứng là còn bản ghi chờ từ lần đọc đầu mà vị trí không nhúc nhích; bản ghi mới tới giữa hai
// lần đọc thì không tính.
func TestDoctor_Consumers(t *testing.T) {
	t.Parallel()
	list := []consumer{{name: "normalizer", topic: "ingest.raw"}}
	// pos dựng vị trí của một nhóm trên một partition.
	pos := func(at, end int64) []position {
		return []position{{at: map[int32]int64{0: at}, end: map[int32]int64{0: end}}}
	}
	for _, tt := range []struct {
		name          string
		first, second []position
		level         installer.Level
		text          string
	}{
		{"bắt kịp", pos(10, 10), pos(10, 10), installer.Green, "0 bản ghi chờ"},
		{"đang tiến", pos(10, 30), pos(25, 40), installer.Green, "15 bản ghi chờ"},
		{"mới tới giữa hai lần", pos(10, 10), pos(10, 12), installer.Green, "2 bản ghi chờ"},
		{"đứng", pos(10, 30), pos(10, 30), installer.Yellow, "nhóm normalizer đứng: 20 bản ghi"},
		{"trễ lớn", pos(10, 100), pos(20, lagLarge+100), installer.Yellow, "trễ lớn"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			only(t, consumerFindings(list, tt.first, tt.second), tt.level, tt.text)
		})
	}
}

// TestDoctor_ClickHouse: bản sao chỉ đọc là đỏ; việc canh đĩa thấy kho đầy dần là vàng.
func TestDoctor_ClickHouse(t *testing.T) {
	t.Parallel()
	only(t, clickHouseFindings(2, nil), installer.Red, "2 bảng nhân bản")
	only(t, clickHouseFindings(0, []string{"đĩa đầy sau 3 ngày"}), installer.Yellow, "đĩa đầy sau 3 ngày")
	only(t, clickHouseFindings(0, nil), installer.Green, "tới được")
}

// TestDoctor_Schema: thiếu bảng là đỏ, database mới hơn (sau quay lui) là vàng, khớp là xanh.
func TestDoctor_Schema(t *testing.T) {
	t.Parallel()
	latest := map[string]int64{"siem": 55}
	only(t, schemaFindings(map[string]int64{"siem": 54}, latest), installer.Red, "siem đang ở 54, bản này cần 55")
	only(t, schemaFindings(map[string]int64{}, latest), installer.Red, "siem đang ở 0")
	only(t, schemaFindings(map[string]int64{"siem": 56}, latest), installer.Yellow, "mới hơn")
	only(t, schemaFindings(map[string]int64{"siem": 55}, latest), installer.Green, "siem 55")
}

// TestDoctor_Backup: từng dòng của bảng LLD 13 mục 3.9 cho sao lưu và khôi phục thử.
func TestDoctor_Backup(t *testing.T) {
	t.Parallel()
	good := func(age time.Duration) lease.Status { return lease.Status{LastOK: time.Now(), Age: age} }
	for _, tt := range []struct {
		name  string
		state backupState
		level installer.Level // mức nặng nhất
		text  string
	}{
		{"chưa khai gì", backupState{}, installer.Yellow, "chưa khai nơi chép ra ngoài máy"},
		{"chỉ xuất sự kiện", backupState{events: true}, installer.Yellow, "PostgreSQL chưa được sao lưu"},
		{"chỉ sao lưu", backupState{wal: true, backup: good(time.Hour), restore: good(time.Hour)}, installer.Yellow, "sự kiện chưa được xuất"},
		{"đủ và mới", backupState{wal: true, events: true, backup: good(25 * time.Hour), restore: good(7 * 24 * time.Hour)}, installer.Green, "khôi phục thử tốt"},
		{"sao lưu quá 26 giờ", backupState{wal: true, events: true, backup: good(27 * time.Hour), restore: good(time.Hour)}, installer.Yellow, "sao lưu lần cuối cách đây 27h"},
		{"khôi phục thử quá 8 ngày", backupState{wal: true, events: true, backup: good(time.Hour), restore: good(9 * 24 * time.Hour)}, installer.Yellow, "khôi phục thử lần cuối"},
		{"chưa lần nào", backupState{wal: true, events: true, restore: good(time.Hour)}, installer.Yellow, "sao lưu chưa lần nào chạy xong"},
		{"lần cuối hỏng", backupState{wal: true, events: true, backup: lease.Status{LastOK: time.Now(), LastError: "transient"}, restore: good(time.Hour)}, installer.Red, "sao lưu lần cuối hỏng: transient"},
		{"WAL kẹt lâu", backupState{
			wal: true, events: true, backup: good(time.Hour), restore: good(time.Hour),
			walProblems: []lease.Problem{{Text: "WAL chưa ra khỏi máy", Urgent: true}},
		}, installer.Red, "WAL chưa ra khỏi máy"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := backupFindings(tt.state)
			worst, found := installer.Green, false
			for _, f := range got {
				worst = max(worst, f.Level)
				found = found || strings.Contains(f.Detail, tt.text)
			}
			if worst != tt.level || !found {
				t.Errorf("kết quả = %+v, muốn mức %v chứa %q", got, tt.level, tt.text)
			}
		})
	}
}

// TestDoctor_Certs: hết hạn là đỏ, dưới 30 ngày là vàng; tệp không đọc được hay không có chứng chỉ là đỏ; cửa nhận
// và web dùng chung tệp thì gộp một dòng.
func TestDoctor_Certs(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for _, tt := range []struct {
		left  time.Duration
		level installer.Level
	}{{-time.Hour, installer.Red}, {29 * 24 * time.Hour, installer.Yellow}, {31 * 24 * time.Hour, installer.Green}} {
		if got := certFinding("web", now.Add(tt.left), now); got.Level != tt.level {
			t.Errorf("còn %s: %+v, muốn %v", tt.left, got, tt.level)
		}
	}
	dir := t.TempDir()
	soon := writeCert(t, dir, "leaf.crt", now.Add(10*24*time.Hour))
	junk := filepath.Join(dir, "junk.crt")
	if err := os.WriteFile(junk, []byte("không phải PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg config.Config
	cfg.Ingest.TLSCert, cfg.API.TLSCert, cfg.Ingest.ClientCA = soon, soon, junk
	got := insideDoctor{cfg: cfg}.examineCerts(context.Background())
	if len(got) != 2 || got[0].Level != installer.Yellow || !strings.HasPrefix(got[0].Detail, "cửa nhận và web: còn 9 ngày") ||
		got[1].Level != installer.Red || !strings.HasPrefix(got[1].Detail, "CA:") {
		t.Errorf("examineCerts = %+v", got)
	}
	only(t, insideDoctor{}.examineCerts(context.Background()), installer.Yellow, "không khai chứng chỉ nào")
}

// writeCert ghi một chứng chỉ tự ký hết hạn vào lúc notAfter và trả đường của nó.
func writeCert(t *testing.T, dir, name string, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "thu"}, NotBefore: notAfter.Add(-time.Hour * 24 * 365), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDoctor_FailureKind_T17: câu in ra không chứa chuỗi của thư viện, nơi có thể có mật khẩu.
func TestDoctor_FailureKind_T17(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		errors.New("dial postgres://siem_admin:mat-khau-that@127.0.0.1"),
		fmt.Errorf("mat-khau-that: %w", context.DeadlineExceeded),
		fmt.Errorf("x: %w", &pgconn.PgError{Code: "28P01", Message: "mat-khau-that"}),
	} {
		if got := failureKind(err); strings.Contains(got, "mat-khau-that") || got == "" {
			t.Errorf("failureKind(%v) = %q", err, got)
		}
	}
	if got := failureKind(&pgconn.PgError{Code: "28P01"}); !strings.Contains(got, "28P01") {
		t.Errorf("mã PostgreSQL bị mất: %q", got)
	}
}

// TestDoctor_Consumers_List: bốn nhóm đọc của -target=all đều được khám, tên đã ghép tiền tố.
func TestDoctor_Consumers_List(t *testing.T) {
	t.Parallel()
	var names []string
	for _, c := range consumers("p.", kafkax.NewNames("p.")) {
		names = append(names, c.group+"/"+c.topic)
	}
	want := []string{"p.normalizer/p.ingest.raw", "p.event-sink/p.events.norm", "p.matcher/p.events.norm", "p.alerts/p.alert"}
	if !slices.Equal(names, want) {
		t.Errorf("consumers = %q, muốn %q", names, want)
	}
}
