package source_test

import (
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/snapshot"
	"github.com/duongbui234/siem-go/internal/source"
)

// TestSnapshot_OldFileGetsDefaultLimit_INV15: lên bản mới đúng lúc PostgreSQL chết thì tiến trình chỉ có tệp bản chụp do bản
// cũ ghi, không có trường hạn mức. Nguồn trong đó được 2 MB mỗi giây: không bị cấm, và cũng không thành vô hạn. Nguồn có số
// trong tệp thì giữ số đó. Nội dung viết tay đúng dạng tệp trước migration 00062, để một lần đổi tên trường sau này cũng làm bài đỏ.
func TestSnapshot_OldFileGetsDefaultLimit_INV15(t *testing.T) {
	t.Parallel()
	const install = "6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10"
	body := `{"install":"` + install + `","version":3,"checked_at":"2027-01-01T00:00:00Z","table":{"storage_classes":{"0":90},"sources":{` +
		`"bastion":{"id":"bastion","parser":"sshd","timezone":"UTC","storage_class":0,"created_at":"2026-12-28T09:00:00Z"},` +
		`"on":{"id":"on","parser":"sshd","timezone":"UTC","storage_class":0,"created_at":"2026-12-28T09:00:00Z","max_bytes_per_second":5000000}},` +
		`"identities":{"0100000000000000000000000000000000000000000000000000000000000000":{"kind":"token",` +
		`"sha256":"0100000000000000000000000000000000000000000000000000000000000000","source_id":"bastion","created_at":"2026-12-28T09:00:00Z"}}}}`
	dir := t.TempDir()
	file := fmt.Sprintf("siem-snapshot 1 %x\n%s", sha256.Sum256([]byte(body)), body)
	if err := os.WriteFile(filepath.Join(dir, "sources.snapshot"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	// Loader nil: New chỉ đọc tệp, và bài không gọi Run nên không ai hỏi PostgreSQL.
	h, err := snapshot.New(snapshot.Config[source.Table]{
		Name: "sources", Dir: dir, Install: uuid.MustParse(install), Sizes: source.Table.Sizes,
	}, slog.New(slog.NewTextHandler(t.Output(), nil)), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	got, _, ok := h.Get()
	if !ok {
		t.Fatal("tệp của bản cũ không đọc được")
	}
	for id, want := range map[string]int64{"bastion": 2_000_000, "on": 5_000_000} {
		src, found := got.Sources[id]
		if !found || src.ByteLimit() != want || src.NoRecycle {
			t.Errorf("%s = %+v (có: %v), muốn hạn mức %d và vẫn đóng êm", id, src, found, want)
		}
	}
}
