//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(archive status) trên SeaweedFS của lab (LLD 05 mục 3.10).

// archiveStatus chạy `siemctl archive status` với bucket trong cfg và trả ba thứ người vận hành thấy.
func archiveStatus(t *testing.T, cfg s3x.Config, more ...string) (stdout string, code int, err error) {
	t.Helper()
	env := append([]string{
		"SIEM_ARCHIVE_ENDPOINT=" + cfg.Endpoint, "SIEM_ARCHIVE_REGION=" + cfg.Region, "SIEM_ARCHIVE_BUCKET=" + cfg.Bucket,
		"SIEM_ARCHIVE_ACCESS_KEY=" + cfg.AccessKey.Reveal(), "SIEM_ARCHIVE_SECRET_KEY=" + cfg.SecretKey.Reveal(),
		"SIEM_ARCHIVE_RECIPIENT=age1x", "SIEM_ARCHIVE_CA_FILE=" + cfg.CAFile,
	}, more...)
	var out, errOut bytes.Buffer
	err = siemctl.Run(t.Context(), []string{"archive", "status"}, env, siemctl.Stdin{}, &out, &errOut)
	all := out.String() + errOut.String()
	if err != nil {
		all += err.Error()
	}
	if strings.Contains(all, cfg.SecretKey.Reveal()) || strings.Contains(all, cfg.AccessKey.Reveal()) {
		t.Errorf("khoá lọt ra ngoài (T-11): %s", all)
	}
	return out.String(), siemctl.ExitCode(err), err
}

// TestArchiveStatus_Progress: sau dòng về bucket là bản lưu đã tới giờ nào, có bao nhiêu, còn bao nhiêu, dải nào vướng. Độ
// trễ tính tới lúc gõ lệnh, nên kho đối tượng chết từ hôm qua thì thấy sự cố dù lượt tốt cuối cùng không thấy gì.
func TestArchiveStatus_Progress(t *testing.T) {
	t.Parallel()
	cfg, dsn := s3test.Bucket(t, s3test.Protected), testkit.MigratedPostgres(t)
	db, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	status := func() string {
		out, code, err := archiveStatus(t, cfg, "SIEM_POSTGRES_ADMIN_DSN="+dsn.Reveal())
		if err != nil || code != 0 {
			t.Fatalf("mã %d, lỗi %v", code, err)
		}
		return out
	}
	// wants đòi out có mọi chuỗi trong list.
	wants := func(out string, list ...string) {
		t.Helper()
		for _, s := range list {
			if !strings.Contains(out, s) {
				t.Errorf("thiếu %q trong:\n%s", s, out)
			}
		}
	}
	wants(status(), "dùng được", "chưa biết", "0 tệp, 0 sự kiện", "Xuất: chưa chạy lần nào")

	const topic = "0b9d6c1e-4a2f-4c11-9e55-730d128abb01"
	to := time.Now().Add(-25 * time.Hour).UTC().Truncate(time.Second)
	for _, sql := range []string{
		"INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES ('" + topic + "', 3, 0, 150, now())",
		`INSERT INTO siem.archive_files (topic_id, partition, from_offset, to_offset, key, version_id, row_count, bytes, sha256_plain, sha256_stored)
VALUES ('` + topic + "', 3, 0, 100, 'k', 'v', 98, 2500000, sha256('a'), sha256('b'))",
		`INSERT INTO siem.job_state (job, period, last_ok_at, detail) VALUES ('archive', '30 minutes', now() - interval '1 day', '{"report":{"exported_to":"` +
			to.Format(time.RFC3339) + `","held":[{"topic_id":"` + topic + `","partition":3,"from":100,"to":150,"missing":2}]}}')`,
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	wants(status(), "Đã xuất tới: "+to.Format(time.RFC3339)+", trễ 25h", "1 tệp, 98 sự kiện, 2.5 MB; còn 50 sự kiện",
		"partition 3 chưa xuất [100, 150): kho thiếu 2 sự kiện", "SỰ CỐ: bản lưu trễ 25h", "reconcile run -partition 3 -from 100 -to 150")
}

// TestArchiveStatus_Bucket_T34: một dòng kết luận ở stdout, lý do ở lỗi, và mã thoát phân biệt được dùng được với không.
// Không kiểm được thì không được nói là dùng được, cũng không được đổ tại bucket.
func TestArchiveStatus_Bucket_T34(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		shape   s3test.Shape
		change  func(*s3x.Config)
		verdict string
		code    int
		reason  string
	}{
		{"đúng ADR-0044", s3test.Protected, nil, "dùng được: giữ mọi phiên bản, khoá chống xoá ít nhất 365 ngày", 0, ""},
		{"bucket trần", s3test.Shape{}, nil, "KHÔNG dùng được", 1, "versioning is not enabled"},
		{"không khoá", s3test.Shape{Versioned: true}, nil, "KHÔNG dùng được", 1, "object lock is not enabled"},
		{"sai khoá", s3test.Protected, func(c *s3x.Config) { c.SecretKey = "sai-khoa-bi-mat" }, "chưa kiểm được", 1, "SignatureDoesNotMatch (HTTP 403)"},
		{"kho chết", s3test.Protected, func(c *s3x.Config) { c.Endpoint = "127.0.0.1:1" }, "chưa kiểm được", 1, "connection refused"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := s3test.Bucket(t, tt.shape)
			if tt.change != nil {
				tt.change(&cfg)
			}
			out, code, err := archiveStatus(t, cfg)
			if code != tt.code || !strings.Contains(out, tt.verdict) || !strings.Contains(out, cfg.Bucket) || strings.Count(out, "\n") != 1 {
				t.Errorf("mã %d, in %q; muốn mã %d và một dòng có %q", code, out, tt.code, tt.verdict)
			}
			if (err == nil) != (tt.reason == "") || err != nil && !strings.Contains(err.Error(), tt.reason) {
				t.Errorf("lỗi %v, muốn nêu %q", err, tt.reason)
			}
		})
	}
}
