//go:build integration

package siemctl_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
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
	return archiveCommand(t, cfg, []string{"status"}, more...)
}

// archiveCommand chạy `siemctl archive <args>` với bucket trong cfg cùng các biến môi trường more.
func archiveCommand(t *testing.T, cfg s3x.Config, args []string, more ...string) (stdout string, code int, err error) {
	t.Helper()
	env := append([]string{
		"SIEM_ARCHIVE_ENDPOINT=" + cfg.Endpoint, "SIEM_ARCHIVE_REGION=" + cfg.Region, "SIEM_ARCHIVE_BUCKET=" + cfg.Bucket,
		"SIEM_ARCHIVE_ACCESS_KEY=" + cfg.AccessKey.Reveal(), "SIEM_ARCHIVE_SECRET_KEY=" + cfg.SecretKey.Reveal(),
		"SIEM_ARCHIVE_RECIPIENT=age1x", "SIEM_ARCHIVE_CA_FILE=" + cfg.CAFile,
	}, more...)
	var out, errOut bytes.Buffer
	err = siemctl.Run(t.Context(), append([]string{"archive"}, args...), env, siemctl.Stdin{}, &out, &errOut)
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
		"INSERT INTO siem.run_spans VALUES (now() - interval '2 days', now())", // không tắt máy lúc nào: trễ bao lâu là chạy bấy lâu
		"INSERT INTO siem.reconcile_state (topic_id, partition, first_offset, verified_to, verified_time) VALUES ('" + topic + "', 3, 0, 150, now())",
		`INSERT INTO siem.archive_files (topic_id, partition, from_offset, to_offset, key, version_id, row_count, bytes, sha256_plain, sha256_stored)
VALUES ('` + topic + "', 3, 0, 100, 'k', 'v', 98, 2500000, sha256('a'), sha256('b'))",
		`INSERT INTO siem.job_state (job, period, last_ok_at, detail) VALUES ('archive', '30 minutes', now() - interval '1 day', '{"report":{"exported_to":"` +
			to.Format(time.RFC3339) + `","stored_bytes":9500000,"max_bytes":10000000,"held":[{"topic_id":"` + topic + `","partition":3,"from":100,"to":150,"missing":2}]}}')`,
	} {
		if _, err := db.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	wants(status(), "Đã xuất tới: "+to.Format(time.RFC3339)+", trễ 25h", "1 tệp, 98 sự kiện, 2.5 MB; còn 50 sự kiện",
		"partition 3 chưa xuất [100, 150): kho thiếu 2 sự kiện", "SỰ CỐ: bản lưu trễ 25h", "Dung lượng: đã dùng 9.5 trên 10 MB", "SỰ CỐ: bản lưu sắp chạm trần", "reconcile run -partition 3 -from 100 -to 150")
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

// TestArchiveVerify: khớp thì mã 0; lệch thì mã 1 và nêu tệp, nhưng vẫn kiểm hết các tệp còn lại; không hỏi được kho thì mã 1
// và không nói tệp nào lệch. Lệnh không cần khoá đọc: không biến nào ở đây có nó.
func TestArchiveVerify(t *testing.T) {
	t.Parallel()
	cfg, dsn := s3test.Bucket(t, s3test.Protected), testkit.MigratedPostgres(t)
	db, err := pgx.Connect(t.Context(), dsn.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(context.Background()) }()
	store, err := s3x.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// put gửi content thành phiên bản mới của key.
	put := func(key, content string) string {
		v, err := store.Put(t.Context(), key, strings.NewReader(content), int64(len(content)))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	for i, name := range []string{"events/a", "events/b", "events/c"} {
		body := name + " đã mã hoá"
		v, sum := put(name+".parquet.age", body), sha256.Sum256([]byte(body))
		put(name+".json", fmt.Sprintf(`{"version_id":%q,"sha256_stored":"%x"}`, v, sum))
		if name == "events/b" {
			sum[0]++ // như thể kho giữ sai một byte so với lúc ghi
		}
		if _, err := db.Exec(t.Context(), `INSERT INTO siem.archive_files (topic_id, partition, from_offset, to_offset, key, version_id, row_count, bytes, sha256_plain, sha256_stored)
VALUES ('0b9d6c1e-4a2f-4c11-9e55-730d128abb01', 0, $1::bigint, $1::bigint + 1, $2, $3, 1, 10, $4, $4)`, i, name+".parquet.age", v, sum[:]); err != nil {
			t.Fatal(err)
		}
	}
	dead := cfg
	dead.Endpoint = "127.0.0.1:1"
	for _, tt := range []struct {
		name  string
		cfg   s3x.Config
		args  []string
		code  int
		wants []string // trong đầu ra và câu lỗi
	}{
		{"một tệp lành", cfg, []string{"verify", "events/a.parquet.age"}, 0, []string{"Đã kiểm 1 trên 1 tệp, 0 lệch"}},
		{"một tệp hỏng", cfg, []string{"verify", "events/b.parquet.age"}, 1, []string{"LỆCH events/b.parquet.age: stored hash is", "1 lệch"}},
		{"tất cả", cfg, []string{"verify", "-all"}, 1, []string{"LỆCH events/b", "Đã kiểm 3 trên 3 tệp, 1 lệch", "1 archived file(s) do not match"}},
		{"tên không có", cfg, []string{"verify", "events/x"}, 1, []string{`no archived file is recorded under the name "events/x"`}},
		{"kho chết", dead, []string{"verify", "-all"}, 1, []string{"0 lệch", "could not check every file"}},
		{"không nói tệp nào", cfg, []string{"verify"}, 2, []string{"exactly one file name or -all"}},
		{"nói cả hai", cfg, []string{"verify", "-all", "events/a"}, 2, []string{"exactly one file name or -all"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, code, err := archiveCommand(t, tt.cfg, tt.args, "SIEM_POSTGRES_ADMIN_DSN="+dsn.Reveal())
			said := out
			if err != nil {
				said += err.Error()
			}
			if code != tt.code {
				t.Errorf("mã %d, muốn %d: %s", code, tt.code, said)
			}
			for _, want := range tt.wants {
				if !strings.Contains(said, want) {
					t.Errorf("thiếu %q trong:\n%s", want, said)
				}
			}
		})
	}
}
