//go:build integration

package siemctl_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/siemctl"
)

// Seam: siemctl.Run(archive status) trên SeaweedFS của lab (LLD 05 mục 3.10).

// archiveStatus chạy `siemctl archive status` với bucket trong cfg và trả ba thứ người vận hành thấy.
func archiveStatus(t *testing.T, cfg s3x.Config) (stdout string, code int, err error) {
	t.Helper()
	env := []string{
		"SIEM_ARCHIVE_ENDPOINT=" + cfg.Endpoint, "SIEM_ARCHIVE_REGION=" + cfg.Region, "SIEM_ARCHIVE_BUCKET=" + cfg.Bucket,
		"SIEM_ARCHIVE_ACCESS_KEY=" + cfg.AccessKey.Reveal(), "SIEM_ARCHIVE_SECRET_KEY=" + cfg.SecretKey.Reveal(),
		"SIEM_ARCHIVE_RECIPIENT=age1x", "SIEM_ARCHIVE_CA_FILE=" + cfg.CAFile,
	}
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
