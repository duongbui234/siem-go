package siemctl

import (
	"bytes"
	"strings"
	"testing"
)

// TestArchiveStatus_Usage: dùng sai hay khai dở thì mã 2, nêu đúng khoá thiếu, và chưa nối đâu cả. Khoá bí mật có trong
// cấu hình không được lọt vào câu lỗi (T-11).
func TestArchiveStatus_Usage(t *testing.T) {
	t.Parallel()
	full := []string{
		"SIEM_ARCHIVE_ENDPOINT=127.0.0.1:1", "SIEM_ARCHIVE_REGION=lab", "SIEM_ARCHIVE_BUCKET=kho-thu",
		"SIEM_ARCHIVE_ACCESS_KEY=MA-KHOA", "SIEM_ARCHIVE_SECRET_KEY=BI-MAT", "SIEM_ARCHIVE_RECIPIENT=age1x",
	}
	for _, tt := range []struct {
		name, args string
		env        []string
		want       string
	}{
		{"không có lệnh con", "archive", nil, "usage:"},
		{"lệnh con lạ", "archive delete", nil, "usage:"},
		{"đối số thừa", "archive status now", nil, `unexpected argument "now"`},
		{"cờ lạ", "archive status -force", nil, "-force"},
		{"tệp cấu hình không có", "archive status -config /khong/co.yaml", nil, "/khong/co.yaml"},
		{"thiếu khoá bí mật", "archive status", append(full[:4:4], full[5]), "archive.secret_key (SIEM_ARCHIVE_SECRET_KEY) is not set"},
		{"thiếu bucket", "archive status", append(full[:2:2], full[3:]...), "archive.bucket (SIEM_ARCHIVE_BUCKET) is not set"},
		{"khoá riêng thay cho khoá công khai", "archive status", append(full[:5:5], "SIEM_ARCHIVE_RECIPIENT=AGE-SECRET-KEY-1X"), "this is the private key"},
		{"tên bucket sai dạng", "archive status", append(full[:6:6], "SIEM_ARCHIVE_BUCKET=Kho_Thu"), `bucket "Kho_Thu"`},
		{"tệp CA không có", "archive status", append(full[:6:6], "SIEM_ARCHIVE_CA_FILE=/khong/co.crt"), "/khong/co.crt"},
	} {
		var out, errOut bytes.Buffer
		err := Run(t.Context(), strings.Fields(tt.args), tt.env, Stdin{}, &out, &errOut)
		if ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) || out.Len() > 0 {
			t.Errorf("%s: %v (mã %d), in %q; muốn mã 2 và %q", tt.name, err, ExitCode(err), out.String(), tt.want)
		}
		if all := out.String() + errOut.String() + err.Error(); strings.Contains(all, "BI-MAT") || strings.Contains(all, "MA-KHOA") || strings.Contains(all, "SECRET-KEY-1X") {
			t.Errorf("%s: khoá lọt ra ngoài: %s", tt.name, all)
		}
	}
}

// TestArchiveStatus_NotEnabled: chưa khai gì là một trạng thái hợp lệ, không phải lỗi: mã 0 và nói cách bật.
func TestArchiveStatus_NotEnabled(t *testing.T) {
	t.Parallel()
	var out, errOut bytes.Buffer
	err := Run(t.Context(), []string{"archive", "status"}, nil, Stdin{}, &out, &errOut)
	if err != nil || out.String() != "Bản lưu: chưa bật. Khai mục archive.* trong cấu hình để bật.\n" || errOut.Len() > 0 {
		t.Errorf("in %q, stderr %q, lỗi %v", out.String(), errOut.String(), err)
	}
}
