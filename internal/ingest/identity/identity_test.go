package identity_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/ingest/identity"
)

// conn dựng trạng thái TLS đã xác minh cho một chứng chỉ giả có nội dung der, kèm vân tay của nó.
func conn(der string) (tls.ConnectionState, string) {
	leaf := &x509.Certificate{Raw: []byte(der)}
	sum := sha256.Sum256(leaf.Raw)
	return tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}, hex.EncodeToString(sum[:])
}

const registryTmpl = `
storage_classes:
  - {storage_class: 0, name: thuong, retention_days: 30}
  - {storage_class: 1, name: on-ao, retention_days: 7}
sources:
  - source_id: web-01
    kind: linux-syslog
    allowed_channels: [syslog_tls]
    parser: sshd
    timezone: Asia/Ho_Chi_Minh
    storage_class: 0
    cert_fingerprint_sha256: "FP_WEB"
  - source_id: fw-01
    kind: firewall
    allowed_channels: [syslog_udp]
    max_record_bytes: 2048
    storage_class: 1
    cert_fingerprint_sha256: "FP_FW"
  - source_id: db-01
    allowed_channels: [syslog_tls]
    storage_class: 1
    cert_fingerprint_sha256: "FP_DB"
`

// Mỗi kết nối ra đúng nguồn đã khai cho chứng chỉ của nó; chứng chỉ lạ, kênh không được phép và
// kết nối chưa xác minh chuỗi đều bị từ chối (T-01).
func TestFromTLS_T01(t *testing.T) {
	t.Parallel()
	webCS, webFP := conn("web-01")
	fwCS, fwFP := conn("fw-01")
	dbCS, dbFP := conn("db-01")
	strangerCS, _ := conn("không có trong tệp")
	unverified := webCS
	unverified.VerifiedChains = nil

	y := strings.NewReplacer("FP_WEB", webFP, "FP_FW", fwFP, "FP_DB", dbFP).Replace(registryTmpl)
	reg, err := identity.ParseYAML([]byte(y))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}

	tests := []struct {
		name       string
		cs         tls.ConnectionState
		wantSource identity.Source
		wantErr    error
	}{
		{
			name: "web-01", cs: webCS,
			wantSource: identity.Source{
				SourceID: "web-01", Kind: "linux-syslog", AllowedChannels: []string{"syslog_tls"},
				Parser: "sshd", Timezone: "Asia/Ho_Chi_Minh", MaxRecordBytes: 64 << 10,
			},
		},
		{
			name: "db-01 lấy múi giờ và trần mặc định", cs: dbCS,
			wantSource: identity.Source{
				SourceID: "db-01", AllowedChannels: []string{"syslog_tls"}, Timezone: "UTC", MaxRecordBytes: 64 << 10,
			},
		},
		{name: "chứng chỉ không có trong tệp", cs: strangerCS, wantErr: identity.ErrUnknownIdentity},
		{name: "nguồn không được dùng syslog_tls", cs: fwCS, wantErr: identity.ErrChannelNotAllowed},
		{name: "chưa xác minh chuỗi chứng chỉ", cs: unverified, wantErr: identity.ErrUnverified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := identity.FromTLS(context.Background(), reg, tt.cs, identity.ChannelSyslogTLS)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FromTLS lỗi = %v, muốn %v", err, tt.wantErr)
			}
			if diff := cmp.Diff(tt.wantSource, got); diff != "" {
				t.Errorf("FromTLS nguồn (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Tệp sai thì không nạp được, với lỗi nêu đúng chỗ sai. Ca đầu là tệp bọc nguồn dưới một khoá gốc
// lạ, như tệp kiểu cũ: nó phải bị từ chối, không được thành một tệp không có nguồn nào.
func TestParseYAML_Invalid(t *testing.T) {
	t.Parallel()
	fp := strings.Repeat("a", 64)
	const classes = "storage_classes: [{storage_class: 0, name: s, retention_days: 1}]\n"
	source := func(body string) string { return classes + "sources:\n  - {" + body + "}\n" }
	valid := `source_id: web-01, allowed_channels: [syslog_tls], storage_class: 0, cert_fingerprint_sha256: "` + fp + `"`
	tests := []struct {
		name string
		yaml string
		want string // một đoạn phải có trong lỗi
	}{
		{
			name: "nguồn bọc dưới một khoá gốc lạ",
			yaml: classes + "groups:\n  - {name: acme, storage_class: 0, eps_limit: 5000, sources: []}\n",
			want: "field groups not found",
		},
		{
			name: "hot_days của kiểu cũ",
			yaml: "storage_classes: [{storage_class: 0, name: s, hot_days: 1, retention_days: 1}]\n",
			want: "field hot_days not found",
		},
		{name: "trường lạ", yaml: source("source_id: web-01, cert_fingerprint: x"), want: "field cert_fingerprint not found"},
		{name: "source_id không phải slug", yaml: source(strings.Replace(valid, "web-01", "Web_01", 1)), want: `source "Web_01": source_id want slug`},
		{name: "quên storage_class", yaml: source(strings.Replace(valid, ", storage_class: 0", "", 1)), want: "storage_class missing"},
		{name: "storage_class chưa khai", yaml: source(strings.Replace(valid, "storage_class: 0", "storage_class: 3", 1)), want: "storage_class 3 not defined"},
		{name: "storage_class ngoài 0..7", yaml: "storage_classes: [{storage_class: 8, name: s, retention_days: 1}]\n", want: "storage_class must be 0..7"},
		{
			name: "storage_class khai hai lần",
			yaml: "storage_classes: [{storage_class: 0, name: a, retention_days: 1}, {storage_class: 0, name: b, retention_days: 2}]\n",
			want: "storage_class 0: duplicate",
		},
		{name: "retention_days bằng 0", yaml: "storage_classes: [{storage_class: 0, name: s}]\n", want: "retention_days must be positive"},
		{name: "retention_days quá lớn", yaml: "storage_classes: [{storage_class: 0, name: s, retention_days: 36500}]\n", want: "retention_days must be at most 10000"},
		{name: "vân tay sai dạng", yaml: source(strings.Replace(valid, fp, "AB:CD", 1)), want: "cert_fingerprint_sha256 want 64 lowercase hex"},
		{
			name: "một vân tay cho hai nguồn",
			yaml: source(valid) + "  - {" + strings.Replace(valid, "web-01", "db-01", 1) + "}\n",
			want: "already used by web-01",
		},
		{name: "hai nguồn cùng tên", yaml: source(valid) + "  - {" + strings.Replace(valid, fp, strings.Repeat("b", 64), 1) + "}\n", want: "source web-01: duplicate"},
		{name: "kênh lạ", yaml: source(strings.Replace(valid, "[syslog_tls]", "[ftp]", 1)), want: `unknown channel "ftp"`},
		{name: "thiếu kênh", yaml: source(strings.Replace(valid, "[syslog_tls]", "[]", 1)), want: "allowed_channels must not be empty"},
		{name: "max_record_bytes ngoài khoảng", yaml: source(valid + ", max_record_bytes: 10"), want: "max_record_bytes 10"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := identity.ParseYAML([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("ParseYAML lỗi = %v, muốn chứa %q", err, tt.want)
			}
		})
	}
}
