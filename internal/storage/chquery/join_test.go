package chquery_test

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// Ghép đúng chỗ, giữ nguyên số lớn, thay byte hỏng, không thêm khoá khi phần đó trống.
func TestJoinOCSF(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name                string
		ocsf, raw, unmapped string
		want                string // rỗng: muốn lỗi
	}{
		{
			name: "đủ ba phần",
			ocsf: `{"class_uid":3002,"type_uid":300201}`, raw: "<38>a & b", unmapped: `{"ssh_version":"ssh2"}`,
			want: `{"class_uid":3002,"raw_data":"<38>a & b","type_uid":300201,"unmapped":{"ssh_version":"ssh2"}}`,
		},
		{name: "không có gì thêm", ocsf: `{"class_uid":0}`, want: `{"class_uid":0}`},
		{name: "số quá 2^53 giữ nguyên", ocsf: `{"time":9007199254740993}`, want: `{"time":9007199254740993}`},
		{
			name: "NUL và byte không phải UTF-8", ocsf: `{}`, raw: "a\x00\xff\xfeb",
			want: `{"raw_data":"a\u0000\ufffd\ufffdb"}`,
		},
		{name: "ocsf_json hỏng", ocsf: `{`},
		{name: "ocsf_json không phải đối tượng", ocsf: `null`},
		{name: "unmapped_json hỏng", ocsf: `{}`, unmapped: `{"a":`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := chquery.JoinOCSF([]byte(tc.ocsf), []byte(tc.raw), []byte(tc.unmapped))
			if tc.want == "" {
				if err == nil {
					t.Fatalf("JoinOCSF = %s, muốn lỗi", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("JoinOCSF: %v", err)
			}
			// So theo giá trị: cách viết chuỗi thoát không phải là điều đang kiểm.
			if diff := cmp.Diff(decoded(t, []byte(tc.want)), decoded(t, got)); diff != "" {
				t.Errorf("JoinOCSF (-muốn +nhận):\n%s\nnhận %s", diff, got)
			}
		})
	}
}

// decoded giải mã JSON, giữ số ở dạng json.Number để số lớn không bị làm tròn khi so.
func decoded(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		t.Fatalf("không phải JSON: %v: %s", err, b)
	}
	return v
}

func TestIPText(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"::":                 "",
		"::ffff:203.0.113.9": "203.0.113.9",
		"::ffff:0.0.0.0":     "0.0.0.0",
		"2001:db8::9":        "2001:db8::9",
		"::1":                "::1",
	} {
		if got := chquery.IPText(netip.MustParseAddr(in)); got != want {
			t.Errorf("IPText(%s) = %q, muốn %q", in, got, want)
		}
	}
	if got := chquery.IPText(netip.Addr{}); got != "" {
		t.Errorf("IPText(rỗng) = %q, muốn rỗng", got)
	}
}
