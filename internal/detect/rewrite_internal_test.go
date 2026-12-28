package detect

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestRewrite: đổi chế độ chỉ đổi đúng hai giá trị. Chú thích, thứ tự khoá, dấu nháy, chữ tiếng Việt đứng trước trên
// cùng dòng và xuống dòng kiểu Windows đều còn nguyên.
func TestRewrite(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, in, want string }{
		{
			"dạng khối, có chú thích",
			"# luật dò mật khẩu\nid: a\nversion: 1 # bản đầu\nname: A\nmode: record   # đang theo dõi\nevery: 1m\n",
			"# luật dò mật khẩu\nid: a\nversion: 2 # bản đầu\nname: A\nmode: alert   # đang theo dõi\nevery: 1m\n",
		},
		{
			"dấu nháy giữ kiểu cũ",
			"version: 1\nmode: \"record\"\n",
			"version: 2\nmode: \"alert\"\n",
		},
		{
			"một dòng, chữ có dấu đứng trước",
			"{name: Dò mật khẩu, mode: 'record', version: 1}\n",
			"{name: Dò mật khẩu, mode: 'alert', version: 2}\n",
		},
		{
			"xuống dòng kiểu Windows, không xuống dòng cuối",
			"version: 1\r\nmode: record",
			"version: 2\r\nmode: alert",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := rewrite(tt.in, 2, ModeAlert)
			if err != nil {
				t.Fatalf("rewrite: %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("(-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// TestRewrite_Refused: cách viết không sửa tại chỗ được thì nói ra, không đoán. Sửa nhầm chỗ là lưu một luật khác với
// thứ người viết nhìn thấy.
func TestRewrite_Refused(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, in string }{
		{"thiếu mode", "version: 1\n"},
		{"mode là bí danh", "name: &m record\nversion: 1\nmode: *m\n"},
		{"version mang thẻ kiểu", "version: !!int 1\nmode: record\n"},
		{"mode viết dạng khối", "version: 1\nmode: >-\n  record\n"},
		{"không phải YAML", "version: [\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got, err := rewrite(tt.in, 2, ModeAlert); !errors.Is(err, errRewrite) {
				t.Errorf("rewrite = %q, %v; muốn errRewrite", got, err)
			}
		})
	}
}

// TestNextVersion: ô sửa của trang điền sẵn tệp với version cộng một, mode và mọi byte khác giữ nguyên; tệp không sửa
// tại chỗ được thì trả như cũ thay vì một tệp rỗng.
func TestNextVersion(t *testing.T) {
	t.Parallel()
	const in = "# ghi chú\nversion: 3\nmode: paused\nname: x\n"
	if got, want := NextVersion(in, 4), "# ghi chú\nversion: 4\nmode: paused\nname: x\n"; got != want {
		t.Errorf("NextVersion = %q, muốn %q", got, want)
	}
	for _, broken := range []string{"version: [\n", "name: x\n", "version: !!int 1\nmode: record\n"} {
		if got := NextVersion(broken, 2); got != broken {
			t.Errorf("NextVersion(%q) = %q, muốn giữ nguyên", broken, got)
		}
	}
}
