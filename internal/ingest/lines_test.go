package ingest

import (
	"bytes"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// numbered viết các dòng đã tách thành "số:nội dung" để so trong bảng.
func numbered(lines []line) []string {
	var out []string
	for _, l := range lines {
		out = append(out, strconv.FormatUint(l.no, 10)+":"+string(l.data))
	}
	return out
}

// Số dòng là vị trí trong thân, kể cả dòng trống bị bỏ qua, nên gửi lại cùng thân ra cùng
// event_id (LLD 03 mục 3.8).
func TestSplitLines_INV11(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		body  string
		limit int
		want  []string
		ok    bool
	}{
		{name: "dòng cuối không cần xuống dòng", body: "a\nb", limit: 10, want: []string{"0:a", "1:b"}, ok: true},
		{name: "bỏ một \\r cuối", body: "a\r\nb\r\r\n", limit: 10, want: []string{"0:a", "1:b\r"}, ok: true},
		{name: "\\r ở giữa giữ nguyên", body: "a\rb", limit: 10, want: []string{"0:a\rb"}, ok: true},
		{name: "dòng trống vẫn chiếm một số", body: "a\n\n \t \n\r\nb\n", limit: 10, want: []string{"0:a", "4:b"}, ok: true},
		{name: "khoảng trắng quanh nội dung giữ nguyên", body: " x \n", limit: 10, want: []string{"0: x "}, ok: true},
		{name: "thân rỗng", body: "", limit: 10, ok: true},
		{name: "toàn dòng trống", body: "\n\n\n", limit: 10, ok: true},
		{name: "đúng trần", body: "a\n\nb\n", limit: 2, want: []string{"0:a", "2:b"}, ok: true},
		{name: "quá trần", body: "a\nb\nc", limit: 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, ok := splitLines([]byte(tt.body), tt.limit)
			if ok != tt.ok {
				t.Fatalf("ok = %v, muốn %v", ok, tt.ok)
			}
			if diff := cmp.Diff(tt.want, numbered(got)); diff != "" {
				t.Errorf("dòng (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Thân do người lạ gửi: với mọi chuỗi byte, mỗi dòng trả về đúng là đoạn thứ no của thân, mọi đoạn
// không được trả về đều trống, và không quá trần.
func FuzzSplitLines(f *testing.F) {
	for _, s := range []string{"", "a", "a\nb\n", "\r\n\r\n", " \n\tx\r\n", "a\x00b\n\xff"} {
		f.Add([]byte(s), 3)
	}
	f.Fuzz(func(t *testing.T, body []byte, limit int) {
		if limit < 0 {
			t.Skip()
		}
		segments := bytes.Split(body, []byte("\n"))
		var content []uint64
		for i, s := range segments {
			if len(bytes.TrimSpace(s)) > 0 {
				content = append(content, uint64(i))
			}
		}
		lines, ok := splitLines(body, limit)
		if ok != (len(content) <= limit) {
			t.Fatalf("ok = %v với %d dòng có nội dung, trần %d", ok, len(content), limit)
		}
		if !ok {
			return
		}
		var got []uint64
		for _, l := range lines {
			got = append(got, l.no)
			if want := bytes.TrimSuffix(segments[l.no], []byte("\r")); !bytes.Equal(l.data, want) {
				t.Fatalf("dòng %d = %q, muốn %q", l.no, l.data, want)
			}
		}
		if diff := cmp.Diff(content, got); diff != "" {
			t.Fatalf("số dòng (-muốn +nhận):\n%s", diff)
		}
	})
}
