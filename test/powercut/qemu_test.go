package powercut

import (
	"slices"
	"strings"
	"testing"
)

// TestCheckArgs: dòng lệnh của chính bài thì qua; đổi một chữ làm fsync hết nghĩa thì bị từ chối, kèm chữ đó.
func TestCheckArgs(t *testing.T) {
	t.Parallel()
	good := machine{disk: "/tmp/a.qcow2", console: "/tmp/a.log", ssh: 1, ingest: 2, seed: "http://10.0.2.2:3/"}.args()
	drive := slices.Index(good, "-drive") + 1
	// with trả bản sao của good với phần ổ đĩa đã đổi.
	with := func(old, now string) []string {
		a := slices.Clone(good)
		a[drive] = strings.Replace(a[drive], old, now, 1)
		return a
	}
	tests := []struct {
		name string
		args []string
		want string // rỗng là phải qua
	}{
		{name: "dòng lệnh của bài", args: good},
		{name: "cache=unsafe", args: with("writeback", "unsafe"), want: "cache=unsafe"},
		{name: "không nói cache", args: with(",cache=writeback", ""), want: "cache=writeback"},
		{name: "snapshot của riêng ổ", args: with("cache=writeback", "cache=writeback,snapshot=on"), want: "snapshot=on"},
		{name: "bỏ lệnh đẩy", args: with("cache=writeback", "cache=writeback,cache.no-flush=on"), want: "no-flush"},
		{name: "-snapshot", args: append(slices.Clone(good), "-snapshot"), want: "-snapshot"},
		{name: "--snapshot", args: append(slices.Clone(good), "--snapshot"), want: "-snapshot"},
		{name: "thêm ổ thứ hai", args: append(slices.Clone(good), "-drive", "file=b,cache=writeback"), want: "2 drives"},
		{name: "không có ổ nào", args: []string{"-enable-kvm"}, want: "0 drives"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkArgs(tt.args)
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("checkArgs() = %v, muốn qua", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Errorf("checkArgs() = %v, muốn lỗi có %q", err, tt.want)
			}
		})
	}
}
