package app

import (
	"runtime/debug"
	"testing"
)

// TestBuildVersion: giá trị -ldflags thắng, rồi tới thứ `go build` tự ghi, rồi mới tới "dev". Ca "(devel)"
// là thứ Go ghi khi build ngoài cây git; để nó lọt ra thì /metrics nói một phiên bản không tra được.
func TestBuildVersion(t *testing.T) {
	t.Parallel()
	info := func(v string) *debug.BuildInfo { return &debug.BuildInfo{Main: debug.Module{Version: v}} }
	tests := []struct {
		name   string
		linked string
		info   *debug.BuildInfo
		want   string
	}{
		{name: "image: -ldflags thắng", linked: "v0.1.0-3-gabc", info: info("v0.0.9"), want: "v0.1.0-3-gabc"},
		{name: "go build trong cây git", info: info("v0.1.1-0.20261225080000-5041ba43d2c1+dirty"), want: "v0.1.1-0.20261225080000-5041ba43d2c1+dirty"},
		{name: "build ngoài cây git", info: info("(devel)"), want: "dev"},
		{name: "go test", info: info(""), want: "dev"},
		{name: "không có thông tin build", want: "dev"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := buildVersion(tt.linked, tt.info); got != tt.want {
				t.Errorf("buildVersion(%q, …) = %q, muốn %q", tt.linked, got, tt.want)
			}
		})
	}
}
