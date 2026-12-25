// Package buildinfo nói binary này được build từ commit nào. siem-go đưa nó vào số đo siem_build_info; siemctl in nó lên phiếu
// khôi phục, vì dựng lại bằng một bản cũ hơn bản đã ghi thì lược đồ không khớp.
package buildinfo

import "runtime/debug"

// linked là phiên bản đặt lúc build bằng -ldflags "-X …/internal/platform/buildinfo.linked=v0.1.0-3-gabc". Chỉ image cần tới nó
// (Dockerfile): ở đó không có thư mục .git. Đừng đọc thẳng biến này, hỏi Version.
var linked string

// Version trả phiên bản của binary đang chạy.
func Version() string {
	info, _ := debug.ReadBuildInfo() // nil khi không đọc được: choose trả "dev"
	return choose(linked, info)
}

// choose chọn phiên bản. linked thắng khi có. Không có thì dùng thứ `go build` tự ghi vào binary khi build trong một cây git: phiên
// bản suy từ tag, giờ và mã commit, kèm "+dirty" khi cây còn sửa dở. Không có cả hai (go test, `go run` một tệp) thì là "dev". info
// nil được: binary không mang thông tin build.
func choose(linked string, info *debug.BuildInfo) string {
	switch {
	case linked != "":
		return linked
	case info != nil && info.Main.Version != "" && info.Main.Version != "(devel)":
		return info.Main.Version
	default:
		return "dev"
	}
}
