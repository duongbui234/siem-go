package content_test

import (
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// TestMySQL_ForgedName_T92: tên đăng nhập do kẻ tấn công đặt được MySQL ghi nguyên, không thoát dấu nháy. Một tên chứa cả
// đoạn "'@'địa-chỉ" không được giả địa chỉ nguồn, không được biến đăng nhập hỏng thành được, và cũng không được làm dòng
// lọt khỏi ca hỏng: lọt thì dò mật khẩu với tên như vậy thoát mọi luật đăng nhập.
func TestMySQL_ForgedName_T92(t *testing.T) {
	src, err := content.Parsers.ReadFile("parsers/mysql.yaml")
	if err != nil {
		t.Fatal(err)
	}
	program, err := decl.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	const (
		errorLog = "2026-12-30T02:41:15.000000Z 12 [Note] [MY-010926] [Server] Access denied for user '"
		general  = "2026-12-30T02:41:15.000000Z\t   12 Connect\tAccess denied for user '"
		tail     = "'@'203.0.113.9' (using password: YES)"
	)
	names := []string{
		`x'@'10.0.0.1`,
		`x'@'10.0.0.1' (using password: NO)`,
		`app@10.0.0.1 on shop using TCP/IP`,
		``,
	}
	for _, head := range []string{errorLog, general} {
		for _, name := range names {
			line := head + name + tail
			ev, err := program.Parse(t.Context(), parsers.Input{Payload: []byte(line), Location: time.UTC, ReceivedAt: time.Now()})
			switch {
			case err != nil:
				t.Errorf("%q: %v", line, err)
			case ev.ClassUID != 3002 || ev.StatusID != 2:
				t.Errorf("%q: class %d, status %d, muốn đăng nhập hỏng", line, ev.ClassUID, ev.StatusID)
			case ev.SrcEndpoint == nil || ev.SrcEndpoint.IP != "203.0.113.9":
				t.Errorf("%q: nguồn %+v, muốn địa chỉ do máy chủ viết", line, ev.SrcEndpoint)
			case name != "" && (ev.User == nil || ev.User.Name != name):
				t.Errorf("%q: người %+v, muốn nguyên cả tên", line, ev.User)
			}
		}
	}
}
