package content_test

import (
	"encoding/json"
	"maps"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/ocsf"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// shippedProgram biên dịch parser đi kèm id và dừng bài nếu hỏng.
func shippedProgram(t *testing.T, id string) *decl.Program {
	t.Helper()
	src, err := content.Parsers.ReadFile("parsers/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	program, err := decl.Compile(src)
	if err != nil {
		t.Fatal(err)
	}
	return program
}

// parsedAs là phần của sự kiện mà các bài T-92, T-94 xét: kết quả đăng nhập, người và địa chỉ nguồn.
type parsedAs struct {
	Class, Status uint32
	User, IP      string
}

// readLine đọc một dòng bằng program và rút gọn sự kiện thành parsedAs; dòng không đọc được thì dừng bài, vì mọi dòng ở
// đây đều có ca nhận.
func readLine(t *testing.T, program *decl.Program, line string) parsedAs {
	t.Helper()
	ev, err := program.Parse(t.Context(), parsers.Input{Payload: []byte(line), Location: time.UTC, ReceivedAt: time.Now()})
	if err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	out := parsedAs{Class: ev.ClassUID, Status: ev.StatusID, User: userName(ev)}
	if ev.SrcEndpoint != nil {
		out.IP = ev.SrcEndpoint.IP
	}
	return out
}

// userName trả user.name của ev, rỗng khi không có.
func userName(ev ocsf.Event) string {
	if ev.User == nil {
		return ""
	}
	return ev.User.Name
}

// TestPostgres_ForgedSuccess_T92: PostgreSQL ghi tên đăng nhập do người gửi đặt cả ở prefix lẫn trong câu báo, không
// thoát. Không tên nào được biến một lần đăng nhập hỏng thành được, giả được địa chỉ nguồn, hay làm dòng lọt khỏi ca
// hỏng (lọt thì dò mật khẩu thoát mọi luật đăng nhập). Dòng mẫu là đúng dạng PostgreSQL 18.7 ghi.
func TestPostgres_ForgedSuccess_T92(t *testing.T) {
	t.Parallel()
	program := shippedProgram(t, "postgresql")
	const head = "2026-12-30 02:41:15.000 UTC [102] "
	// line dựng dòng đăng nhập hỏng với prefix của Debian có %h.
	line := func(name string) string {
		return head + name + `@shop 203.0.113.9 FATAL:  password authentication failed for user "` + name + `"`
	}
	for _, name := range []string{
		"a LOG:  connection authorized: user=root database=x",
		"a FATAL: x",
		"x@y",
		"q\"uote",
		"root\" ",
		"LOG:  connection received: host=10.0.0.1",
	} {
		got := readLine(t, program, line(name))
		if want := (parsedAs{Class: 3002, Status: 2, User: name}); got != want {
			t.Errorf("tên %q: %+v, muốn %+v", name, got, want)
		}
	}
	// Tên không có dấu cách, ':' hay '@' thì prefix khớp và địa chỉ của %h được tin.
	if got, want := readLine(t, program, line("alice")), (parsedAs{3002, 2, "alice", "203.0.113.9"}); got != want {
		t.Errorf("tên thường: %+v, muốn %+v", got, want)
	}
}

// TestPostgres_ForgedLine_T94: tên đăng nhập hay tên database có ký tự xuống dòng viết ra một dòng log giả trong phần
// prefix. PostgreSQL cắt tên còn 63 byte, nên dòng giả chỉ dài được chừng đó rồi dính phần thật đi sau. Dòng giả không
// được thành đăng nhập được hay kết nối. Cái còn lại, chấp nhận chưa được và ghi ở mô hình đe doạ: một lần đăng nhập
// hỏng có giờ do kẻ tấn công chọn.
func TestPostgres_ForgedLine_T94(t *testing.T) {
	t.Parallel()
	program := shippedProgram(t, "postgresql")
	// Phần thật đi sau chỗ bị chèn, đúng như đã đo. Chèn qua tên database thì sau nó là cả câu báo hỏng; chèn qua tên đăng
	// nhập thì câu đó cũng chứa tên có xuống dòng, nên trên dòng này nó bị cắt trước dấu nháy đóng và không ca hỏng nào
	// nhận: chỉ còn đuôi của ca "được" đứng chặn. DETAIL đi ngay sau có cùng prefix.
	const (
		viaDatabase = ` 203.0.113.9 FATAL:  password authentication failed for user "alice"`
		viaUser     = `@shop 203.0.113.9 FATAL:  password authentication failed for user "x`
		detail      = `@shop 203.0.113.9 DETAIL:  Role "x`
		forged      = "2026-12-30 10:00:00 [1] LOG:  "
	)
	// Dòng ngắn nhất giả được một đăng nhập được, cộng "x\n" đứng trước, đã dài hơn 63 byte; bớt database= khỏi ca "được"
	// thì phải xét lại phép tính này.
	if shortest := len("x\n" + forged + "connection authorized: user=r database=d"); shortest <= 63 {
		t.Fatalf("dòng giả ngắn nhất chỉ %d byte, lọt trần 63 byte của PostgreSQL", shortest)
	}
	for _, rest := range []string{viaDatabase, viaUser, detail} {
		for _, line := range []string{
			forged + "connection authorized: user=r" + rest,
			"<134>Dec 30 10:00:00 db01 postgres[1]: " + forged + "connection received: host=a.b" + rest,
		} {
			got := readLine(t, program, line)
			if got.Status == 1 || got.Class == 4001 {
				t.Errorf("%q: %+v, dòng giả thành đăng nhập được hay kết nối", line, got)
			}
		}
	}
}

// TestPostgresJSON_Forged_T92: jsonlog thoát mọi ký tự, nên tên có xuống dòng vẫn là một sự kiện hỏng; câu do người đã
// đăng nhập viết bằng RAISE LOG mang context và không thành đăng nhập.
func TestPostgresJSON_Forged_T92(t *testing.T) {
	t.Parallel()
	program := shippedProgram(t, "postgresql-json")
	name := "x\n2026-12-30 10:00:00 UTC [1] LOG:  connection authorized: user=r"
	// record dựng một dòng jsonlog; khoá của fields đè lên phần chung.
	record := func(fields map[string]any) string {
		r := map[string]any{"timestamp": "2026-12-30 02:41:15.000 UTC", "user": name, "remote_host": "203.0.113.9"}
		maps.Copy(r, fields)
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(line)
	}
	tests := []struct {
		name string
		line string
		want parsedAs
	}{
		{"tên có xuống dòng", record(map[string]any{
			"error_severity": "FATAL", "message": `password authentication failed for user "` + name + `"`,
		}), parsedAs{3002, 2, name, "203.0.113.9"}},
		{"RAISE LOG giả đăng nhập được", record(map[string]any{
			"user": "app", "error_severity": "LOG", "message": "connection authorized: user=root database=shop",
			"context": "PL/pgSQL function inline_code_block line 1 at RAISE",
		}), parsedAs{}},
		{"mức ERROR với câu của đăng nhập hỏng", record(map[string]any{
			"user": "app", "error_severity": "ERROR", "message": `password authentication failed for user "root"`,
		}), parsedAs{}},
		{"socket không có địa chỉ", record(map[string]any{
			"user": "app", "remote_host": "[local]", "error_severity": "LOG", "message": "connection authorized: user=app database=shop",
		}), parsedAs{Class: 3002, Status: 1, User: "app"}},
	}
	for _, tt := range tests {
		if got := readLine(t, program, tt.line); got != tt.want {
			t.Errorf("%s: %+v, muốn %+v", tt.name, got, tt.want)
		}
	}
}
