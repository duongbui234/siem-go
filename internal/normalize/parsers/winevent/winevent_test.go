package winevent_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/normalize/parsers/winevent"
)

// event dựng một sự kiện từ ruột của System và phần sau nó.
func event(system, rest string) string {
	return "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>" + system + "</System>" + rest + "</Event>"
}

// system là phần System của một đăng nhập.
const system = `<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{x}'/><EventID Qualifiers='0'>4624</EventID>` +
	`<TimeCreated SystemTime='2026-12-30T03:00:00.1234567Z'/><Channel>Security</Channel><Computer>WIN-01</Computer><Security/>`

// TestParse: trường của System, EventData và UserData ra đúng tên, thực thể được giải, và chữ của bên phát sự kiện không
// đè được phần Windows ghi.
func TestParse(t *testing.T) {
	t.Parallel()
	head := []winevent.Field{
		{Name: "EventID", Value: "4624"},
		{Name: "Channel", Value: "Security"},
		{Name: "Provider_Name", Value: "Microsoft-Windows-Security-Auditing"},
		{Name: "Computer", Value: "WIN-01"},
	}
	for _, tt := range []struct {
		name string
		rest string
		want []winevent.Field // phần đứng sau bốn trường của System
	}{
		{name: "không có dữ liệu", rest: ""},
		{
			name: "EventData, thực thể, giá trị rỗng",
			rest: `<EventData><Data Name='TargetUserName'>an</Data><Data Name='CommandLine'>&quot;a b.exe&quot; &lt;in &amp;x</Data><Data Name='Empty'/></EventData>`,
			want: []winevent.Field{{Name: "TargetUserName", Value: "an"}, {Name: "CommandLine", Value: `"a b.exe" <in &x`}, {Name: "Empty"}},
		},
		{
			name: "Data không tên và tên lặp nối lại",
			rest: `<EventData><Data>một</Data><Data>hai</Data><Binary>00</Binary></EventData>`,
			want: []winevent.Field{{Name: "Data", Value: "một\nhai"}},
		},
		{
			name: "tên lạ và tên dành riêng",
			rest: `<EventData><Data Name='a b.c'>1</Data><Data Name='Channel'>Application</Data><Data Name='event_key'>x</Data></EventData>`,
			want: []winevent.Field{{Name: "a_b_c", Value: "1"}, {Name: "Data_Channel", Value: "Application"}, {Name: "Data_event_key", Value: "x"}},
		},
		{
			name: "UserData và phần lạ",
			rest: `<RenderingInfo><Message>x</Message></RenderingInfo><UserData><LogFileCleared xmlns='x'>` +
				`<SubjectUserName>admin</SubjectUserName><Nested><a>1</a><b>2</b></Nested></LogFileCleared></UserData>`,
			want: []winevent.Field{{Name: "SubjectUserName", Value: "admin"}, {Name: "Nested", Value: "12"}},
		},
		{
			name: "ký tự XML cấm và byte không phải UTF-8 thành U+FFFD",
			rest: "<EventData><Data Name='CommandLine'>a\x01b\xffc&#1;d&#x1F;e&#xD800;f&#9999999999;g&#10;h</Data></EventData>",
			want: []winevent.Field{{Name: "CommandLine", Value: "a\uFFFDb\uFFFDc\uFFFDd\uFFFDe\uFFFDf\uFFFDg\nh"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := winevent.Parse([]byte("<?xml version='1.0'?> " + event(system, tt.rest) + "\n"))
			if err != nil {
				t.Fatal(err)
			}
			want := winevent.Event{
				Key: "Security/Microsoft-Windows-Security-Auditing/4624", Computer: "WIN-01",
				Time:   time.Date(2026, 12, 30, 3, 0, 0, 123456700, time.UTC),
				Fields: append(append([]winevent.Field{}, head...), tt.want...),
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("sai (-muốn +được):\n%s", diff)
			}
		})
	}
}

// TestParse_Rejects: thứ không phải một sự kiện trọn vẹn, hay vượt trần, thành lỗi ErrSyntax; thông báo không chép chữ
// nào của dòng.
func TestParse_Rejects(t *testing.T) {
	t.Parallel()
	var many strings.Builder
	for i := range 300 {
		fmt.Fprintf(&many, "<Data Name='n%d'>x</Data>", i)
	}
	deep := strings.Repeat("<a>", 40) + strings.Repeat("</a>", 40)
	for name, line := range map[string]string{
		"rỗng":                       "",
		"chữ thường":                 "Failed password for root",
		"JSON":                       `{"System":"x"}`,
		"gốc khác":                   "<Evt><System><EventID>1</EventID></System></Evt>",
		"không có EventID":           event("<Channel>Security</Channel>", ""),
		"đóng sai thẻ":               event(system, "<secretTag></other>"),
		"bị cắt":                     event(system, "<EventData><Data Name='a'>x")[:120],
		"hai sự kiện một dòng":       event(system, "") + event(system, ""),
		"chữ sau sự kiện":            event(system, "") + " thêm",
		"chữ trước sự kiện":          "x " + event(system, ""),
		"thực thể tự đặt":            `<!DOCTYPE e [<!ENTITY a "aaaa">]>` + event(system, "<EventData><Data>&a;</Data></EventData>"),
		"quá nhiều trường":           event(system, "<EventData>"+many.String()+"</EventData>"),
		"lồng quá sâu":               event(system, deep),
		"lồng quá sâu trong dữ liệu": event(system, "<EventData><Data>"+deep+"</Data></EventData>"),
	} {
		_, err := winevent.Parse([]byte(line))
		if !errors.Is(err, parsers.ErrSyntax) {
			t.Errorf("%s: lỗi = %v, muốn ErrSyntax", name, err)
		} else if strings.Contains(err.Error(), "secretTag") || strings.Contains(err.Error(), "aaaa") {
			t.Errorf("%s: lỗi chép chữ của dòng: %v", name, err)
		}
	}
}

// FuzzWinEvent_T09: byte bất kỳ không làm panic, và sự kiện đọc được luôn nằm trong trần, tên trường luôn là chữ, số hay
// "_".
func FuzzWinEvent_T09(f *testing.F) {
	f.Add(event(system, "<EventData><Data Name='a'>x</Data></EventData>"))
	f.Add(event(system, "<UserData><A><B>1</B></A></UserData>"))
	f.Add("<Event><System><EventID>1</EventID></System>&#x0;\x00\xff</Event>")
	f.Add("<Event>" + strings.Repeat("<a>", 100))
	f.Add("&#;&#x;&#xFFFFFFFFFFFF;&#")
	f.Fuzz(func(t *testing.T, line string) {
		ev, err := winevent.Parse([]byte(line))
		if err != nil {
			if !errors.Is(err, parsers.ErrSyntax) {
				t.Fatalf("lỗi không bọc ErrSyntax: %v", err)
			}
			return
		}
		if len(ev.Fields) > 260 {
			t.Fatalf("%d trường", len(ev.Fields))
		}
		for _, field := range ev.Fields {
			if field.Name == "" || len(field.Name) > 133 || strings.ContainsAny(field.Name, " .=\"'<>") {
				t.Fatalf("tên trường %q", field.Name)
			}
		}
	})
}
