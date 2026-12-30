package content_test

import (
	"encoding/json"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/loggen"
	"github.com/duongbui234/siem-go/internal/normalize"
)

// TestShippedSSHD_ReadsLoggen_TD39: chính bộ sinh log đã làm nguồn gia-lap báo 49,9% dòng hỏng (TD-39). Mọi dòng nó
// sinh đều đọc được bằng sshd và linux-auth đi kèm, nên không sự kiện nào mang parse_error; dòng đăng nhập vẫn là 3002,
// dòng còn lại là lớp 0 (ADR-0050). Bài đi qua đúng đường của normalizer (TrialShipped) vì parse_error do đường đó ghi.
// Nằm ở gói content vì nó nói một tính chất của nội dung đi kèm, và gói normalize không được import loggen (F-01).
func TestShippedSSHD_ReadsLoggen_TD39(t *testing.T) {
	t.Parallel()
	const lines = 2000
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	rng := rand.New(rand.NewPCG(39, 50)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
	var encoder loggen.RFC5424
	raw := make([][]byte, lines)
	for i := range raw {
		raw[i] = encoder.Encode(nil, loggen.SSHD{}.Next(now.Add(-time.Duration(i)*time.Second), rng))
	}
	for _, parser := range []string{"sshd", "linux-auth"} {
		tried, err := normalize.TrialShipped(t.Context(), parser, "bastion", time.UTC, now, raw)
		if err != nil {
			t.Fatalf("parser %s: %v", parser, err)
		}
		classes := map[uint32]int{}
		for i, line := range tried {
			ev := line.Event
			if ev == nil || ev.GetParseError() != "" {
				t.Fatalf("%s: dòng %d của loggen: parse_error %q: %s", parser, i, ev.GetParseError(), raw[i])
			}
			classes[ev.GetClassUid()]++
		}
		// Khoảng một nửa số dòng của bộ sinh là đăng nhập (40% Accepted, 10% Failed). Thiếu một trong hai nhóm thì bài
		// này không còn kiểm được gì.
		if classes[3002] < lines/4 || classes[0] < lines/4 || classes[3002]+classes[0] != lines {
			t.Errorf("%s: số dòng theo lớp = %v", parser, classes)
		}
	}
}

// TestShippedCEF_ReadsLoggen_T39: bộ sinh tường lửa của loggen (CEF) đi qua parser cef đi kèm, dù đến bằng RFC 5424,
// RFC 3164 hay không có header: mọi dòng là Network Activity có đủ đích, cổng và địa chỉ, không dòng nào mang
// parse_error. Đây là chỗ luật quét cổng đọc dst_endpoint.port.
func TestShippedCEF_ReadsLoggen_T39(t *testing.T) {
	t.Parallel()
	const lines = 600
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for name, encoder := range map[string]loggen.Encoder{
		"rfc5424": loggen.RFC5424{}, "rfc3164": loggen.RFC3164{}, "raw": loggen.Raw{},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rng := rand.New(rand.NewPCG(39, 3)) //nolint:gosec // G404: dữ liệu thử, cần lặp lại được
			raw := make([][]byte, lines)
			for i := range raw {
				raw[i] = encoder.Encode(nil, loggen.Firewall{}.Next(now.Add(-time.Duration(i)*time.Second), rng))
			}
			tried, err := normalize.TrialShipped(t.Context(), "cef", "tuong-lua", time.UTC, now, raw)
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range tried {
				ev := line.Event
				if ev == nil || ev.GetParseError() != "" || ev.GetClassUid() != 4001 {
					t.Fatalf("dòng %d: %+v: %s", i, ev, raw[i])
				}
				var got struct {
					Src struct {
						IP   string `json:"ip"`
						Port int    `json:"port"`
					} `json:"src_endpoint"`
					Dst struct {
						IP   string `json:"ip"`
						Port int    `json:"port"`
					} `json:"dst_endpoint"`
				}
				if err := json.Unmarshal(ev.GetOcsfJson(), &got); err != nil {
					t.Fatal(err)
				}
				if got.Src.IP == "" || got.Src.Port == 0 || got.Dst.IP == "" || got.Dst.Port == 0 {
					t.Fatalf("dòng %d thiếu đầu mạng %+v: %s", i, got, raw[i])
				}
			}
		})
	}
}

// TestShippedNetwork_Broken_T40: dòng hỏng của ba thiết bị mạng không biến thành một sự kiện mạng sai. Thứ bộ đọc
// không đọc được (JSON cụt, nháy không đóng) hay giá trị không đổi được (địa chỉ không phải IP) cho Base Event có
// parse_error; filterlog thiếu cột đích thì đọc được nhưng chưa có lớp. Mọi trường hợp dòng gốc vẫn vào kho (INV-04).
func TestShippedNetwork_Broken_T40(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	const filterlog = "<134>Dec 30 10:00:00 filterlog[4211]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,1,0,DF,6,tcp,60,"
	for _, tt := range []struct {
		name, parser, line string
		parseError         bool
	}{
		{name: "EVE cụt giữa chừng", parser: "suricata", line: `{"event_type":"flow","src_ip":"10.0.0.1","dest_ip":`, parseError: true},
		{name: "FortiGate nháy không đóng", parser: "fortigate", line: `<189>type="traffic" dstip=10.0.0.2 msg="x`, parseError: true},
		{name: "filterlog địa chỉ sai", parser: "pfsense", line: filterlog + "10.0.0.1,khong-phai-ip,1,2,0", parseError: true},
		{name: "filterlog thiếu cột đích", parser: "pfsense", line: filterlog + "10.0.0.1"},
	} {
		src, err := content.Parsers.ReadFile("parsers/" + tt.parser + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		got, err := normalize.Trial(t.Context(), src, time.UTC, now, [][]byte{[]byte(tt.line)})
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		ev := got[0].Event
		if ev == nil || ev.GetClassUid() != 0 || (ev.GetParseError() != "") != tt.parseError || string(ev.GetRawData()) != tt.line {
			t.Errorf("%s: %+v", tt.name, ev)
		}
	}
}
