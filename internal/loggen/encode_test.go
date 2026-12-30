package loggen

import (
	"strings"
	"testing"
	"time"
)

// Test trong Go: file kết thúc bằng _test.go, hàm tên TestXxx(t *testing.T).
// Chạy: `go test ./...`. Không cần Jest, không cần thư viện assert: so sánh bằng
// if rồi gọi t.Errorf (báo lỗi, chạy tiếp) hoặc t.Fatalf (báo lỗi, dừng test).
//
// Mẫu dưới đây là TABLE-DRIVEN TEST, kiểu viết test đặc trưng của Go: một bảng
// các ca (tên, đầu vào, kết quả mong đợi) rồi một vòng lặp chạy t.Run cho từng
// ca. Giống `test.each` của Jest. Thêm một ca chỉ là thêm một dòng vào bảng.

var ict = time.FixedZone("ICT", 7*3600) // UTC+7, giờ Việt Nam

func sshdRecord() Record {
	return Record{
		Time:     time.Date(2026, 11, 25, 9, 15, 2, 123456789, ict),
		Host:     "bastion-01",
		App:      "sshd",
		PID:      2211,
		Facility: FacilityAuthPriv,
		Severity: SeverityInfo,
		Kind:     KindSSHD,
		Message:  "Failed password for root from 5.188.1.2 port 51514 ssh2",
	}
}

func TestEncoders(t *testing.T) {
	full := sshdRecord()

	empty := Record{ // mọi trường header rỗng ⇒ NILVALUE "-"
		Time:     time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC),
		Facility: FacilityUser,
		Severity: SeverityInfo,
		Message:  "xin chào",
	}

	weird := full
	weird.Host = "máy chủ 1"            // thay theo BYTE: "á" là 2 byte UTF-8 ⇒ "__", "ủ" là 3 byte ⇒ "___"
	weird.App = strings.Repeat("x", 60) // dài hơn 48 ⇒ bị cắt

	tests := []struct {
		name string
		enc  Encoder
		in   Record
		want string
	}{
		{
			name: "rfc5424 đầy đủ",
			enc:  RFC5424{},
			in:   full,
			want: `<86>1 2026-11-25T09:15:02.123456+07:00 bastion-01 sshd 2211 sshd - Failed password for root from 5.188.1.2 port 51514 ssh2`,
		},
		{
			name: "rfc5424 trường rỗng thành NILVALUE, UTC ghi là Z",
			enc:  RFC5424{},
			in:   empty,
			want: `<14>1 2026-01-05T00:00:00.000000Z - - - - - xin chào`,
		},
		{
			name: "rfc5424 nắn header",
			enc:  RFC5424{},
			in:   weird,
			want: `<86>1 2026-11-25T09:15:02.123456+07:00 m__y_ch____1 ` + strings.Repeat("x", 48) +
				` 2211 sshd - Failed password for root from 5.188.1.2 port 51514 ssh2`,
		},
		{
			name: "rfc3164 có PID",
			enc:  RFC3164{},
			in:   full,
			want: `<86>Nov 25 09:15:02 bastion-01 sshd[2211]: Failed password for root from 5.188.1.2 port 51514 ssh2`,
		},
		{
			name: "rfc3164 ngày một chữ số đệm khoảng trắng, không PID",
			enc:  RFC3164{},
			in:   empty,
			want: `<14>Jan  5 00:00:00 - -: xin chào`,
		},
		{
			name: "raw chỉ có message",
			enc:  Raw{},
			in:   full,
			want: full.Message,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := string(tc.enc.Encode(nil, tc.in))
			if got != tc.want {
				// %s cho chuỗi; in cả got và want trên dòng riêng để dễ so.
				t.Errorf("Encode()\n got: %s\nwant: %s", got, tc.want)
			}
		})
	}
}

// Encode phải NỐI vào dst chứ không ghi đè: đây là hợp đồng của kiểu "append".
func TestEncoders_NoiVaoDst(t *testing.T) {
	for _, enc := range []Encoder{RFC5424{}, RFC3164{}, Raw{}} {
		got := string(enc.Encode([]byte("PREFIX|"), sshdRecord()))
		if !strings.HasPrefix(got, "PREFIX|") {
			t.Errorf("%T làm mất dữ liệu có sẵn trong dst: %q", enc, got)
		}
	}
}

// Kiểu append cho phép tái dùng buffer mà không cấp phát thêm. testing.AllocsPerRun
// đếm số lần cấp phát trung bình. Test này khoá tính chất "0 cấp phát" lại:
// ai sửa encoder làm phát sinh cấp phát sẽ thấy test đỏ.
func TestEncoders_KhongCapPhat(t *testing.T) {
	r := sshdRecord()
	buf := make([]byte, 0, 1024)
	for _, enc := range []Encoder{RFC5424{}, RFC3164{}, Raw{}} {
		allocs := testing.AllocsPerRun(100, func() {
			buf = enc.Encode(buf[:0], r)
		})
		if allocs != 0 {
			t.Errorf("%T cấp phát %.1f lần mỗi bản ghi, muốn 0", enc, allocs)
		}
	}
}

// TestEncoders_WindowsXMLNguyen: sự kiện Windows đi nguyên ở mọi định dạng, không header syslog: parser đòi cả dòng là
// một <Event>.
func TestEncoders_WindowsXMLNguyen(t *testing.T) {
	r := securityRecord(t0, "WS-001", 4720, winField{"TargetUserName", "an"})
	for _, name := range []string{"rfc5424", "rfc3164", "raw"} {
		enc, err := NewEncoder(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(enc.Encode([]byte("x"), r)); got != "x"+r.Message {
			t.Errorf("%s = %q, muốn đúng Message", name, got)
		}
	}
}

func TestNewEncoder(t *testing.T) {
	for _, name := range []string{"rfc5424", "rfc3164", "raw"} {
		if _, err := NewEncoder(name); err != nil {
			t.Errorf("NewEncoder(%q) lỗi: %v", name, err)
		}
	}
	if _, err := NewEncoder("json"); err == nil {
		t.Error("NewEncoder(\"json\") phải báo lỗi")
	}
}

// BENCHMARK: hàm BenchmarkXxx(b *testing.B), chạy bằng
//
//	go test -bench=. -benchmem ./internal/loggen
//
// In ra ns/op (thời gian mỗi lần), B/op và allocs/op: số để so trước và sau khi tối ưu đường nóng.
func BenchmarkRFC5424(b *testing.B) {
	r := sshdRecord()
	buf := make([]byte, 0, 1024)
	b.ReportAllocs()
	for b.Loop() { // Go 1.24+: thay cho `for i := 0; i < b.N; i++`
		buf = RFC5424{}.Encode(buf[:0], r)
	}
}
