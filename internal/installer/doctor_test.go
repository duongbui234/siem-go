package installer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// insideJSON là câu trả lời của `siemctl doctor -inside -json` mà Docker giả in ra.
func insideJSON(t *testing.T, findings ...Finding) string {
	t.Helper()
	data, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// doctorFixture dựng một bản cài đã xong mà mọi phép khám đều xanh: container chạy từ hai ngày trước, nửa trong mạng
// trả một dòng xanh.
func doctorFixture(t *testing.T) (dir string, m *fakeMachine, d *fakeDocker) {
	t.Helper()
	dir, m, d = installedFixture(t)
	started := time.Now().Add(-48 * time.Hour)
	for _, service := range []string{serviceKafka, serviceClickHouse, servicePostgres, serviceSIEM} {
		d.containers = append(d.containers, Container{Service: service, State: "running", Health: "healthy", StartedAt: started})
	}
	d.noise = map[string]string{"doctor": insideJSON(t, Finding{Check: CheckKafka, Detail: "đủ topic"})}
	return dir, m, d
}

// examine chạy Doctor một lần bằng siemctl phiên bản version.
func examine(t *testing.T, dir, version string, m *fakeMachine, d *fakeDocker) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := New(Options{Dir: dir, Version: version}, testEnv(), m, d, &out).Doctor(t.Context())
	return out.String(), err
}

// container trả con trỏ tới container giả của service.
func container(t *testing.T, d *fakeDocker, service string) *Container {
	t.Helper()
	for i := range d.containers {
		if d.containers[i].Service == service {
			return &d.containers[i]
		}
	}
	t.Fatalf("không có container %s", service)
	return nil
}

// TestDoctor_AllGreen: bản cài khoẻ thì không lỗi, và nửa trong mạng được gọi đúng cách.
func TestDoctor_AllGreen(t *testing.T) {
	t.Parallel()
	dir, m, d := doctorFixture(t)
	out, err := examine(t, dir, testVersion, m, d)
	if err != nil || !strings.Contains(out, "Tất cả xanh.") {
		t.Fatalf("Doctor = %v, muốn xanh:\n%s", err, out)
	}
	var inside []string
	for _, call := range d.calls {
		if args := command(call); strings.Contains(strings.Join(args, " "), "doctor -inside -json") {
			inside = args
		}
	}
	want := "run --rm -T --no-deps siemctl doctor -inside -json -config /etc/siem-go/siem.yaml"
	if got := strings.Join(inside, " "); !strings.HasSuffix(got, want) {
		t.Errorf("lệnh khám trong mạng = %q, muốn kết thúc bằng %q", got, want)
	}
	// Đĩa đứng đầu, rồi container, rồi nửa trong mạng.
	disk, containers, kafka := strings.Index(out, "đĩa"), strings.Index(out, "container"), strings.Index(out, "kafka       đủ topic")
	if disk < 0 || containers < disk || kafka < containers {
		t.Errorf("thứ tự in sai (%d, %d, %d):\n%s", disk, containers, kafka, out)
	}
}

// TestDoctor_InsideHintsNameTheDir: gợi ý của nửa trong container ra tới màn hình với thư mục cài thật, để chép là
// chạy được.
func TestDoctor_InsideHintsNameTheDir(t *testing.T) {
	t.Parallel()
	dir, m, d := doctorFixture(t)
	d.noise["doctor"] = insideJSON(t, Finding{
		Check: CheckBackup, Level: Yellow, Detail: "sao lưu chưa lần nào chạy xong",
		Hint: "siemctl -dir " + DirPlaceholder + " backup run",
	})
	out, err := examine(t, dir, testVersion, m, d)
	if !errors.Is(err, ErrDoctorYellow) {
		t.Fatalf("Doctor = %v, muốn vàng:\n%s", err, out)
	}
	if want := "siemctl -dir " + dir + " backup run"; !strings.Contains(out, want) || strings.Contains(out, DirPlaceholder) {
		t.Errorf("đầu ra phải có %q và không còn chỗ giữ chỗ:\n%s", want, out)
	}
}

// TestDoctor_HostFailures: mỗi kiểu hỏng của một phép ở máy chủ ra đúng mức và đúng câu.
func TestDoctor_HostFailures(t *testing.T) {
	t.Parallel()
	red, yellow := ErrDoctorRed, ErrDoctorYellow
	tests := []struct {
		name    string
		version string
		spoil   func(t *testing.T, dir string, m *fakeMachine, d *fakeDocker)
		want    error
		text    string
	}{
		{name: "đĩa dưới 20%", want: yellow, text: "(15%)", spoil: func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) {
			m.free, m.total = 15*gib, 100*gib
		}},
		{name: "đĩa dưới 10%", want: red, text: "(9%)", spoil: func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) {
			m.free, m.total = 9*gib, 100*gib
		}},
		{name: "container dừng", want: red, text: "kafka: không chạy (exited)", spoil: func(t *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			container(t, d, serviceKafka).State = "exited"
		}},
		{name: "container không khoẻ", want: red, text: "clickhouse: không khoẻ", spoil: func(t *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			container(t, d, serviceClickHouse).Health = "unhealthy"
		}},
		{name: "container đang khởi động", want: yellow, text: "chưa khoẻ", spoil: func(t *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			container(t, d, servicePostgres).Health = "starting"
		}},
		{name: "khởi động lại nhiều lần", want: yellow, text: "siem-go: tự khởi động lại 4 lần", spoil: func(t *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			c := container(t, d, serviceSIEM)
			c.Restarts, c.StartedAt = 4, time.Now().Add(-time.Hour)
		}},
		{name: "khởi động lại từ tuần trước", want: nil, text: "Tất cả xanh.", spoil: func(t *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			c := container(t, d, serviceSIEM)
			c.Restarts, c.StartedAt = 4, time.Now().Add(-7*24*time.Hour)
		}},
		{name: "thiếu container", want: red, text: "postgres: không có container", spoil: func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			kept := d.containers[:0]
			for _, c := range d.containers {
				if c.Service != servicePostgres {
					kept = append(kept, c)
				}
			}
			d.containers = kept
		}},
		{name: "Docker không trả lời", want: red, text: "không hỏi được Docker", spoil: func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			d.containersErr = errors.New("cannot connect")
		}},
		{name: "readyz 503", want: red, text: "siem-go trả HTTP 503, còn chờ: ingest", spoil: func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) {
			m.ready, m.readyBody = 503, `{"status":"not_ready","waiting":["ingest"]}`
		}},
		{name: "readyz không trả lời", want: red, text: "không trả lời ở cổng quản trị", spoil: func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) {
			m.ready = 0
		}},
		{name: "target tự ngừng", want: yellow, text: "đang tự ngừng nhận việc: ingest", spoil: func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) {
			m.readyBody = `{"status":"ready","paused":{"ingest":"queue full"}}`
		}},
		{name: "siemctl khác phiên bản", version: nextVersion, want: yellow, text: "siemctl " + nextVersion + ", bản cài " + testVersion, spoil: func(*testing.T, string, *fakeMachine, *fakeDocker) {}},
		{name: "nâng cấp còn dở", want: yellow, text: "một lần upgrade còn dở ở bước swap", spoil: func(t *testing.T, dir string, _ *fakeMachine, _ *fakeDocker) {
			t.Helper()
			write(t, filepath.Join(dir, stateFile), `{"operation":"upgrade","step":"swap"}`)
		}},
		{name: "tệp tiếp quản để lại", want: yellow, text: "còn 1 tệp *.pre-adopt", spoil: func(t *testing.T, dir string, _ *fakeMachine, _ *fakeDocker) {
			t.Helper()
			write(t, filepath.Join(dir, "secrets.env"+preAdoptSuffix), "X=1\n")
		}},
		{name: "container khám không chạy được", want: red, text: "CHƯA được khám", spoil: func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			d.fail = func([]string) error { return errors.New("exit status 1") }
		}},
		{name: "container khám in rác", want: red, text: "câu trả lời không đọc được", spoil: func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			d.noise["doctor"] = "not json"
		}},
		{name: "container khám không trả dòng nào", want: red, text: "không trả kết quả nào", spoil: func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			d.noise["doctor"] = "[]"
		}},
		{name: "nửa trong mạng báo đỏ", want: red, text: "thiếu topic", spoil: func(t *testing.T, _ string, _ *fakeMachine, d *fakeDocker) {
			t.Helper()
			d.noise["doctor"] = insideJSON(t, Finding{Check: CheckKafka, Level: Red, Detail: "thiếu topic: ingest.raw"})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, m, d := doctorFixture(t)
			tt.spoil(t, dir, m, d)
			version := tt.version
			if version == "" {
				version = testVersion
			}
			out, err := examine(t, dir, version, m, d)
			if !errors.Is(err, tt.want) || (tt.want == nil && err != nil) {
				t.Errorf("Doctor = %v, muốn %v:\n%s", err, tt.want, out)
			}
			if !strings.Contains(out, tt.text) {
				t.Errorf("đầu ra thiếu %q:\n%s", tt.text, out)
			}
		})
	}
}

// write ghi một tệp của bài thử.
func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDoctor_NoSecrets_T17: lỗi và câu trả lời của hệ khác mang bí mật thì đầu ra vẫn không in ra.
func TestDoctor_NoSecrets_T17(t *testing.T) {
	t.Parallel()
	dir, m, d := doctorFixture(t)
	data, err := os.ReadFile(filepath.Join(dir, "secrets", "SIEM_PASSWORD_SIEM_APP")) //nolint:gosec // G304: thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	secret := strings.TrimSpace(string(data))
	leak := errors.New("dial postgres://siem_app:" + secret + "@127.0.0.1/siem")
	d.containersErr = leak
	d.fail = func([]string) error { return leak }
	m.ready, m.readyBody = 503, `{"status":"`+secret+`","dependencies":{"postgres":"`+secret+`"}}`
	out, err := examine(t, dir, testVersion, m, d)
	if !errors.Is(err, ErrDoctorRed) {
		t.Fatalf("Doctor = %v, muốn đỏ:\n%s", err, out)
	}
	if strings.Contains(out+err.Error(), secret) {
		t.Errorf("đầu ra in bí mật:\n%s", out)
	}
}

// TestDoctor_NotInstalled: thư mục không phải bản cài thì là đỏ, không phải xanh.
func TestDoctor_NotInstalled(t *testing.T) {
	t.Parallel()
	_, err := examine(t, t.TempDir(), testVersion, goodMachine(), goodDocker())
	if !errors.Is(err, ErrDoctorRed) {
		t.Errorf("Doctor trên thư mục trống = %v, muốn ErrDoctorRed", err)
	}
}

// TestDoctor_HangingCheck: một phép không nhìn ctx và một phép chờ tới hết hạn đều thành đỏ sau đúng một hạn (chạy
// đồng thời, không cộng dồn), và không làm mất kết quả của phép nhanh.
func TestDoctor_HangingCheck(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		start := time.Now()
		got := RunChecks(t.Context(), []Check{
			{Name: CheckKafka, Run: func(context.Context) []Finding {
				<-release // như một lời gọi không nhìn ctx
				return nil
			}},
			{Name: CheckPostgres, Run: func(ctx context.Context) []Finding {
				<-ctx.Done()
				return []Finding{{Check: CheckPostgres, Level: Red, Detail: "tự thôi"}}
			}},
			{Name: CheckReady, Run: func(context.Context) []Finding {
				return []Finding{{Check: CheckReady, Detail: "sẵn sàng"}}
			}},
		})
		if took := time.Since(start); took != checkTimeout {
			t.Errorf("RunChecks mất %s, muốn %s", took, checkTimeout)
		}
		close(release)
		if len(got) != 3 || got[0].Level != Red || got[0].Check != CheckKafka || !strings.Contains(got[0].Detail, "quá hạn 10s") ||
			got[1].Level != Red || got[2].Level != Green {
			t.Errorf("kết quả = %+v", got)
		}
	})
}

// TestRunChecks_OwnTimeout: phép khai hạn riêng được chờ tới đúng hạn đó.
func TestRunChecks_OwnTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		got := RunChecks(t.Context(), []Check{{Name: CheckInside, Timeout: insideTimeout, Run: func(context.Context) []Finding {
			time.Sleep(30 * time.Second)
			return []Finding{{Check: CheckInside, Detail: "xong"}}
		}}})
		if len(got) != 1 || got[0].Detail != "xong" {
			t.Errorf("kết quả = %+v, muốn câu trả lời sau 30 giây", got)
		}
	})
}

// TestPrintFindings_Order: in theo thứ tự cố định bất kể thứ tự vào, tên lạ đứng cuối, và dòng tổng đếm đúng.
func TestPrintFindings_Order(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	worst, err := PrintFindings(&out, []Finding{
		{Check: "lạ", Level: Yellow, Detail: "c"},
		{Check: CheckBackup, Level: Yellow, Detail: "b"},
		{Check: CheckDisk, Level: Red, Detail: "a", Hint: "dọn đĩa"},
	})
	if err != nil || worst != Red {
		t.Fatalf("PrintFindings = %v, %v", worst, err)
	}
	text := out.String()
	a, b, c := strings.Index(text, "đĩa"), strings.Index(text, "sao lưu"), strings.Index(text, "lạ")
	if a < 0 || b < a || c < b || !strings.Contains(text, "→ dọn đĩa") || !strings.Contains(text, "1 đỏ, 2 vàng.") {
		t.Errorf("đầu ra:\n%s", text)
	}
}

// TestLevel_JSON: mức đi qua JSON bằng chữ; chữ lạ là lỗi, không thành xanh.
func TestLevel_JSON(t *testing.T) {
	t.Parallel()
	for _, level := range []Level{Green, Yellow, Red} {
		data, err := json.Marshal(level)
		var back Level
		if err == nil {
			err = json.Unmarshal(data, &back)
		}
		if err != nil || back != level {
			t.Errorf("%v qua JSON = %v, %v", level, back, err)
		}
	}
	var l Level
	if err := json.Unmarshal([]byte(`"green"`), &l); err == nil {
		t.Errorf("chữ lạ ra %v, muốn lỗi", l)
	}
}

// TestParseContainers: đọc đúng dòng của `docker inspect` theo containerFormat, và từ chối dòng sai dạng.
func TestParseContainers(t *testing.T) {
	t.Parallel()
	got, err := parseContainers("kafka|running|healthy|0|2026-12-30T01:02:03.5Z|sha256:a\nsiem-go|restarting||7|2026-12-30T01:02:03Z|sha256:b")
	if err != nil || len(got) != 2 || got[1].Service != "siem-go" || got[1].Restarts != 7 || got[1].Health != "" || got[0].StartedAt.Second() != 3 {
		t.Errorf("parseContainers = %+v, %v", got, err)
	}
	for _, bad := range []string{"kafka|running", "a|b|c|x|2026-12-30T01:02:03Z|d", "a|b|c|1|hôm qua|d"} {
		if _, err := parseContainers(bad); err == nil {
			t.Errorf("parseContainers(%q) = nil, muốn lỗi", bad)
		}
	}
	// Định dạng không được in cả container: bản đó mang biến môi trường.
	if strings.Contains(containerFormat, "json") || strings.Contains(containerFormat, "Env") {
		t.Errorf("containerFormat = %q", containerFormat)
	}
}
