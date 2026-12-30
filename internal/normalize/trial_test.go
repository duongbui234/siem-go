package normalize_test

import (
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize"
)

// TestTrial_SamePath_T39: thử một dòng đi đúng đường của normalizer: bí mật bị che, dòng đọc được ra đúng lớp, dòng không
// đọc được thành Base Event, vỏ JSON của bộ chuyển log được bóc; tệp hỏng thì lỗi nêu chỗ sai.
func TestTrial_SamePath_T39(t *testing.T) {
	t.Parallel()
	src, err := content.Parsers.ReadFile("parsers/sshd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	const login = "Failed password for root from 45.9.1.2 port 51234 ssh2"
	lines := [][]byte{
		[]byte("<86>Dec 30 10:05:07 web-01 sshd[811]: " + login),
		[]byte("not a syslog line password=s3cret-trial"),
		[]byte(`{"log":"<86>Dec 30 10:05:07 web-01 sshd[811]: ` + login + `","stream":"stdout"}`),
	}
	got, err := normalize.Trial(t.Context(), src, time.UTC, time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC), lines)
	if err != nil || len(got) != 3 {
		t.Fatalf("Trial = %d dòng, %v", len(got), err)
	}
	for i, want := range []uint32{3002, 0, 3002} {
		if ev := got[i].Event; ev == nil || ev.GetClassUid() != want {
			t.Errorf("dòng %d: %+v, muốn lớp %d", i, ev, want)
		}
	}
	bad := got[1].Event
	if bad.GetParseError() == "" || strings.Contains(string(bad.GetRawData())+string(bad.GetOcsfJson()), "s3cret-trial") {
		t.Errorf("dòng không đọc được: lỗi %q, dòng gốc %q", bad.GetParseError(), bad.GetRawData())
	}
	if _, err := normalize.Trial(t.Context(), []byte("id: x\nread: [khong-co]"), time.UTC, time.Now(), lines); err == nil {
		t.Error("tệp hỏng không báo lỗi")
	}
}

// TestTrial_Split_T39: dòng được tách thì trang thử thấy mọi sự kiện của nó, mỗi cái mang đúng byte của phần tử.
func TestTrial_Split_T39(t *testing.T) {
	t.Parallel()
	const src = `id: thu-tach
version: 1.0.0
author: test
license: MIT
read: [json]
split_array: Records
cases:
  - name: all
    when: {field: eventName, exists: true}
    class: 0
`
	got, err := normalize.Trial(t.Context(), []byte(src), time.UTC, time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC),
		[][]byte{[]byte(`{"Records":[{"eventName":"A"},{"eventName":"B"}]}`)})
	if err != nil || len(got) != 1 {
		t.Fatalf("Trial = %d dòng, %v", len(got), err)
	}
	events := got[0].Events()
	if got[0].Event != nil || len(got[0].Children) != 2 || len(events) != 2 {
		t.Fatalf("Event=%v, %d con", got[0].Event, len(got[0].Children))
	}
	for i, want := range []string{`{"eventName":"A"}`, `{"eventName":"B"}`} {
		if string(events[i].GetRawData()) != want {
			t.Errorf("con %d raw = %q", i, events[i].GetRawData())
		}
	}
}
