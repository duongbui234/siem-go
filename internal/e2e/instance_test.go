//go:build integration

package e2e_test

import (
	"strings"
	"testing"
	"time"
)

// Seam: tiến trình siem-go thật, giết bằng SIGKILL thật. Khoá instance chỉ tiến trình con mang; cửa
// nhận chạy trong tiến trình test nên không đổi.

// instanceEnv đặt tên cố định cho một tiến trình con.
const instanceEnv = "SIEM_INSTANCE=may-1"

// TestE2E_InstanceRestart_F04: normalizer và event-sink có tên cố định bị SIGKILL rồi bật lại thì đọc
// tiếp dưới 10 giây, thay vì chờ hết session timeout 45 giây, và không mất dòng nào.
func TestE2E_InstanceRestart_F04(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	front := in.startTarget(t, "ingest")
	normalizer := in.startChild(t, "normalizer", instanceEnv)
	sink := in.startChild(t, "event-sink", instanceEnv)
	front.send(t, 0, 20)
	front.waitStored(t, 20)

	normalizer.kill(t)
	sink.kill(t)
	front.send(t, 20, 20)

	begin := time.Now()
	in.startChild(t, "normalizer", instanceEnv)
	in.startChild(t, "event-sink", instanceEnv)
	front.waitStored(t, 40)
	took := time.Since(begin)
	t.Logf("bật lại tới khi kho đủ: %s", took.Round(time.Millisecond))
	if took > 10*time.Second {
		t.Errorf("đọc tiếp sau %s, muốn dưới 10 giây", took)
	}
}

// TestE2E_InstanceDuplicateExits: bật một normalizer thứ hai cùng tên thì bản cũ thoát và nói tên
// trùng; bản mới làm tiếp, không mất dòng nào.
func TestE2E_InstanceDuplicateExits(t *testing.T) {
	t.Parallel()
	in := newInstall(t)
	front := in.startTarget(t, "ingest")
	in.startTarget(t, "event-sink")
	older := in.startChild(t, "normalizer", instanceEnv)
	front.send(t, 0, 10)
	front.waitStored(t, 10) // bản cũ đã vào nhóm và đang đọc

	in.startChild(t, "normalizer", instanceEnv)
	out := older.exited(t, 30*time.Second)
	for _, want := range []string{"same instance name", `instance "may-1"`} {
		if !strings.Contains(out, want) {
			t.Errorf("bản cũ thoát mà không nói %q:\n%s", want, tail(out, 20))
		}
	}
	front.send(t, 10, 10)
	front.waitStored(t, 20)
}
