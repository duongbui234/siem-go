//go:build integration

package sink_test

import (
	"crypto/rand"
	"encoding/hex"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Mật khẩu kho bị đổi khi đang ghi: sink không dừng và không vứt lô, offset đứng yên; trả lại mật
// khẩu thì ghi tiếp, mỗi sự kiện đúng một lần. Coi mã 516 là lỗi lập trình thì một lần xoay mật khẩu
// lệch nhịp làm đường ống dừng hẳn cho tới khi có người khởi động lại (ca nano số 1).
func TestSink_PasswordChanged_Nano1(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 1)

	// Tài khoản ghi riêng của bài: đổi mật khẩu siem_writer thật sẽ làm hỏng các test chạy cạnh.
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	user, password := "test_"+hex.EncodeToString(b), "lab-only-"+hex.EncodeToString(b)
	testkit.ClickHouseExec(t, "CREATE USER "+user+" IDENTIFIED BY '"+password+"' SETTINGS PROFILE siem_writer")
	t.Cleanup(func() { testkit.ClickHouseExec(t, "DROP USER "+user) })
	testkit.ClickHouseExec(t, "GRANT INSERT ON "+w.db+".events TO "+user)
	testkit.ClickHouseExec(t, "GRANT SELECT ON "+w.db+".install TO "+user)

	// ClickHouse xác thực lúc nối, nên kết nối đã mở vẫn ghi được sau khi đổi mật khẩu. Proxy để
	// cắt chúng, như khi máy chủ khởi động lại sau lần đổi.
	proxy := testkit.NewProxy(t, testkit.ClickHouseAddr()[0])
	cfg := w.config()
	cfg.ClickHouse.Username, cfg.ClickHouse.Password = user, logging.Secret(password)
	cfg.ClickHouse.Addr = []string{proxy.Addr()}

	w.produce(0, 3, root)
	r := w.start(cfg)
	w.drained(30 * time.Second)

	testkit.ClickHouseExec(t, "ALTER USER "+user+" IDENTIFIED BY 'lab-only-rotated'")
	proxy.Cut()
	proxy.Restore()
	w.produce(0, 3, root)

	// Chờ tới khi sink đã bị từ chối vài lần: lúc đó mới nói được là nó đang chờ chứ chưa đọc tới.
	w.eventually("sink bị từ chối vì mật khẩu", 30*time.Second, func() bool {
		return r.insertErrors("authentication_failed") >= 2
	})
	if at, _ := w.committed(0); at != 3 {
		t.Errorf("offset đã commit = %d khi mật khẩu sai, muốn đứng ở 3", at)
	}
	select {
	case err := <-r.done:
		t.Fatalf("sink đã dừng: %v", err)
	default:
	}
	if rows, _ := w.stored(); rows != 3 {
		t.Errorf("kho có %d dòng khi mật khẩu sai, muốn 3", rows)
	}

	testkit.ClickHouseExec(t, "ALTER USER "+user+" IDENTIFIED BY '"+password+"'")
	w.drained(60 * time.Second)
	w.exactlyOnce(0)
}

// insertErrors trả số lần INSERT hỏng vì loại kind; 0 khi chưa hỏng lần nào (metric có nhãn chưa
// xuất hiện trước lần đếm đầu).
func (r *running) insertErrors(kind string) float64 {
	r.t.Helper()
	families, err := r.reg.Gather()
	if err != nil {
		r.t.Fatalf("Gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "siem_sink_insert_errors_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "kind" && l.GetValue() == kind {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}
