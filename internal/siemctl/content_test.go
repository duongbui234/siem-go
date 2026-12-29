package siemctl_test

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/duongbui234/siem-go/internal/siemctl"
)

// content chạy `siemctl content ...` với env và trả hai luồng ra cùng lỗi.
func content(t *testing.T, env []string, args ...string) (out, errOut string, err error) {
	t.Helper()
	var o, e bytes.Buffer
	err = siemctl.Run(t.Context(), append([]string{"content"}, args...), env, siemctl.Stdin{Reader: strings.NewReader("")}, &o, &e)
	return o.String(), e.String(), err
}

// TestContentUpdate_Usage: gõ thiếu, gõ thừa hay không có nơi đặt tệp là lỗi dùng sai; hai tệp đều của người vận hành thì
// không tải gì và nói rõ.
func TestContentUpdate_Usage(t *testing.T) {
	state := "SIEM_STATE_DIR=" + t.TempDir()
	for _, args := range [][]string{{}, {"update"}, {"update", "rules"}, {"update", "geoip", "extra"}, {"update", "geoip", "-nope"}} {
		var usage *siemctl.UsageError
		if _, _, err := content(t, []string{state}, args...); !errors.As(err, &usage) {
			t.Errorf("content %v = %v, muốn lỗi dùng sai", args, err)
		}
	}
	var usage *siemctl.UsageError
	if _, _, err := content(t, nil, "update", "geoip"); !errors.As(err, &usage) || !strings.Contains(err.Error(), "SIEM_STATE_DIR") {
		t.Errorf("không state_dir: %v, muốn lỗi nêu SIEM_STATE_DIR", err)
	}
	out, _, err := content(t, []string{state, "SIEM_ENRICH_GEOIP_CITY_FILE=/srv/city.mmdb", "SIEM_ENRICH_GEOIP_ASN_FILE=/srv/asn.mmdb"}, "update", "geoip")
	if err != nil || strings.Count(out, "is your own file") != 2 {
		t.Errorf("tệp riêng: %v\n%s", err, out)
	}
}

// TestContentUpdate_InternalAddress_T37: nguồn tải trỏ vào máy trong nhà mà không khai egress.allow thì bị chặn, không kết
// nối nào tới đó, không tệp nào được tạo, và lệnh thoát lỗi.
func TestContentUpdate_InternalAddress_T37(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = conn.Close()
		}
	}()
	dir := t.TempDir()
	out, _, err := content(t, []string{"SIEM_STATE_DIR=" + dir, "SIEM_ENRICH_GEOIP_URL=https://" + listener.Addr().String() + "/free"}, "update", "geoip")
	_ = listener.Close()
	<-done
	if siemctl.ExitCode(err) != 1 {
		t.Fatalf("lỗi = %v, muốn mã thoát 1\n%s", err, out)
	}
	if strings.Count(out, "internal address") != 2 {
		t.Errorf("out = %q, muốn nói cả hai tệp bị chặn vì địa chỉ nội bộ", out)
	}
	if n := connections.Load(); n != 0 {
		t.Errorf("máy trong nhà nhận %d kết nối, muốn 0", n)
	}
	if _, err := os.Stat(filepath.Join(dir, "geoip", "dbip-city-lite.mmdb")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("tệp được tạo dù tải bị chặn: %v", err)
	}
}
