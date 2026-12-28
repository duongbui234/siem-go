package tlsconf_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/platform/tlsconf"
)

// Seam: Watcher trên tệp thật trong thư mục tạm; người quan sát là client TLS nối qua net.Pipe (chứng chỉ nào được đưa,
// client nào được nhận) và Status.

// quietLog là log bỏ đi, cho bài không xét dòng log.
func quietLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// put ghi data vào path, giữ quyền của tệp đã có, như người vận hành chép đè.
func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// get đọc cả tệp; dừng bài khi không đọc được.
func get(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp trong thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// trust gom CA của các PKI thành kho gốc của client.
func trust(t *testing.T, pkis ...*testkit.PKI) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	for _, p := range pkis {
		if !pool.AppendCertsFromPEM(get(t, p.CAFile)) {
			t.Fatal("không đọc được CA của bài")
		}
	}
	return pool
}

// dial bắt tay với server qua TCP ở vòng lặp nội bộ, bằng cấu hình client, rồi để hai bên nói qua lại: server đọc một
// dòng và viết lại. Trả kết nối còn mở, hàm gửi một dòng qua nó, và lỗi của lần bắt tay hay lần nói đầu. Kết nối được
// đóng khi bài xong. Lần nói đầu còn làm client nhận vé phiên của TLS 1.3, thứ server gửi sau khi bắt tay. Không dùng
// net.Pipe: ống đó không có bộ đệm, nên lúc server gửi vé phiên (sau khi nhận chứng chỉ client) mà client đang ghi thì
// cả hai đứng yên mãi. Hạn 30 giây để một lỗi loại đó làm bài đỏ chứ không treo.
func dial(t *testing.T, server, client *tls.Config) (*tls.Conn, func() error, error) {
	t.Helper()
	var listen net.ListenConfig
	ln, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var dialer net.Dialer
	cs, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ss, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	if err := errors.Join(cs.SetDeadline(deadline), ss.SetDeadline(deadline)); err != nil {
		t.Fatal(err)
	}
	srv := tls.Server(ss, server)
	served := make(chan struct{})
	go func() {
		defer close(served)
		defer func() { _ = ss.Close() }()
		lines := bufio.NewReader(srv)
		for {
			line, err := lines.ReadString('\n')
			if err != nil {
				return
			}
			if _, err := io.WriteString(srv, line); err != nil {
				return
			}
		}
	}()
	conn := tls.Client(cs, client)
	t.Cleanup(func() {
		_ = cs.Close()
		<-served
	})
	echo := func() error {
		if _, err := io.WriteString(conn, "xin chào\n"); err != nil {
			return err
		}
		_, err := bufio.NewReader(conn).ReadString('\n')
		return err
	}
	if err := conn.HandshakeContext(t.Context()); err != nil {
		return conn, echo, err
	}
	return conn, echo, echo()
}

// served nối tới cổng HTTP của w và trả số serial của chứng chỉ được đưa.
func served(t *testing.T, w *tlsconf.Watcher, roots *x509.CertPool) string {
	t.Helper()
	conn, _, err := dial(t, w.HTTP(), &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("nối: %v", err)
	}
	return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
}

// syslogAccepts báo cổng syslog của w (đòi chứng chỉ client) có nhận client cầm cặp pair không.
func syslogAccepts(t *testing.T, w *tlsconf.Watcher, roots *x509.CertPool, pair testkit.Pair) bool {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(pair.CertFile, pair.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = dial(t, w.Server(), &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
	})
	return err == nil
}

// TestTLS_BadNewFileKeepsOld: mọi kiểu tệp mới hỏng đều để cổng chạy tiếp bằng bản đang dùng và ghi chỗ hỏng vào
// Status; chép bản tốt vào thì bản mới được dùng và chỗ hỏng hết. Người chép tệp đè lên nhau không làm cổng chết.
func TestTLS_BadNewFileKeepsOld(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		breakIt func(t *testing.T, pki *testkit.PKI, f tlsconf.Files)
		problem string // một đoạn phải có trong Status.Problem
	}{
		{name: "chứng chỉ không phải PEM", problem: "PEM", breakIt: func(t *testing.T, _ *testkit.PKI, f tlsconf.Files) {
			put(t, f.Cert, []byte("không phải PEM"))
		}},
		{name: "chứng chỉ mới ghi dở", problem: "incomplete", breakIt: func(t *testing.T, pki *testkit.PKI, f tlsconf.Files) {
			pki.Server(t)
			data := get(t, f.Cert)
			put(t, f.Cert, append(data, data[:len(data)/2]...))
		}},
		{name: "mới chép chứng chỉ, chưa chép khoá", problem: "private key does not match", breakIt: func(t *testing.T, pki *testkit.PKI, f tlsconf.Files) {
			old := get(t, f.Key)
			pki.Server(t)
			put(t, f.Key, old)
		}},
		{name: "mất tệp khoá", problem: "no such file", breakIt: func(t *testing.T, _ *testkit.PKI, f tlsconf.Files) {
			if err := os.Remove(f.Key); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "khoá bị mở quyền", problem: "chmod 600", breakIt: func(t *testing.T, _ *testkit.PKI, f tlsconf.Files) {
			if err := os.Chmod(f.Key, 0o644); err != nil { //nolint:gosec // G302: bài cần một khoá mà tài khoản khác đọc được
				t.Fatal(err)
			}
		}},
		{name: "client CA ghi dở", problem: "client ca", breakIt: func(t *testing.T, _ *testkit.PKI, f tlsconf.Files) {
			put(t, f.ClientCA, append(get(t, f.ClientCA), "-----BEGIN CERTIFICATE-----\nMIIB"...))
		}},
		{name: "client CA rỗng", problem: "client ca", breakIt: func(t *testing.T, _ *testkit.PKI, f tlsconf.Files) {
			put(t, f.ClientCA, nil)
		}},
		{name: "chứng chỉ mới đã hết hạn", problem: "not valid now", breakIt: func(t *testing.T, pki *testkit.PKI, _ tlsconf.Files) {
			pki.ServerValid(t, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			pki := testkit.NewPKI(t)
			pair := pki.Server(t)
			files := tlsconf.Files{Cert: pair.CertFile, Key: pair.KeyFile, ClientCA: pki.CAFile}
			client := pki.Client(t, "web-01", time.Now().Add(time.Hour))
			roots := trust(t, pki)
			// Giữ bản CA tốt: có ca bài làm hỏng chính tệp CA.
			caPEM := get(t, pki.CAFile)
			w, err := tlsconf.Load(files)
			if err != nil {
				t.Fatal(err)
			}
			before := served(t, w, roots)
			if got := w.Status(); got.Problem != "" || !got.ProblemSince.IsZero() || got.NotAfter.IsZero() {
				t.Fatalf("Status lúc đầu = %+v", got)
			}

			tt.breakIt(t, pki, files)
			tlsconf.Reload(t.Context(), w, quietLog())
			if got := w.Status(); !strings.Contains(got.Problem, tt.problem) || got.ProblemSince.IsZero() {
				t.Errorf("Status = %+v, muốn chỗ hỏng nêu %q", got, tt.problem)
			}
			if got := served(t, w, roots); got != before {
				t.Errorf("tệp hỏng mà chứng chỉ đang đưa đổi từ %s sang %s", before, got)
			}
			if !syslogAccepts(t, w, roots, client) {
				t.Error("tệp hỏng mà cổng syslog thôi nhận chứng chỉ client cũ")
			}

			put(t, files.ClientCA, caPEM)
			_ = os.Remove(files.Key)
			_ = os.Remove(files.Cert)
			pki.Server(t)
			tlsconf.Reload(t.Context(), w, quietLog())
			if got := w.Status(); got.Problem != "" || !got.ProblemSince.IsZero() {
				t.Errorf("Status sau khi sửa = %+v", got)
			}
			if got := served(t, w, roots); got == before {
				t.Error("tệp tốt đã vào mà vẫn đưa chứng chỉ cũ")
			}
		})
	}
}

// TestWatcher_Run_ReloadsEvery30s: Run thấy tệp mới ở nhịp 30 giây kế tiếp, không cần ai báo; chỗ hỏng giữ nguyên
// giờ bắt đầu qua các nhịp, để "hỏng quá 5 phút" đếm được.
func TestWatcher_Run_ReloadsEvery30s(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pki := testkit.NewPKI(t) // cấp trong bong bóng: hạn tính theo đồng hồ giả
		pair := pki.Server(t)
		w, err := tlsconf.Load(tlsconf.Files{Cert: pair.CertFile, Key: pair.KeyFile})
		if err != nil {
			t.Fatal(err)
		}
		first := w.Leaf().SerialNumber.String()
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			w.Run(ctx, quietLog())
		}()

		pki.Server(t)
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if got := w.Leaf().SerialNumber.String(); got != first {
			t.Fatal("đổi trước nhịp 30 giây")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if got := w.Leaf().SerialNumber.String(); got == first {
			t.Fatal("quá 30 giây mà chưa đọc tệp mới")
		}

		put(t, pair.CertFile, []byte("hỏng"))
		time.Sleep(30 * time.Second)
		synctest.Wait()
		since := w.Status().ProblemSince
		if since.IsZero() {
			t.Fatalf("chưa ghi chỗ hỏng: %+v", w.Status())
		}
		time.Sleep(5 * time.Minute)
		synctest.Wait()
		if got := w.Status().ProblemSince; !got.Equal(since) {
			t.Errorf("giờ bắt đầu hỏng đổi từ %v sang %v", since, got)
		}
		cancel()
		<-done
	})
}

// TestWatcher_OpenConnSurvivesReload: đổi cả chứng chỉ máy chủ lẫn client CA không cắt kết nối đang mở; kết nối mới
// thì theo bản mới. Client của CA đã bỏ không vào lại được, kể cả bằng cách nối tiếp phiên TLS cũ.
func TestWatcher_OpenConnSurvivesReload(t *testing.T) {
	t.Parallel()
	oldPKI, newPKI := testkit.NewPKI(t), testkit.NewPKI(t)
	pair := oldPKI.Server(t)
	clientCA := t.TempDir() + "/client-ca.crt"
	put(t, clientCA, get(t, oldPKI.CAFile))
	w, err := tlsconf.Load(tlsconf.Files{Cert: pair.CertFile, Key: pair.KeyFile, ClientCA: clientCA})
	if err != nil {
		t.Fatal(err)
	}
	roots := trust(t, oldPKI, newPKI)
	oldClient := oldPKI.Client(t, "cu", time.Now().Add(time.Hour))
	cert, err := tls.LoadX509KeyPair(oldClient.CertFile, oldClient.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		ClientSessionCache: tls.NewLRUClientSessionCache(1),
	}
	server := w.Server() // một cấu hình ngoài cho mọi kết nối, như listener thật
	open, echo, err := dial(t, server, cfg)
	if err != nil {
		t.Fatalf("nối: %v", err)
	}
	before := open.ConnectionState().PeerCertificates[0].SerialNumber
	if again, _, err := dial(t, server, cfg); err != nil || !again.ConnectionState().DidResume {
		t.Fatalf("chưa nối tiếp được phiên (%v), nên bài không thử được gì ở dưới", err)
	}

	next := newPKI.Server(t)
	put(t, pair.CertFile, get(t, next.CertFile))
	put(t, pair.KeyFile, get(t, next.KeyFile))
	put(t, clientCA, get(t, newPKI.CAFile))
	tlsconf.Reload(t.Context(), w, quietLog())
	if got := w.Status(); got.Problem != "" {
		t.Fatalf("Status = %+v", got)
	}

	if err := echo(); err != nil {
		t.Errorf("kết nối mở trước khi đổi bị cắt: %v", err)
	}
	if _, _, err := dial(t, server, cfg); err == nil {
		t.Error("client của CA đã bỏ vẫn vào được, kể cả bằng phiên cũ")
	}
	// Cấu hình dựng trước khi đổi, như cấu hình mà listener giữ, phải theo bản mới ở kết nối mới.
	newClient := newPKI.Client(t, "moi", time.Now().Add(time.Hour))
	newCert, err := tls.LoadX509KeyPair(newClient.CertFile, newClient.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	fresh, _, err := dial(t, server, &tls.Config{
		RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{newCert},
	})
	if err != nil {
		t.Fatalf("client của CA mới không vào được: %v", err)
	}
	if fresh.ConnectionState().PeerCertificates[0].SerialNumber.Cmp(before) == 0 {
		t.Error("kết nối mới vẫn thấy chứng chỉ cũ")
	}
}
