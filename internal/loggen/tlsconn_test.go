package loggen

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/go-cmp/cmp"
)

// Test ở tệp này là test tích hợp của đường gửi (ticket 01): máy chủ TLS thật trên
// localhost, chứng chỉ sinh trong test. Không cần lab nên không mang build tag
// `integration` và chạy cùng `make test`.

// pki là một CA kèm chứng chỉ máy chủ và chứng chỉ client nó ký, ghi ra tệp PEM
// như `make lab-certs` để đi đúng đường TLSFiles.Load.
type pki struct {
	caPool     *x509.CertPool
	server     tls.Certificate
	clientFile TLSFiles
}

// validity bao cả năm 2000: đồng hồ giả của synctest bắt đầu 2000-01-01, và tls kiểm
// hạn chứng chỉ bằng time.Now() của bong bóng.
var (
	notBefore = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)
	notAfter  = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

func issueCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, usage x509.ExtKeyUsage) tls.Certificate {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// newPKI dựng CA của máy chủ (cũng là CA ingest ký chứng chỉ client) và ghi bộ tệp
// client. clientCA khác nil thì chứng chỉ client do CA đó ký; trustCA khác nil thì
// client tin CA đó thay vì CA của máy chủ. Hai tham số dựng ca "CA lạ".
func newPKI(t *testing.T, clientCA, trustCA *x509.Certificate, clientCAKey *ecdsa.PrivateKey) pki {
	t.Helper()
	ca, caKey := newCA(t, "test ingest CA")
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	server := issueCert(t, ca, caKey, "ingest.test", x509.ExtKeyUsageServerAuth)

	signer, signerKey := ca, caKey
	if clientCA != nil {
		signer, signerKey = clientCA, clientCAKey
	}
	client := issueCert(t, signer, signerKey, "acme web01", x509.ExtKeyUsageClientAuth)
	trusted := ca
	if trustCA != nil {
		trusted = trustCA
	}

	dir := t.TempDir()
	files := TLSFiles{
		Cert: filepath.Join(dir, "client.crt"),
		Key:  filepath.Join(dir, "client.key"),
		CA:   filepath.Join(dir, "ca.crt"),
	}
	writePEM(t, files.Cert, "CERTIFICATE", client.Certificate[0])
	keyDER, err := x509.MarshalECPrivateKey(client.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	writePEM(t, files.Key, "EC PRIVATE KEY", keyDER)
	writePEM(t, files.CA, "CERTIFICATE", trusted.Raw)
	return pki{caPool: pool, server: server, clientFile: files}
}

// serverConfig giống cửa nhận: bắt buộc chứng chỉ client do CA ingest ký (ADR-0003).
func (p pki) serverConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{p.server},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    p.caPool,
		MinVersion:   tls.VersionTLS12,
	}
}

// received là thứ máy chủ trong test thấy trên một kết nối.
type received struct {
	clientCN     string
	frames       []string
	handshakeErr error
	readErr      error
}

// serve bắt tay rồi đọc khung octet-counting tới EOF. Trả về qua kênh để test chờ có hạn.
func serve(ctx context.Context, raw net.Conn, cfg *tls.Config) received {
	conn := tls.Server(raw, cfg)
	defer func() { _ = conn.Close() }()
	var got received
	if err := conn.HandshakeContext(ctx); err != nil {
		got.handshakeErr = err
		return got
	}
	if peers := conn.ConnectionState().PeerCertificates; len(peers) > 0 {
		got.clientCN = peers[0].Subject.CommonName
	}
	got.frames, got.readErr = readOctetFrames(bufio.NewReader(conn))
	return got
}

// readOctetFrames tách luồng "MSG-LEN SP MSG..." (RFC 5425 mục 4.3) tới EOF. Viết độc
// lập với Stream để test không tự kiểm chính mã của nó.
func readOctetFrames(r *bufio.Reader) ([]string, error) {
	var frames []string
	for {
		lenStr, err := r.ReadString(' ')
		if errors.Is(err, io.EOF) && lenStr == "" {
			return frames, nil
		}
		if err != nil {
			return frames, err
		}
		n, err := strconv.Atoi(lenStr[:len(lenStr)-1])
		if err != nil {
			return frames, err
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(r, msg); err != nil {
			return frames, err
		}
		frames = append(frames, string(msg))
	}
}

// newListener mở cổng TCP ngẫu nhiên trên localhost, đóng khi test xong.
func newListener(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// listen mở máy chủ TLS trên localhost, phục vụ đúng một kết nối.
func listen(t *testing.T, cfg *tls.Config) (addr string, result <-chan received) {
	t.Helper()
	ln := newListener(t)
	ctx := t.Context()
	ch := make(chan received, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			ch <- received{handshakeErr: err}
			return
		}
		ch <- serve(ctx, raw, cfg)
	}()
	return ln.Addr().String(), ch
}

// wait chờ một giá trị từ ch. Hạn chỉ để thấy đường gửi bị treo, nên dài hơn hẳn mọi hạn của mã: máy đang bận thì chậm, không phải treo.
func wait[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(time.Minute):
		t.Fatal("quá một phút vẫn chưa xong: đường gửi bị treo")
		var zero T
		return zero
	}
}

func dialTest(t *testing.T, addr string, files TLSFiles) (*Conn, error) {
	t.Helper()
	cfg, err := files.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return Dial(t.Context(), addr, cfg, 2*time.Second)
}

func TestDial_GuiOctetCountingVoiChungChiClient(t *testing.T) {
	t.Parallel()
	p := newPKI(t, nil, nil, nil)
	addr, result := listen(t, p.serverConfig())

	conn, err := dialTest(t, addr, p.clientFile)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	in := make(chan Record, 2)
	in <- Record{Message: "dòng một"}
	in <- Record{Message: "dòng\nhai"} // octet-counting giữ nguyên '\n' trong MSG
	close(in)
	if _, err := Stream(conn, nil, Raw{}, FramingOctetCounting, in); err != nil {
		t.Fatalf("Stream: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	got := wait(t, result)
	if got.handshakeErr != nil || got.readErr != nil {
		t.Fatalf("máy chủ: handshake %v, read %v", got.handshakeErr, got.readErr)
	}
	if got.clientCN != "acme web01" {
		t.Errorf("máy chủ thấy chứng chỉ client CN = %q, muốn %q", got.clientCN, "acme web01")
	}
	if diff := cmp.Diff([]string{"dòng một", "dòng\nhai"}, got.frames); diff != "" {
		t.Errorf("khung máy chủ nhận lệch (-muốn +nhận):\n%s", diff)
	}
}

// Chứng chỉ lạ phải bị từ chối ở bước bắt tay (T-01, user story 4).
func TestDial_CALaThiBatTayThatBai_T01(t *testing.T) {
	t.Parallel()
	otherCA, otherKey := newCA(t, "CA lạ")
	tests := []struct {
		name string
		pki  pki
		// serverRejects: máy chủ báo lỗi bắt tay (chứng chỉ client không do CA ingest ký).
		// Ngược lại client từ chối máy chủ ngay trong Dial.
		serverRejects bool
	}{
		{name: "client do CA lạ ký", pki: newPKI(t, otherCA, nil, otherKey), serverRejects: true},
		{name: "client không tin CA của máy chủ", pki: newPKI(t, nil, otherCA, nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			addr, result := listen(t, tt.pki.serverConfig())
			conn, dialErr := dialTest(t, addr, tt.pki.clientFile)
			if dialErr == nil {
				// TLS 1.3: client xong bắt tay trước khi máy chủ kiểm chứng chỉ client, nên
				// lỗi tới ở lần ghi kế tiếp. Ghi phải thất bại, không được im lặng như đã gửi.
				in := make(chan Record, 1)
				in <- Record{Message: "không được tới nơi"}
				close(in)
				_, streamErr := Stream(conn, nil, Raw{}, FramingOctetCounting, in)
				closeErr := conn.Close()
				if !tt.serverRejects {
					t.Fatalf("Dial thành công dù client không tin CA của máy chủ")
				}
				if streamErr == nil && closeErr == nil {
					t.Errorf("gửi qua kết nối bị máy chủ từ chối mà không báo lỗi")
				}
			}
			got := wait(t, result)
			if got.handshakeErr == nil {
				t.Errorf("máy chủ bắt tay thành công, muốn thất bại; nhận %d khung", len(got.frames))
			}
			if len(got.frames) != 0 {
				t.Errorf("máy chủ nhận %d khung qua kết nối lẽ ra bị từ chối", len(got.frames))
			}
		})
	}
}

// infinite sinh bản ghi liên tục tới khi ctx huỷ, như generator ở tốc độ cao.
func infinite(ctx context.Context) <-chan Record {
	out := make(chan Record)
	go func() {
		defer close(out)
		for {
			select {
			case out <- Record{Message: "bản ghi đủ dài để lấp bộ đệm socket nhanh hơn ................................................................"}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// streamUntilError chạy Stream trên dòng vô hạn; trả lỗi của Stream sau khi đã đọc cạn
// kênh, như cmd/loggen làm.
func streamUntilError(ctx context.Context, conn *Conn) <-chan error {
	done := make(chan error, 1)
	go func() {
		gctx, cancel := context.WithCancel(ctx)
		in := infinite(gctx)
		_, err := Stream(conn, nil, Raw{}, FramingOctetCounting, in)
		cancel()
		for range in {
		}
		_ = conn.Close()
		done <- err
	}()
	return done
}

// Mất kết nối giữa chừng: Stream phải trả lỗi trong thời gian có hạn, không treo.
func TestConn_MatKetNoiGiuaChung(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	tests := []struct {
		name string
		// peer làm gì với kết nối sau khi bắt tay xong.
		peer func(conn *tls.Conn)
	}{
		{name: "máy chủ đóng kết nối", peer: func(conn *tls.Conn) {
			_, _ = io.CopyN(io.Discard, conn, 4096)
			_ = conn.Close()
		}},
		{name: "máy chủ ngừng đọc", peer: func(*tls.Conn) {
			// Không đọc, không đóng tới khi test xong: bộ đệm socket đầy, chỉ hạn ghi cứu được client.
			<-release
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			p := newPKI(t, nil, nil, nil)
			ln := newListener(t)
			ctx := t.Context()
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					return
				}
				conn := tls.Server(raw, p.serverConfig())
				defer func() { _ = conn.Close() }()
				if conn.HandshakeContext(ctx) == nil {
					tt.peer(conn)
				}
			}()

			conn, err := dialTest(t, ln.Addr().String(), p.clientFile)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			if err := wait(t, streamUntilError(t.Context(), conn)); err == nil {
				t.Error("Stream trả nil sau khi mất kết nối, muốn lỗi")
			}
		})
	}
}

// Huỷ ctx (Ctrl+C) khi máy chủ không đọc: lần ghi đang chặn phải nhả ngay, không chờ hết hạn ghi.
func TestConn_HuyCtxNhaLanGhiDangChan(t *testing.T) {
	t.Parallel()
	p := newPKI(t, nil, nil, nil)
	ln := newListener(t)
	srvCtx := t.Context()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		conn := tls.Server(raw, p.serverConfig())
		defer func() { _ = conn.Close() }()
		_ = conn.HandshakeContext(srvCtx)
		<-release
	}()

	cfg, err := p.clientFile.Load()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	conn, err := Dial(ctx, ln.Addr().String(), cfg, time.Hour) // hạn ghi rất dài: chỉ ctx cứu được
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	done := streamUntilError(context.Background(), conn)
	time.AfterFunc(200*time.Millisecond, cancel)
	err = wait(t, done)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Stream sau khi huỷ ctx = %v, muốn bọc context.Canceled", err)
	}
}

// Cùng seed thì chuỗi bản ghi và ground truth giống hệt dù ghi ra tệp hay gửi qua TLS.
func TestStream_CungSeedTepVaMangGiongHet(t *testing.T) {
	cfg := Config{
		Rate:          50,
		Sources:       DefaultSources(),
		Scenarios:     []Scenario{mustScenario(t, "ssh-bruteforce")},
		ScenarioEvery: 3 * time.Second,
		Seed:          42,
	}
	p := newPKI(t, nil, nil, nil)
	clientCfg, err := p.clientFile.Load()
	if err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, w io.Writer, framing Framing) (truth string) {
		t.Helper()
		g, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		// 10 s + 5 ms: lệch khỏi nhịp tick 10 ms, để timeout không trùng tick (trùng thì
		// select chọn ngẫu nhiên và bản ghi cuối có hay không tuỳ lần chạy, xem generator_test).
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second+5*time.Millisecond)
		defer cancel()
		in := make(chan Record, 1024)
		go g.Run(ctx, in)
		var tw bytes.Buffer
		if _, err := Stream(w, &tw, RFC5424{}, framing, in); err != nil {
			t.Fatalf("Stream: %v", err)
		}
		return tw.String()
	}

	var file bytes.Buffer
	var fileTruth, netTruth string
	var frames []string
	synctest.Test(t, func(t *testing.T) {
		fileTruth = run(t, &file, FramingLF)
	})
	synctest.Test(t, func(t *testing.T) {
		// net.Pipe nằm trong bong bóng nên đồng hồ giả chạy đúng như khi ghi tệp.
		clientRaw, serverRaw := net.Pipe()
		result := make(chan received, 1)
		go func() { result <- serve(t.Context(), serverRaw, p.serverConfig()) }()
		conn, err := newConn(t.Context(), clientRaw, withServerName(clientCfg, "localhost"), time.Minute)
		if err != nil {
			t.Fatalf("newConn: %v", err)
		}
		netTruth = run(t, conn, FramingOctetCounting)
		if err := conn.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		got := <-result
		if got.handshakeErr != nil || got.readErr != nil {
			t.Fatalf("máy chủ: handshake %v, read %v", got.handshakeErr, got.readErr)
		}
		frames = got.frames
	})

	lines := bytes.Split(bytes.TrimSuffix(file.Bytes(), []byte("\n")), []byte("\n"))
	fileLines := make([]string, len(lines))
	for i, l := range lines {
		fileLines[i] = string(l)
	}
	if len(fileLines) < 400 || fileTruth == "" {
		t.Fatalf("dữ liệu quá ít để so: %d dòng, truth %d byte", len(fileLines), len(fileTruth))
	}
	if diff := cmp.Diff(fileLines, frames); diff != "" {
		t.Errorf("bản ghi tệp và mạng lệch (-tệp +mạng):\n%s", diff)
	}
	if diff := cmp.Diff(fileTruth, netTruth); diff != "" {
		t.Errorf("ground truth tệp và mạng lệch (-tệp +mạng):\n%s", diff)
	}
}

func mustScenario(t *testing.T, name string) Scenario {
	t.Helper()
	s, ok := ScenarioByName(name)
	if !ok {
		t.Fatalf("không có kịch bản %q", name)
	}
	return s
}

func TestTLSFiles_Load_ThieuTep(t *testing.T) {
	t.Parallel()
	p := newPKI(t, nil, nil, nil)
	missing := filepath.Join(t.TempDir(), "không-có.pem")
	tests := []struct {
		name  string
		files TLSFiles
	}{
		{name: "thiếu cert", files: TLSFiles{Cert: missing, Key: p.clientFile.Key, CA: p.clientFile.CA}},
		{name: "thiếu key", files: TLSFiles{Cert: p.clientFile.Cert, Key: missing, CA: p.clientFile.CA}},
		{name: "thiếu CA", files: TLSFiles{Cert: p.clientFile.Cert, Key: p.clientFile.Key, CA: missing}},
		{name: "CA không phải PEM", files: TLSFiles{Cert: p.clientFile.Cert, Key: p.clientFile.Key, CA: p.clientFile.Key}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := tt.files.Load(); err == nil {
				t.Errorf("Load(%+v) = nil, muốn lỗi", tt.files)
			}
		})
	}
}
