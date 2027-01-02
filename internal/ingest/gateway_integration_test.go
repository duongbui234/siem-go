//go:build integration

package ingest_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/ingest"
	"github.com/duongbui234/siem-go/internal/ingest/envelope"
	"github.com/duongbui234/siem-go/internal/ingest/identity"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/health"
	"github.com/duongbui234/siem-go/internal/platform/kafkax"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: vào là socket TLS, ra là ingest.raw, bộ đếm Ack và số đo.
// Bản ghi do test tự sinh theo dạng RFC 5424 của loggen. Đường đi hết từ syslog tới kho thử ở
// internal/e2e.

// source là một nguồn của bài cùng chứng chỉ của nó.
type source struct {
	id   string
	cert testkit.Pair
}

// answer là câu trả lời của directory về một chứng chỉ.
type answer struct {
	source  string
	verdict identity.Verdict
}

// directory là identity.Directory của bài, thay cho bản chụp: chứng chỉ, token và địa chỉ nào thuộc
// nguồn nào, và bài đổi được câu trả lời khi kết nối đang mở. Danh tính không khai là Unknown.
type directory struct {
	mu      sync.Mutex
	answers map[[32]byte]answer
	tokens  map[[32]byte]answer
	addrs   map[netip.Addr]answer // cổng syslog TCP thường
	udp     map[netip.Addr]answer // cổng syslog UDP
}

// setAddr đổi câu trả lời về địa chỉ addr trên cổng syslog TCP thường.
func (d *directory) setAddr(addr string, a answer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.addrs == nil {
		d.addrs = map[netip.Addr]answer{}
	}
	d.addrs[netip.MustParseAddr(addr)] = a
}

// setUDPAddr đổi câu trả lời về địa chỉ addr trên cổng syslog UDP.
func (d *directory) setUDPAddr(addr string, a answer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.udp == nil {
		d.udp = map[netip.Addr]answer{}
	}
	d.udp[netip.MustParseAddr(addr)] = a
}

// LookupAddr thực hiện identity.Directory: mỗi cổng syslog không mã hoá có bảng địa chỉ riêng.
func (d *directory) LookupAddr(c identity.Channel, addr netip.Addr) (string, identity.Verdict) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var table map[netip.Addr]answer
	switch c {
	case identity.ChannelSyslogTCP:
		table = d.addrs
	case identity.ChannelSyslogUDP:
		table = d.udp
	}
	a, ok := table[addr.Unmap()]
	if !ok {
		return "", identity.Unknown
	}
	return a.source, a.verdict
}

// addToken cho token thuộc nguồn source.
func (d *directory) addToken(token, source string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.tokens == nil {
		d.tokens = map[[32]byte]answer{}
	}
	d.tokens[identity.TokenSum(token)] = answer{source: source, verdict: identity.Known}
}

// fingerprint đổi vân tay hex của cert thành mã băm mà cửa nhận hỏi.
func fingerprint(t *testing.T, cert testkit.Pair) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(cert.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return [32]byte(b)
}

// set đổi câu trả lời về chứng chỉ có mã băm sum.
func (d *directory) set(sum [32]byte, a answer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answers[sum] = a
}

// Lookup thực hiện identity.Directory.
func (d *directory) Lookup(k identity.Kind, sum [32]byte) (string, identity.Verdict) {
	d.mu.Lock()
	defer d.mu.Unlock()
	answers := d.answers
	if k == identity.KindToken {
		answers = d.tokens
	}
	a, ok := answers[sum]
	if !ok {
		return "", identity.Unknown
	}
	return a.source, a.verdict
}

// Loaded thực hiện identity.Directory: bảng của bài luôn đã có.
func (d *directory) Loaded() bool { return true }

type gateway struct {
	*ingest.Gateway
	dir  *directory
	reg  *prometheus.Registry
	addr string
	ca   string // CA của chứng chỉ máy chủ, cho client
	// tcpAddr là địa chỉ cửa syslog TCP thường; rỗng khi không mở. stop yêu cầu gateway tắt.
	tcpAddr string
	// udpAddr là địa chỉ cửa syslog UDP; rỗng khi không mở.
	udpAddr string
	stop    context.CancelFunc
	// finished đóng khi Run trả về; runErr đọc được sau đó.
	finished chan struct{}
	runErr   error
	// exited: bài đã tự nhận kết quả của Run bằng waitExit, nên lúc dọn không coi lỗi là hỏng.
	exited bool
}

// waitExit chờ Run tự trả về (không ai huỷ ctx), tối đa within, rồi trả lỗi của nó.
func (g *gateway) waitExit(t *testing.T, within time.Duration) error {
	t.Helper()
	select {
	case <-g.finished:
		g.exited = true
		return g.runErr
	case <-time.After(within):
		t.Fatalf("gateway vẫn chạy sau %v", within)
		return nil
	}
}

// options là phần cấu hình gateway mà từng test đổi.
type options struct {
	topic      string
	queueBytes int64    // trần mỗi nguồn; 0: mặc định 8 MiB
	totalBytes int64    // trần cả tiến trình; 0: mặc định 64 MiB
	brokers    []string // nil: Kafka của lab
	// kafka thay đường nối tới Kafka, cho bài cần cắt nó SAU khi cửa đã mở; nil: nối thẳng. Cắt từ trước thì
	// chưa đo được hàng đợi, và cửa đúng là chưa nhận gì.
	kafka      *testkit.Dialer
	httpAddr   string // rỗng: 127.0.0.1:0
	noClientCA bool   // không khai client_ca: cửa syslog không mở
	noTLS      bool   // không khai chứng chỉ nào
	logs       io.Writer
	syslogTCP  bool // mở cửa syslog TCP thường ở 127.0.0.1:0
	// syslogLimit hạ trần kết nối của cửa syslog; 0: giữ mặc định.
	syslogLimit int
	syslogUDP   bool // mở cửa syslog UDP ở 127.0.0.1:0
	// udpBuffer đổi bộ đệm nhận xin cho cổng UDP; 0: giữ mặc định.
	udpBuffer int
	// trusted là ingest.trusted_proxies; nil: không tin ai.
	trusted []string
	// reader là nhóm phải đọc xong ingest.raw; rỗng: "normalizer", chưa chốt gì ở topic của bài.
	reader string
	// policy là hạn mức của nguồn; giá trị zero là 2 MB mỗi giây cho mọi nguồn, một bản ingest.
	policy ingest.Policy
}

// testInstall là mã bản cài của gateway trong các bài này.
var testInstall = uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")

// startGateway chạy gateway ghi vào o.topic, dừng và đóng khi test xong.
func startGateway(t *testing.T, pki *testkit.PKI, o options, sources ...source) *gateway {
	t.Helper()
	dir := &directory{answers: map[[32]byte]answer{}}
	for _, src := range sources {
		dir.set(fingerprint(t, src.cert), answer{source: src.id, verdict: identity.Known})
	}
	server := pki.Server(t)
	if o.brokers == nil {
		o.brokers = testkit.KafkaBrokers()
	}
	httpAddr := o.httpAddr
	if httpAddr == "" {
		httpAddr = "127.0.0.1:0"
	}
	cfg := config.Ingest{
		HTTPAddr: httpAddr, SyslogTLSAddr: "127.0.0.1:0", TLSCert: server.CertFile, TLSKey: server.KeyFile, ClientCA: pki.CAFile,
		QueueBytes: o.queueBytes, TotalQueueBytes: o.totalBytes, GatewayID: "gw-test",
		TrustedProxies: o.trusted,
	}
	if o.syslogTCP {
		cfg.SyslogTCPAddr = "127.0.0.1:0"
	}
	if o.syslogUDP {
		cfg.SyslogUDPAddr = "127.0.0.1:0"
	}
	if o.noClientCA || o.noTLS {
		cfg.ClientCA = ""
	}
	if o.noTLS {
		cfg.TLSCert, cfg.TLSKey = "", ""
	}
	out := t.Output()
	if o.logs != nil {
		out = io.MultiWriter(out, o.logs)
	}
	reg := prometheus.NewRegistry()
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	kafka := kafkax.Config{Brokers: o.brokers, ClientID: "ingest"}
	if o.kafka != nil {
		kafka.Dial = o.kafka.Dial
	}
	if o.reader == "" {
		o.reader = "normalizer"
	}
	fill, err := kafkax.NewFill(kafkax.FillConfig{Kafka: kafka, Topic: o.topic, Readers: []string{o.reader}, Disk: true}, log, reg)
	if err != nil {
		t.Fatalf("NewFill: %v", err)
	}
	gw, err := ingest.New(t.Context(), cfg, testInstall, kafka, o.topic, fill, dir, o.policy, log, reg)
	if err != nil {
		t.Fatalf("ingest.New: %v", err)
	}
	if o.syslogLimit > 0 {
		gw.SetSyslogLimit(o.syslogLimit)
	}
	if o.udpBuffer > 0 {
		gw.SetUDPReceiveBuffer(o.udpBuffer)
	}
	ready := make(chan struct{})
	probe := health.NewChecker(func() { close(ready) }).Probe("ingest")
	ctx, cancel := context.WithCancel(context.Background())
	g := &gateway{Gateway: gw, dir: dir, reg: reg, ca: pki.CAFile, stop: cancel, finished: make(chan struct{})}
	go func() {
		defer close(g.finished)
		g.runErr = gw.Run(ctx, probe)
	}()
	t.Cleanup(func() {
		cancel()
		<-g.finished
		if g.runErr != nil && !g.exited {
			t.Errorf("Run khi tắt: %v", g.runErr)
		}
		_ = gw.Close(context.Background())
	})
	select {
	case <-ready:
	case <-g.finished:
		g.exited = true
		t.Fatalf("Run trả về trước khi sẵn sàng: %v", g.runErr)
	case <-time.After(10 * time.Second):
		t.Fatal("gateway không sẵn sàng sau 10 s")
	}
	if a := gw.Addr(); a != nil {
		g.addr = a.String()
	}
	if a := gw.TCPAddr(); a != nil {
		g.tcpAddr = a.String()
	}
	if a := gw.UDPAddr(); a != nil {
		g.udpAddr = a.String()
	}
	return g
}

// clientTLS là cấu hình TLS của một nguồn: tin CA của máy chủ, trình chứng chỉ client (nil: không
// trình). ServerName lấy từ địa chỉ cửa, cần khi bài tự bọc kết nối TCP bằng tls.Client.
func (g *gateway) clientTLS(t *testing.T, client *testkit.Pair) *tls.Config {
	t.Helper()
	caPEM, err := os.ReadFile(g.ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	host, _, err := net.SplitHostPort(g.addr)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}
	if client != nil {
		pair, err := tls.LoadX509KeyPair(client.CertFile, client.KeyFile)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg
}

// dial mở kết nối TLS tới gateway bằng chứng chỉ client (nil: không trình chứng chỉ).
func (g *gateway) dial(t *testing.T, client *testkit.Pair) (*tls.Conn, error) {
	t.Helper()
	d := tls.Dialer{Config: g.clientTLS(t, client)}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", g.addr)
	if err != nil {
		return nil, err
	}
	tc := c.(*tls.Conn)
	t.Cleanup(func() { _ = tc.Close() })
	return tc, nil
}

// acked là tổng bộ đếm đã nhận của nguồn source, mọi giờ.
func (g *gateway) acked(source string) uint64 {
	var n uint64
	for k, v := range g.Counter().Snapshot() {
		if k.Source == source {
			n += v
		}
	}
	return n
}

// waitAcked chờ bộ đếm của source đạt want, có hạn.
func (g *gateway) waitAcked(t *testing.T, source string, want uint64, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for g.acked(source) < want {
		if time.Now().After(deadline) {
			t.Fatalf("bộ đếm đã nhận của %s = %d sau %v, muốn %d", source, g.acked(source), within, want)
		}
		time.Sleep(50 * time.Millisecond) // thăm dò có hạn: bộ đếm tăng trong callback của Kafka
	}
	if got := g.acked(source); got != want {
		t.Fatalf("bộ đếm đã nhận của %s = %d, muốn %d", source, got, want)
	}
}

// queued là số byte của source đang chờ Kafka xác nhận.
func (g *gateway) queued(t *testing.T, source string) float64 {
	t.Helper()
	return g.metric(t, "siem_ingest_queue_bytes", map[string]string{"source": source})
}

// metric trả giá trị của metric name có đủ các nhãn labels (0 nếu chưa có).
func (g *gateway) metric(t *testing.T, name string, labels map[string]string) float64 {
	t.Helper()
	fams, err := g.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() != name {
			continue
		}
	next:
		for _, m := range f.GetMetric() {
			for _, lp := range m.GetLabel() {
				if want, ok := labels[lp.GetName()]; ok && want != lp.GetValue() {
					continue next
				}
			}
			switch {
			case m.GetCounter() != nil:
				return m.GetCounter().GetValue()
			case m.GetGauge() != nil:
				return m.GetGauge().GetValue()
			}
		}
	}
	return 0
}

// consume đọc đúng n bản ghi của topic, rồi kiểm không còn bản ghi thừa.
func consume(t *testing.T, topic string, n int) []*kgo.Record {
	t.Helper()
	cl := testkit.Consumer(t, topic)
	var out []*kgo.Record
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	for len(out) < n {
		fs := cl.PollFetches(ctx)
		if err := ctx.Err(); err != nil {
			t.Fatalf("đọc %s: có %d bản ghi sau 60 s, muốn %d", topic, len(out), n)
		}
		fs.EachError(func(_ string, _ int32, err error) { t.Fatalf("fetch %s: %v", topic, err) })
		out = append(out, fs.Records()...)
	}
	extraCtx, cancelExtra := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancelExtra()
	if extra := cl.PollFetches(extraCtx).Records(); len(extra) > 0 || len(out) != n {
		t.Fatalf("topic %s có %d bản ghi, muốn đúng %d", topic, len(out)+len(extra), n)
	}
	return out
}

func decode(t *testing.T, r *kgo.Record) *ingestv1.RawRecord {
	t.Helper()
	var rec ingestv1.RawRecord
	if err := proto.Unmarshal(r.Value, &rec); err != nil {
		t.Fatalf("giải mã RawRecord: %v", err)
	}
	return &rec
}

// syslog dựng bản ghi RFC 5424 dạng loggen, tự khai là máy claimed. padTo > 0 thì thêm "x" cho
// đủ padTo byte.
func syslog(claimed string, i, padTo int) []byte {
	msg := fmt.Sprintf(`<86>1 2026-12-13T10:00:00.000000Z %s sshd 2211 - [siem@32473 source=%q] Failed password for root from 45.9.1.2 port %d ssh2`,
		claimed, claimed, 40000+i)
	if pad := padTo - len(msg); pad > 0 {
		msg += " " + strings.Repeat("x", pad-1)
	}
	return []byte(msg)
}

// octet đóng khung octet-counting.
func octet(msg []byte) []byte { return append([]byte(fmt.Sprintf("%d ", len(msg))), msg...) }

// Syslog TLS → ingest.raw: đúng số bản ghi, không khoá, nguồn là nguồn của chứng chỉ, event_id theo
// công thức của kênh syslog, bộ đếm Ack bằng số bản ghi trong topic (F-04). Bản ghi 7 tự khai là
// db-01 nhưng chứng chỉ là của web-01: bản ghi vẫn thuộc web-01 (INV-03, T-01).
func TestIngest_SourceFromConnectionNotLog_T01(t *testing.T) {
	t.Parallel()
	const n = 100
	const liarAt, truncatedAt = 7, 42
	topic := testkit.Topic(t, 3)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	db := pki.Client(t, "db-01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic}, source{"web-01", web}, source{"db-01", db})

	conn, err := gw.dial(t, &web)
	if err != nil {
		t.Fatalf("dial web-01: %v", err)
	}
	line := func(i int) []byte {
		switch i {
		case liarAt:
			return syslog("db-01", i, 0)
		case truncatedAt:
			return syslog("web-01", i, 300<<10)
		}
		return syslog("web-01", i, 0)
	}
	var stream bytes.Buffer
	for i := range n {
		msg := line(i)
		if i%2 == 0 {
			stream.Write(octet(msg)) // trộn octet-counting và LF trong một kết nối
		} else {
			stream.Write(append(msg, '\n'))
		}
	}
	if _, err := conn.Write(stream.Bytes()); err != nil {
		t.Fatalf("gửi: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}

	gw.waitAcked(t, "web-01", n, 30*time.Second)
	recs := consume(t, topic, n)
	seen := map[uint64]bool{}
	for _, kr := range recs {
		r := decode(t, kr)
		i := r.GetRecordIndex()
		seen[i] = true
		if kr.Key != nil || r.GetSourceId() != "web-01" {
			t.Fatalf("bản ghi %d: khoá %q, nguồn %q; muốn không khoá, web-01", i, kr.Key, r.GetSourceId())
		}
		if !bytes.Equal(r.GetInstallId(), testInstall[:]) || r.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_MTLS {
			t.Fatalf("bản ghi %d: install_id %x, source_auth %v, muốn %s qua mTLS", i, r.GetInstallId(), r.GetSourceAuth(), testInstall)
		}
		if want := ids.SyslogEventID(testInstall, "web-01", r.GetConnectionId(), i); !bytes.Equal(r.GetEventId(), want[:]) {
			t.Errorf("bản ghi %d: event_id %x, muốn %s", i, r.GetEventId(), want)
		}
		if r.GetChannel() != ingestv1.Channel_CHANNEL_SYSLOG_TLS || r.GetGatewayId() != "gw-test" || r.GetReceivedAt() == nil {
			t.Errorf("bản ghi %d: thiếu trường envelope: %v", i, r)
		}
		if i == truncatedAt {
			if !r.GetTruncated() || len(r.GetPayload()) != envelope.MaxRecordBytes || r.GetOriginalSize() != 300<<10 {
				t.Errorf("bản ghi %d: truncated %v, %d byte, original_size %d; muốn cắt còn 256 KiB từ 300 KiB",
					i, r.GetTruncated(), len(r.GetPayload()), r.GetOriginalSize())
			}
		} else if !bytes.Equal(r.GetPayload(), line(int(i&0xffff))) || r.GetTruncated() {
			t.Errorf("bản ghi %d: payload khác bản đã gửi", i)
		}
	}
	if len(seen) != n {
		t.Errorf("có %d record_index khác nhau, muốn %d", len(seen), n)
	}
	if got := gw.acked("db-01"); got != 0 {
		t.Errorf("bộ đếm của db-01 = %d, muốn 0: nội dung tự khai không được đổi nguồn (T-01)", got)
	}
	checks := []struct {
		name   string
		labels map[string]string
		want   float64
	}{
		{"siem_ingest_truncated_records_total", map[string]string{"source": "web-01", "door": "syslog"}, 1},
		{"siem_ingest_records_total", map[string]string{"source": "web-01", "channel": "CHANNEL_SYSLOG_TLS"}, n},
	}
	for _, c := range checks {
		if got := gw.metric(t, c.name, c.labels); got != c.want {
			t.Errorf("%s%v = %v, muốn %v", c.name, c.labels, got, c.want)
		}
	}
}

// Một kết nối gửi khoảng 4 MB log phải trải ra nhiều partition, để normalizer chia được việc. Có
// khoá theo nguồn thì cả kết nối dồn vào một partition.
func TestIngest_OneConnectionSpreads(t *testing.T) {
	t.Parallel()
	const n, recSize, partitions = 4000, 1 << 10, 12
	topic := testkit.Topic(t, partitions)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic}, source{"web-01", web})
	conn, err := gw.dial(t, &web)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	var stream bytes.Buffer
	for i := range n {
		stream.Write(octet(syslog("web-01", i, recSize)))
	}
	if _, err := conn.Write(stream.Bytes()); err != nil {
		t.Fatalf("gửi: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	gw.waitAcked(t, "web-01", n, 60*time.Second)
	perPartition := map[int32]int{}
	for _, r := range consume(t, topic, n) {
		perPartition[r.Partition]++
	}
	t.Logf("%d bản ghi, %d byte mỗi dòng log, theo partition: %v", n, recSize, perPartition)
	if len(perPartition) < 10 {
		t.Errorf("một kết nối chỉ tới %d/%d partition, muốn ít nhất 10", len(perPartition), partitions)
	}
}

// Một nguồn ồn chỉ làm nghẽn chính nó (INV-10). Kafka không nhận gì, nên mọi byte đã đọc còn nằm
// trong hàng đợi: nhìn hàng đợi là biết gateway đã đọc được bao nhiêu của từng nguồn.
//
// Ca thứ hai là giới hạn của cơ chế: đủ nhiều nguồn cùng ồn thì trần chung đầy, mọi nguồn chờ,
// nhưng bộ nhớ không vượt trần và không bản ghi nào mất.
func TestIngest_NoisySourceDoesNotBlockOthers_INV10(t *testing.T) {
	t.Parallel()
	const perSource, total = 64 << 10, 128 << 10
	const noisyCount, quietCount, recSize = 100, 10, 4 << 10 // 400 KiB mỗi nguồn ồn, 40 KiB nguồn yên
	tests := []struct {
		name  string
		noisy []string
		full  bool // trần chung đầy trước khi nguồn yên gửi
	}{
		{name: "một nguồn ồn", noisy: []string{"noisy-1"}},
		{name: "đầy trần tổng", noisy: []string{"noisy-1", "noisy-2", "noisy-3"}, full: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			topic := testkit.Topic(t, 3)
			kafka := testkit.NewDialer(t)
			pki := testkit.NewPKI(t)
			sources := []source{{"quiet-1", pki.Client(t, "quiet-1", time.Now().Add(24*time.Hour))}}
			for _, id := range tt.noisy {
				sources = append(sources, source{id, pki.Client(t, id, time.Now().Add(24*time.Hour))})
			}
			gw := startGateway(t, pki, options{topic: topic, queueBytes: perSource, totalBytes: total, kafka: kafka}, sources...)
			kafka.Cut()

			sendErr := make(chan error, len(sources))
			send := func(s source, count int) {
				conn, err := gw.dial(t, &s.cert)
				if err != nil {
					t.Fatalf("dial %s: %v", s.id, err)
				}
				var stream bytes.Buffer
				for i := range count {
					stream.Write(octet(syslog(s.id, i, recSize)))
				}
				go func() { // Write chặn khi gateway ngừng đọc, nên chạy riêng
					_, err := conn.Write(stream.Bytes())
					if err == nil {
						err = conn.CloseWrite()
					}
					sendErr <- err
				}()
			}
			for _, s := range sources[1:] {
				send(s, noisyCount)
			}
			waitFor(t, "nguồn ồn bị chặn", func() bool {
				for _, id := range tt.noisy {
					if gw.metric(t, "siem_ingest_throttled_total", map[string]string{"source": id}) == 0 {
						return false
					}
				}
				return true
			})

			send(sources[0], quietCount)
			if tt.full {
				waitFor(t, "nguồn yên phải chờ trần chung", func() bool {
					return gw.metric(t, "siem_ingest_throttled_total", map[string]string{"source": "quiet-1"}) > 0
				})
			} else {
				// 9 bản ghi chưa tới 10 × 4 KiB, nên đạt ngần này là cả 10 bản đã được đọc vào hàng đợi.
				waitFor(t, "cả 10 bản ghi của nguồn yên vào hàng đợi", func() bool {
					return gw.queued(t, "quiet-1") >= quietCount*recSize
				})
				if got := gw.metric(t, "siem_ingest_throttled_total", map[string]string{"source": "quiet-1"}); got != 0 {
					t.Errorf("nguồn yên bị chặn %v lần khi chỉ nguồn khác ồn", got)
				}
			}
			for _, id := range tt.noisy {
				if q := gw.queued(t, id); q > perSource {
					t.Errorf("hàng đợi của %s = %v byte, muốn ≤ %d", id, q, perSource)
				}
			}
			if q := gw.metric(t, "siem_ingest_queue_total_bytes", nil); q > total {
				t.Errorf("tổng hàng đợi = %v byte, muốn ≤ %d", q, total)
			}

			kafka.Restore()
			for range sources {
				select {
				case err := <-sendErr:
					if err != nil {
						t.Fatalf("gửi sau khi Kafka hồi phục: %v", err)
					}
				case <-time.After(60 * time.Second):
					t.Fatal("nguồn vẫn bị chặn 60 s sau khi Kafka hồi phục")
				}
			}
			gw.waitAcked(t, "quiet-1", quietCount, 60*time.Second)
			for _, id := range tt.noisy {
				gw.waitAcked(t, id, noisyCount, 60*time.Second)
			}
			consume(t, topic, quietCount+noisyCount*len(tt.noisy))
		})
	}
}

// wantClosed đòi gateway đóng kết nối trong 10 giây.
func wantClosed(t *testing.T, conn *tls.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	_, err := conn.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("kết nối vẫn mở, muốn bị gateway đóng")
	}
	if ne, ok := errors.AsType[net.Error](err); ok && ne.Timeout() {
		t.Fatal("gateway không đóng kết nối sau 10 s")
	}
}

// Câu trả lời về chứng chỉ đổi khi kết nối đang mở: bản ghi kế tiếp KHÔNG được nhận và kết nối bị
// đóng (INV-09). Bản ghi đã nhận trước đó vẫn nằm trong ingest.raw.
func TestSyslog_RevokedCertClosesOpenConn_INV09(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		now    answer
		reason string
	}{
		{name: "thu hồi", now: answer{verdict: identity.Revoked}, reason: "revoked"},
		{name: "chặn khẩn", now: answer{verdict: identity.Blocked}, reason: "blocked"},
		{name: "không còn kết luận được", now: answer{verdict: identity.Unsure}, reason: "unsure"},
		{name: "chứng chỉ sang nguồn khác", now: answer{source: "db-01", verdict: identity.Known}, reason: "revoked"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			topic := testkit.Topic(t, 1)
			pki := testkit.NewPKI(t)
			web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
			gw := startGateway(t, pki, options{topic: topic}, source{"web-01", web})
			conn, err := gw.dial(t, &web)
			if err != nil {
				t.Fatalf("dial web-01: %v", err)
			}
			if _, err := conn.Write(octet(syslog("web-01", 0, 0))); err != nil {
				t.Fatalf("gửi: %v", err)
			}
			gw.waitAcked(t, "web-01", 1, 30*time.Second)

			gw.dir.set(fingerprint(t, web), tt.now)
			if _, err := conn.Write(octet(syslog("web-01", 1, 0))); err != nil {
				t.Fatalf("gửi: %v", err)
			}
			wantClosed(t, conn)
			if got := gw.metric(t, "siem_ingest_auth_rejected_total", map[string]string{"door": "syslog", "reason": tt.reason}); got != 1 {
				t.Errorf("siem_ingest_auth_rejected_total{reason=%q} = %v, muốn 1", tt.reason, got)
			}
			// consume đọc đúng một bản ghi rồi chờ thêm: bản thứ hai mà lọt thì lộ ra ở đây.
			if r := decode(t, consume(t, topic, 1)[0]); r.GetRecordIndex() != 0 || r.GetSourceId() != "web-01" {
				t.Errorf("bản ghi trong topic: index %d của %q, muốn 0 của web-01", r.GetRecordIndex(), r.GetSourceId())
			}
			if got := gw.acked("web-01") + gw.acked("db-01"); got != 1 {
				t.Errorf("đã nhận %d bản ghi, muốn 1", got)
			}
		})
	}
}

// Cửa syslog giữ tối đa n kết nối: kết nối thứ n+1 nối được TCP nhưng chờ ở hàng đợi của hệ điều
// hành, không bị từ chối; một kết nối đóng thì nó bắt tay xong và log của nó được nhận (T-22, TD-29).
// Trần đặt là 2 bằng SetSyslogLimit.
func TestSyslog_ConnectionLimit_T22(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic, syslogLimit: 2}, source{"web-01", web})

	// send ghi dòng thứ i lên c.
	send := func(c *tls.Conn, i int) {
		t.Helper()
		if _, err := c.Write(octet(syslog("web-01", i, 0))); err != nil {
			t.Fatalf("gửi dòng %d: %v", i, err)
		}
	}
	var open []*tls.Conn
	for i := range 2 {
		c, err := gw.dial(t, &web)
		if err != nil {
			t.Fatalf("kết nối %d: %v", i+1, err)
		}
		open = append(open, c)
		send(c, i)
	}
	gw.waitAcked(t, "web-01", 2, 30*time.Second)

	var d net.Dialer
	raw, err := d.DialContext(t.Context(), "tcp", gw.addr)
	if err != nil {
		t.Fatalf("kết nối thứ ba phải nằm ở hàng đợi, không bị từ chối: %v", err)
	}
	third := tls.Client(raw, gw.clientTLS(t, &web))
	t.Cleanup(func() { _ = third.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	handshake := make(chan error, 1)
	go func() { handshake <- third.HandshakeContext(ctx) }()
	select {
	case err := <-handshake:
		t.Fatalf("kết nối thứ ba bắt tay xong khi trần là 2 (lỗi %v)", err)
	case <-time.After(time.Second):
	}
	if n := gw.metric(t, "siem_syslog_connections", nil); n != 2 {
		t.Errorf("siem_syslog_connections = %v khi chạm trần, muốn 2", n)
	}

	if err := open[0].Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-handshake; err != nil {
		t.Fatalf("một kết nối đã đóng mà kết nối thứ ba không vào: %v", err)
	}
	send(third, 2)
	gw.waitAcked(t, "web-01", 3, 30*time.Second)
	if n := gw.metric(t, "siem_syslog_connections", nil); n != 2 {
		t.Errorf("siem_syslog_connections = %v sau khi một kết nối thay chỗ, muốn 2", n)
	}
}

// waitFor thăm dò ok tới khi đúng, có hạn 30 s; what là điều đang chờ, dùng trong lỗi.
func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("quá 30 s mà chưa thấy: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Điểm hỏng: chứng chỉ lạ, hết hạn, không do CA ingest ký, hoặc không có chứng chỉ thì kết nối
// bị từ chối và không bản ghi nào vào ingest.raw.
func TestGateway_RejectsCertificates(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	pki := testkit.NewPKI(t)
	foreign := testkit.NewPKI(t)
	expired := pki.Client(t, "expired", time.Now().Add(-time.Hour))
	stranger := pki.Client(t, "stranger", time.Now().Add(24*time.Hour))
	other := foreign.Client(t, "foreign", time.Now().Add(24*time.Hour))
	revoked := pki.Client(t, "revoked", time.Now().Add(24*time.Hour))
	unsure := pki.Client(t, "unsure", time.Now().Add(24*time.Hour))
	// expired và foreign được directory coi là còn dùng: chúng bị chặn ở bắt tay, không phải ở tra cứu.
	gw := startGateway(t, pki, options{topic: topic}, source{"web-01", expired}, source{"web-02", other})
	gw.dir.set(fingerprint(t, revoked), answer{source: "web-03", verdict: identity.Revoked})
	gw.dir.set(fingerprint(t, unsure), answer{verdict: identity.Unsure})

	const tlsLayer, identityLayer = "siem_ingest_rejected_total", "siem_ingest_auth_rejected_total"
	tests := []struct {
		name   string
		client *testkit.Pair
		metric string
		reason string
	}{
		{name: "chứng chỉ hết hạn", client: &expired, metric: tlsLayer, reason: "tls_handshake"},
		{name: "chứng chỉ do CA khác ký", client: &other, metric: tlsLayer, reason: "tls_handshake"},
		{name: "không có chứng chỉ", client: nil, metric: tlsLayer, reason: "tls_handshake"},
		{name: "chứng chỉ hợp lệ nhưng không thuộc nguồn nào", client: &stranger, metric: identityLayer, reason: "unknown"},
		{name: "chứng chỉ đã thu hồi", client: &revoked, metric: identityLayer, reason: "revoked"},
		{name: "chưa có bảng nguồn để kết luận", client: &unsure, metric: identityLayer, reason: "unsure"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			labels := map[string]string{"reason": tt.reason}
			before := gw.metric(t, tt.metric, labels)
			conn, err := gw.dial(t, tt.client)
			if err == nil {
				// TLS 1.3: client xong bắt tay trước khi máy chủ kiểm chứng chỉ client;
				// từ chối hiện ra ở lần đọc kế tiếp.
				_, _ = conn.Write(octet(syslog("web-01", 0, 0)))
				wantClosed(t, conn)
			}
			waitFor(t, tt.metric+" tăng", func() bool { return gw.metric(t, tt.metric, labels) == before+1 })
		})
	}
	if diff := cmp.Diff(0, len(gw.Counter().Snapshot())); diff != "" {
		t.Errorf("bộ đếm đã nhận có ô khi mọi kết nối bị từ chối (-muốn +nhận):\n%s", diff)
	}
}

// Kafka không tới được thì gateway ngừng đọc socket: nguồn bị chặn ghi, hàng đợi không vượt
// giới hạn, bộ đếm không tăng. Kafka tới được trở lại thì mọi bản ghi tới đích, không mất bản
// nào.
//
// Lab Kafka dùng chung nên không dừng broker được. Gateway nối Kafka qua testkit.Proxy đang cắt:
// client không lấy được metadata, bản ghi nằm chờ và được thử lại; khôi phục thì chuyển tới broker
// thật. (Thử min.insync.replicas lớn hơn số bản sao trên topic riêng: Kafka
// 4.4 vẫn nhận produce acks=all, không giả được Kafka dừng.)
func TestGateway_KafkaDownStopsReading(t *testing.T) {
	t.Parallel()
	// Hai cửa syslog chung một vòng đọc, và cả hai phải ngừng đọc thay vì bỏ.
	for _, tt := range []struct {
		name string
		open func(t *testing.T, gw *gateway, client *testkit.Pair) halfCloser
	}{
		{name: "TLS", open: func(t *testing.T, gw *gateway, client *testkit.Pair) halfCloser {
			conn, err := gw.dial(t, client)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			return conn
		}},
		{name: "TCP thường", open: func(t *testing.T, gw *gateway, _ *testkit.Pair) halfCloser {
			return gw.dialTCP(t, "127.0.0.1")
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			kafkaDownStopsReading(t, tt.open)
		})
	}
}

// halfCloser là phía gửi của một kết nối syslog: ghi, rồi đóng chiều ghi.
type halfCloser interface {
	io.Writer
	CloseWrite() error
}

// kafkaDownStopsReading là thân của bài trên, với open mở kết nối của một cửa.
func kafkaDownStopsReading(t *testing.T, open func(*testing.T, *gateway, *testkit.Pair) halfCloser) {
	t.Helper()
	const n = 10000
	const recSize = 4 << 10
	const queueBytes = 64 << 10
	topic := testkit.Topic(t, 3)
	kafka := testkit.NewDialer(t)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	// 40 MB qua một kết nối: hạn mức phải cao hơn, để "ngừng đọc" chỉ có thể vì Kafka.
	unlimited := ingest.Policy{ByteLimit: func(string) int64 { return 1_000_000_000 }}
	gw := startGateway(t, pki, options{topic: topic, queueBytes: queueBytes, kafka: kafka, syslogTCP: true, policy: unlimited}, source{"web-01", web})
	gw.dir.setAddr("127.0.0.1", answer{source: "web-01", verdict: identity.Known})
	kafka.Cut()

	conn := open(t, gw, &web)
	var written atomic.Int64
	writeErr := make(chan error, 1)
	go func() {
		for i := range n {
			if _, err := conn.Write(octet(syslog("web-01", i, recSize))); err != nil {
				writeErr <- err
				return
			}
			written.Add(1)
		}
		writeErr <- conn.CloseWrite()
	}()

	// Chờ nguồn bị chặn: số bản ghi đã ghi đứng yên 3 s.
	last, still, deadline := int64(-1), time.Now(), time.Now().Add(90*time.Second)
	for time.Since(still) < 3*time.Second {
		if time.Now().After(deadline) {
			t.Fatalf("nguồn không bị chặn sau 90 s: đã ghi %d/%d bản ghi", written.Load(), n)
		}
		if w := written.Load(); w != last {
			last, still = w, time.Now()
		}
		time.Sleep(100 * time.Millisecond)
	}
	if last >= n {
		t.Fatalf("nguồn ghi hết %d bản ghi khi Kafka không nhận: gateway vẫn đọc socket (acked %d, queue %v)", n,
			gw.acked("web-01"), gw.queued(t, "web-01"))
	}
	if got := gw.acked("web-01"); got != 0 {
		t.Errorf("bộ đếm đã nhận = %d khi Kafka không xác nhận gì, muốn 0", got)
	}
	if q := gw.queued(t, "web-01"); q > queueBytes {
		t.Errorf("hàng đợi của web-01 = %v byte, muốn ≤ %d (không đệm vô hạn)", q, queueBytes)
	}
	t.Logf("Kafka dừng: nguồn bị chặn sau %d/%d bản ghi", last, n)

	kafka.Restore() // Kafka tới được trở lại
	select {
	case err := <-writeErr:
		if err != nil {
			t.Fatalf("nguồn ghi sau khi Kafka hồi phục: %v", err)
		}
	case <-time.After(120 * time.Second):
		t.Fatalf("nguồn vẫn bị chặn 120 s sau khi Kafka hồi phục: đã ghi %d/%d", written.Load(), n)
	}
	gw.waitAcked(t, "web-01", n, 120*time.Second)
	seen := make(map[uint64]bool, n)
	for _, kr := range consume(t, topic, n) {
		seen[decode(t, kr).GetRecordIndex()] = true
	}
	if len(seen) != n {
		t.Errorf("ingest.raw có %d record_index khác nhau, muốn %d: mất bản ghi", len(seen), n)
	}
}

// ingest.raw bị xoá rồi tạo lại: bản ghi kế tiếp mang mã topic cũ bị broker từ chối, và cổng dừng
// ngay với lỗi nêu tên topic, thay vì đọc tiếp socket rồi bỏ mọi thứ.
func TestIngest_TopicRecreated(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic}, source{"web-01", web})
	conn, err := gw.dial(t, &web)
	if err != nil {
		t.Fatalf("dial web-01: %v", err)
	}
	send := func(i int) {
		if _, err := conn.Write(append(syslog("web-01", i, 0), '\n')); err != nil {
			t.Fatalf("gửi: %v", err)
		}
	}
	send(0)
	gw.waitAcked(t, "web-01", 1, 30*time.Second)

	testkit.DeleteTopic(t, topic)
	testkit.CreateTopic(t, topic, 1)
	send(1)
	err = gw.waitExit(t, 30*time.Second)
	if !errors.Is(err, kafkax.ErrTopicRecreated) || !strings.Contains(err.Error(), topic) {
		t.Fatalf("Run = %v, muốn ErrTopicRecreated nêu topic %s", err, topic)
	}
}

// Topic chỉ bị xoá, chưa tạo lại: cổng chờ. Bản ghi nằm trong hàng đợi, không lỗi, không bỏ.
func TestIngest_TopicDeletedKeepsRecords(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic}, source{"web-01", web})
	conn, err := gw.dial(t, &web)
	if err != nil {
		t.Fatalf("dial web-01: %v", err)
	}
	send := func(i int) {
		if _, err := conn.Write(append(syslog("web-01", i, 0), '\n')); err != nil {
			t.Fatalf("gửi: %v", err)
		}
	}
	send(0)
	gw.waitAcked(t, "web-01", 1, 30*time.Second)

	testkit.DeleteTopic(t, topic)
	for i := 1; i <= 20; i++ {
		send(i)
	}
	// Đủ lâu để producer hỏi lại metadata vài lần; bỏ bản ghi vì "không thấy topic" sẽ lộ ở đây.
	select {
	case <-gw.finished:
		t.Fatalf("cổng dừng khi topic chỉ bị xoá: %v", gw.runErr)
	case <-time.After(10 * time.Second):
	}
	if acked, failed := gw.acked("web-01"), gw.metric(t, "siem_ingest_publish_errors_total", nil); acked != 1 || failed != 0 {
		t.Errorf("đã nhận %d, lỗi ghi %v; muốn 1 và 0", acked, failed)
	}
	if gw.queued(t, "web-01") == 0 {
		t.Error("hàng đợi trống: 20 bản ghi không còn chờ")
	}

	// Tạo lại thì đó là topic khác: cổng dừng như bài trên, và lúc này mới xả hàng đợi.
	testkit.CreateTopic(t, topic, 1)
	if err := gw.waitExit(t, 30*time.Second); !errors.Is(err, kafkax.ErrTopicRecreated) {
		t.Fatalf("Run = %v, muốn ErrTopicRecreated", err)
	}
}

// rejected đọc số kết nối bị từ chối ở lớp TLS theo lý do.
func (g *gateway) rejected(t *testing.T, reason string) float64 {
	t.Helper()
	return g.metric(t, "siem_ingest_rejected_total", map[string]string{"reason": reason})
}

// lockedBuffer gom log của gateway; nhiều goroutine ghi cùng lúc.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

// Write thoả io.Writer.
func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String trả mọi thứ đã ghi.
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// httpsClient là client HTTP chỉ tin CA của bài, không dùng lại kết nối giữa các bài.
func (g *gateway) httpsClient(t *testing.T) *http.Client {
	t.Helper()
	caPEM, err := os.ReadFile(g.ca)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr}
}

// httpURL là địa chỉ POST /ingest của g, gọi qua 127.0.0.1 kể cả khi cổng nghe mọi địa chỉ.
func (g *gateway) httpURL(t *testing.T, scheme string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(g.HTTPAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	return scheme + "://127.0.0.1:" + port + "/ingest"
}

// postIngest gửi body tới cửa HTTP của g bằng token, mã lô batch, qua HTTPS. header là các cặp tên, giá trị thêm vào.
func (g *gateway) postIngest(t *testing.T, token, batch string, body []byte, header ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.httpURL(t, "https"), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Idempotency-Key", batch)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := g.httpsClient(t).Do(req)
	if err != nil {
		t.Fatalf("POST /ingest: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	// Cửa này chỉ nói HTTP/1.1, kể cả khi client đòi HTTP/2 (LLD 03 mục 3.8).
	if resp.Proto != "HTTP/1.1" {
		t.Errorf("giao thức %s, muốn HTTP/1.1", resp.Proto)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(got))
}

// POST /ingest qua cổng thật: khi 200 tới thì mọi dòng đã nằm trong ingest.raw (INV-01), với nguồn
// của token. Trần chung đặt nhỏ hơn lô lớn nhất: lô duy nhất vẫn được nhận và producer không từ
// chối nó.
func TestIngest_HTTPReachesKafka_INV01(t *testing.T) {
	t.Parallel()
	const token = "sgo_token-cua-bai-http" //nolint:gosec // G101: token bịa của bài thử
	topic := testkit.Topic(t, 3)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, queueBytes: 64 << 10, totalBytes: 128 << 10})
	gw.dir.addToken(token, "bastion")

	if code, body := gw.postIngest(t, token, "b-1", []byte("một\n\nhai\n")); code != http.StatusOK || body != `{"batch":"b-1","accepted":2}` {
		t.Fatalf("lô nhỏ: %d %s", code, body)
	}
	// 10.000 dòng, hơn 4 MiB một chút sau khi mã hoá: lô lớn nhất cửa nhận cho phép.
	big := bytes.Repeat([]byte(strings.Repeat("a", 418)+"\n"), 10_000)
	if code, body := gw.postIngest(t, token, "b-2", big); code != http.StatusOK || body != `{"batch":"b-2","accepted":10000}` {
		t.Fatalf("lô lớn nhất (%d byte): %d %s", len(big), code, body)
	}

	recs := consume(t, topic, 10_002)
	ids2 := map[string]bool{}
	for _, r := range recs {
		rec := decode(t, r)
		if rec.GetSourceId() != "bastion" || rec.GetChannel() != ingestv1.Channel_CHANNEL_HTTP || rec.GetSourceAuth() != ingestv1.SourceAuth_SOURCE_AUTH_TOKEN {
			t.Fatalf("bản ghi: nguồn %q, kênh %v, auth %v", rec.GetSourceId(), rec.GetChannel(), rec.GetSourceAuth())
		}
		ids2[string(rec.GetEventId())] = true
	}
	for _, want := range []ids.EventID{
		ids.HTTPEventID(testInstall, "bastion", "b-1", 0, []byte("một")),
		ids.HTTPEventID(testInstall, "bastion", "b-1", 2, []byte("hai")),
	} {
		if !ids2[string(want[:])] {
			t.Errorf("thiếu event_id %s", want)
		}
	}
	if got := gw.acked("bastion"); got != 10_002 {
		t.Errorf("bộ đếm đã nhận = %d, muốn 10002", got)
	}
}

// TestIngest_TrustedProxies_T30: ingest.trusted_proxies đi từ cấu hình tới cửa HTTPS thật. Bài đóng vai máy cân bằng
// tải ở 127.0.0.1. Khai địa chỉ đó thì bản ghi trong ingest.raw mang địa chỉ ghi ở phần cuối của X-Forwarded-For; không
// khai thì cùng yêu cầu đó mang địa chỉ của chính kết nối, như trước khi có khoá này.
func TestIngest_TrustedProxies_T30(t *testing.T) {
	t.Parallel()
	const token = "sgo_token-cua-bai-proxy" //nolint:gosec // G101: token bịa của bài thử
	pki := testkit.NewPKI(t)
	for name, tt := range map[string]struct {
		trusted []string
		want    string
	}{
		"khai":       {trusted: []string{"127.0.0.1"}, want: "192.0.2.7:0"},
		"không khai": {want: "127.0.0.1:"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			topic := testkit.Topic(t, 1)
			gw := startGateway(t, pki, options{topic: topic, trusted: tt.trusted})
			gw.dir.addToken(token, "bastion")
			if code, body := gw.postIngest(t, token, "b-1", []byte("một\n"), "X-Forwarded-For", "9.9.9.9, 192.0.2.7"); code != http.StatusOK {
				t.Fatalf("%d %s", code, body)
			}
			if peer := decode(t, consume(t, topic, 1)[0]).GetPeerAddr(); !strings.HasPrefix(peer, tt.want) {
				t.Errorf("peer_addr = %q, muốn mở đầu bằng %q", peer, tt.want)
			}
		})
	}
}

// Cùng một lô gửi qua cổng thật không nén rồi nén gzip, cùng mã lô: ingest.raw có hai bản của mỗi dòng mang cùng
// event_id và cùng payload, nên kho chỉ đếm một (INV-11). Bài đi qua client và máy chủ HTTP thật, không qua recorder,
// để giữ cả đường đọc thân, giải nén và trả lời.
func TestIngest_GzipSameEventsAsPlain_INV11(t *testing.T) {
	t.Parallel()
	const token = "sgo_token-cua-bai-gzip" //nolint:gosec // G101: token bịa của bài thử
	topic := testkit.Topic(t, 3)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic})
	gw.dir.addToken(token, "bastion")

	body := []byte("một\nhai\n")
	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	if _, err := zw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	const want = `{"batch":"b-1","accepted":2}`
	if code, got := gw.postIngest(t, token, "b-1", body); code != http.StatusOK || got != want {
		t.Fatalf("không nén: %d %s", code, got)
	}
	if code, got := gw.postIngest(t, token, "b-1", zipped.Bytes(), "Content-Encoding", "gzip"); code != http.StatusOK || got != want {
		t.Fatalf("nén gzip: %d %s", code, got)
	}

	payloads := map[string]string{} // event_id → payload
	recs := consume(t, topic, 4)
	for _, r := range recs {
		rec := decode(t, r)
		id := string(rec.GetEventId())
		if old, ok := payloads[id]; ok && old != string(rec.GetPayload()) {
			t.Errorf("cùng event_id mà payload %q và %q", old, rec.GetPayload())
		}
		payloads[id] = string(rec.GetPayload())
	}
	if len(payloads) != 2 {
		t.Errorf("4 bản ghi có %d event_id khác nhau, muốn 2", len(payloads))
	}
}

// Có chứng chỉ thì cổng HTTP nghe được ngoài loopback và chỉ nói TLS: gửi qua HTTPS thì bền trong
// Kafka, gửi HTTP thường hay dùng TLS cũ thì không tới được handler. Bắt tay hỏng được đếm như ở
// cửa syslog (T-21).
func TestIngest_TLSNonLoopback_T21(t *testing.T) {
	t.Parallel()
	const token = "sgo_token-cua-bai-tls" //nolint:gosec // G101: token bịa của bài thử
	topic := testkit.Topic(t, 1)
	gw := startGateway(t, testkit.NewPKI(t), options{topic: topic, httpAddr: "0.0.0.0:0"})
	gw.dir.addToken(token, "bastion")

	if code, body := gw.postIngest(t, token, "b-1", []byte("một")); code != http.StatusOK {
		t.Fatalf("HTTPS: %d %s", code, body)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.httpURL(t, "http"), strings.NewReader("hai"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP thường: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("HTTP thường tới cổng TLS: %d, muốn 400", resp.StatusCode)
	}

	before := gw.rejected(t, "tls_handshake")
	old := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}} //nolint:gosec // G402: cố ý thử TLS cũ
	_, port, _ := net.SplitHostPort(gw.HTTPAddr().String())
	if c, err := old.DialContext(t.Context(), "tcp", "127.0.0.1:"+port); err == nil {
		_ = c.Close()
		t.Error("TLS 1.1 được nhận")
	}
	waitFor(t, "bắt tay hỏng được đếm", func() bool { return gw.rejected(t, "tls_handshake") > before })

	recs := consume(t, topic, 1)
	if len(recs) != 1 || string(decode(t, recs[0]).GetPayload()) != "một" {
		t.Errorf("ingest.raw có %d bản ghi, muốn đúng bản gửi qua HTTPS", len(recs))
	}
}

// Không khai client_ca thì cửa syslog không mở và log nói vậy; cửa HTTP vẫn chạy, có chứng chỉ thì
// bằng TLS, không có thì HTTP thường trên loopback.
func TestIngest_SyslogDoorClosedWithoutClientCA(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		noTLS  bool
		scheme string
	}{
		{name: "chỉ có chứng chỉ máy chủ", scheme: "https"},
		{name: "không chứng chỉ nào", noTLS: true, scheme: "http"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			const token = "sgo_token-cua-bai-khong-ca" //nolint:gosec // G101: token bịa của bài thử
			logs := &lockedBuffer{}
			gw := startGateway(t, testkit.NewPKI(t), options{topic: testkit.Topic(t, 1), noClientCA: true, noTLS: tt.noTLS, logs: logs})
			gw.dir.addToken(token, "bastion")
			if a := gw.Addr(); a != nil {
				t.Errorf("cửa syslog đang nghe ở %v, muốn không mở", a)
			}
			if !strings.Contains(logs.String(), "syslog tls not opened") {
				t.Errorf("log không nói cửa syslog đã không mở:\n%s", logs.String())
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gw.httpURL(t, tt.scheme), strings.NewReader("a"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := gw.httpsClient(t).Do(req)
			if err != nil {
				t.Fatalf("POST /ingest: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("POST /ingest qua %s: %d, muốn 200", tt.scheme, resp.StatusCode)
			}
		})
	}
}

// TestIngest_ReloadsCertificate_T21: chép chứng chỉ mới vào lúc cổng đang chạy thì kết nối syslog đang mở gửi tiếp
// được, kết nối mới thấy chứng chỉ mới, và CertStatus báo hạn của nó. Run đọc lại tệp mỗi 30 giây và bài chờ một nhịp
// thật: đây là bài giữ việc Run của cổng nhận có bật vòng đọc lại. Hai tệp được ghi lần lượt nên một nhịp rơi vào giữa
// sẽ thấy cặp lệch và giữ bản cũ; hạn chờ đủ cho thêm một nhịp nữa.
func TestIngest_ReloadsCertificate_T21(t *testing.T) {
	t.Parallel()
	topic := testkit.Topic(t, 1)
	pki := testkit.NewPKI(t)
	web := pki.Client(t, "web-01", time.Now().Add(24*time.Hour))
	gw := startGateway(t, pki, options{topic: topic}, source{"web-01", web})
	conn, err := gw.dial(t, &web)
	if err != nil {
		t.Fatalf("dial web-01: %v", err)
	}
	if _, err := conn.Write(octet(syslog("web-01", 0, 0))); err != nil {
		t.Fatalf("gửi: %v", err)
	}
	gw.waitAcked(t, "web-01", 1, 30*time.Second)
	before := conn.ConnectionState().PeerCertificates[0]

	// Cùng đường tệp, cặp mới hạn khác hẳn để CertStatus cho thấy đã đổi.
	pki.ServerValid(t, time.Now().Add(-time.Hour), time.Now().Add(100*24*time.Hour))
	var after *x509.Certificate
	for deadline := time.Now().Add(75 * time.Second); after == nil; time.Sleep(time.Second) {
		fresh, err := gw.dial(t, &web)
		if err != nil {
			t.Fatalf("nối trong lúc đổi chứng chỉ: %v", err)
		}
		if leaf := fresh.ConnectionState().PeerCertificates[0]; leaf.SerialNumber.Cmp(before.SerialNumber) != 0 {
			after = leaf
		}
		_ = fresh.Close()
		if after == nil && time.Now().After(deadline) {
			t.Fatal("sau 75 giây kết nối mới vẫn thấy chứng chỉ cũ")
		}
	}

	if _, err := conn.Write(octet(syslog("web-01", 1, 0))); err != nil {
		t.Fatalf("gửi trên kết nối mở trước khi đổi: %v", err)
	}
	gw.waitAcked(t, "web-01", 2, 30*time.Second)
	status := gw.CertStatus()
	if len(status) != 2 {
		t.Fatalf("CertStatus = %+v, muốn hai cửa", status)
	}
	for _, p := range status {
		if !p.NotAfter.Equal(after.NotAfter) || p.Problem != "" {
			t.Errorf("CertStatus của %s = %+v, muốn hạn %s và không có chỗ hỏng", p.Port, p.Status, after.NotAfter)
		}
	}
}
