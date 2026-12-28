package tlsconf

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// reloadEvery là nhịp đọc lại tệp. Đọc theo nhịp chứ không nghe sự kiện của hệ tệp: tệp đi vào container qua bind
// mount, thay bằng đổi tên hay chép đè, và ba tệp nhỏ đọc mỗi 30 giây không tốn gì.
const reloadEvery = 30 * time.Second

// Files là các tệp PEM của một Watcher.
type Files struct {
	// Cert, Key là chứng chỉ máy chủ và khoá của nó. Bắt buộc.
	Cert, Key string
	// ClientCA là các CA được tin để ký chứng chỉ client; trống thì không cổng nào đòi chứng chỉ client.
	ClientCA string
}

// Status là tình trạng chứng chỉ của một Watcher.
type Status struct {
	// NotAfter là hạn của chứng chỉ máy chủ đang đưa.
	NotAfter time.Time
	// Problem là vì sao tệp trên đĩa không dùng được; rỗng khi tệp đang khớp với bản đang dùng. Không chứa nội dung tệp.
	Problem string
	// ProblemSince là lúc đầu tiên thấy chỗ hỏng, theo đồng hồ của tiến trình; zero khi Problem rỗng.
	ProblemSince time.Time
}

// Watcher giữ chứng chỉ đang dùng của một hay nhiều cổng và đọc lại tệp của nó (LLD 10 mục 3.4). Cấu hình TLS nó đưa ra
// hỏi lại Watcher ở mỗi lần bắt tay, nên đổi tệp là kết nối mới thấy bản mới còn kết nối đang mở không bị đụng. Tệp
// hỏng thì bản đang dùng ở lại: một lần chép dở không được làm cổng nhận log chết. Mọi phương thức gọi đồng thời được.
type Watcher struct {
	files Files
	// live là bản đang dùng. Con trỏ nguyên tử vì mỗi lần bắt tay đọc nó.
	live atomic.Pointer[keyset]
	// mu giữ problem và since, và để mỗi lúc chỉ một lượt đọc lại.
	mu      sync.Mutex
	problem string
	since   time.Time
}

// pems là nội dung ba tệp ở một lần đọc.
type pems struct{ cert, key, clientCA []byte }

// equal cho biết hai lần đọc có cùng nội dung không. So nội dung chứ không so giờ sửa: chép đè giữ giờ cũ, hay đồng hồ
// bị chỉnh, không được làm bỏ sót tệp mới.
func (p pems) equal(o pems) bool {
	return bytes.Equal(p.cert, o.cert) && bytes.Equal(p.key, o.key) && bytes.Equal(p.clientCA, o.clientCA)
}

// keyset là một thế hệ chứng chỉ đã kiểm: nội dung tệp và hai cấu hình dựng từ nó. Không sửa sau khi dựng, vì nhiều
// lần bắt tay dùng chung.
type keyset struct {
	pems
	leaf *x509.Certificate
	// http cho cổng HTTP, server cho cổng syslog (đòi chứng chỉ client khi có ClientCA).
	http, server *tls.Config
}

// Load đọc và kiểm các tệp lúc khởi động. Hỏng thì trả lỗi và tiến trình không chạy: lúc này chưa có bản nào cũ để giữ.
// Chứng chỉ đã hết hạn vẫn nạp được, để tiến trình khởi động lại không chết theo; Status và sự cố nói ra chuyện đó.
func Load(files Files) (*Watcher, error) {
	read, err := readFiles(files)
	if err != nil {
		return nil, err
	}
	set, err := parse(files, read)
	if err != nil {
		return nil, err
	}
	w := &Watcher{files: files}
	w.live.Store(set)
	return w, nil
}

// readFiles đọc nội dung ba tệp. Khoá mà nhóm hay người khác trên máy đọc được thì từ chối (T-21): kẻ đọc được khoá giả
// làm siem-go với mọi máy đã tin CA, và không có gì trong log cho thấy. Quyền 0600 hay 0400 đều được; 0400 là quyền của
// tệp bí mật Compose. Lỗi nêu đúng tệp hỏng. Chặn theo tốc độ đĩa.
func readFiles(files Files) (pems, error) {
	var out pems
	info, err := os.Stat(files.Key)
	if err != nil {
		return out, fmt.Errorf("private key: %w", explain(err))
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return out, fmt.Errorf("private key %s has mode %#o, so other accounts can read it; run chmod 600 on it", files.Key, mode)
	}
	if out.cert, err = os.ReadFile(files.Cert); err != nil {
		return out, fmt.Errorf("certificate: %w", explain(err))
	}
	if out.key, err = os.ReadFile(files.Key); err != nil {
		return out, fmt.Errorf("private key: %w", explain(err))
	}
	if files.ClientCA != "" {
		if out.clientCA, err = os.ReadFile(files.ClientCA); err != nil {
			return out, fmt.Errorf("client ca: %w", explain(err))
		}
	}
	return out, nil
}

// whole báo lỗi khi data không có khối PEM nào, hay sau khối cuối còn một khối dở. Bộ đọc PEM lặng lẽ bỏ phần dở, nên
// không kiểm thì một tệp đang chép được nhận với ít chứng chỉ hơn nó sẽ có.
func whole(data []byte) error {
	blocks := 0
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		blocks, data = blocks+1, rest
	}
	if blocks == 0 {
		return errors.New("no PEM block")
	}
	if bytes.Contains(data, []byte("-----")) {
		return errors.New("incomplete PEM block at the end")
	}
	return nil
}

// parse kiểm nội dung đã đọc và dựng một thế hệ chứng chỉ. Lỗi nêu tệp hỏng; lỗi của X509KeyPair không mang nội dung
// khoá, chỉ nói PEM hỏng hay khoá không khớp.
func parse(files Files, read pems) (*keyset, error) {
	if err := whole(read.cert); err != nil {
		return nil, fmt.Errorf("certificate %s: %w", files.Cert, err)
	}
	cert, err := tls.X509KeyPair(read.cert, read.key)
	if err != nil {
		return nil, fmt.Errorf("certificate %s and private key %s: %w", files.Cert, files.Key, err)
	}
	set := &keyset{pems: read, leaf: cert.Leaf, http: HTTP(cert), server: Server(cert)}
	if files.ClientCA == "" {
		return set, nil
	}
	if err := whole(read.clientCA); err != nil {
		return nil, fmt.Errorf("client ca %s: %w", files.ClientCA, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(read.clientCA) {
		return nil, fmt.Errorf("client ca %s: no PEM certificate", files.ClientCA)
	}
	set.server.ClientAuth = tls.RequireAndVerifyClientCert // chứng chỉ client do CA này ký và còn hạn
	set.server.ClientCAs = pool
	return set, nil
}

// validAt cho biết lá còn trong hạn dùng lúc now.
func validAt(leaf *x509.Certificate, now time.Time) bool {
	return !now.Before(leaf.NotBefore) && !now.After(leaf.NotAfter)
}

// reload đọc lại tệp một lần. Tệp dùng được và khác bản đang dùng thì thay; không dùng được thì giữ bản đang dùng và ghi
// chỗ hỏng. Bản mới ngoài hạn dùng không thay một bản còn hạn: chép nhầm chứng chỉ cũ vào không được làm mọi nguồn bị từ
// chối, và chứng chỉ vừa cấp trên máy có đồng hồ nhanh hơn sẽ được nhận ở một lượt sau.
func (w *Watcher) reload(ctx context.Context, log *slog.Logger) {
	w.mu.Lock()
	defer w.mu.Unlock()
	current := w.live.Load()
	read, err := readFiles(w.files)
	var next *keyset
	if err == nil && !read.equal(current.pems) {
		next, err = parse(w.files, read)
		if now := time.Now(); err == nil && !validAt(next.leaf, now) && validAt(current.leaf, now) {
			err = fmt.Errorf("new certificate %s is not valid now (valid from %s to %s)", w.files.Cert,
				next.leaf.NotBefore.UTC().Format(time.RFC3339), next.leaf.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if err != nil {
		// Chỉ ghi khi chỗ hỏng mới hay đổi: lượt nào cũng ghi thì một lỗi thành 2.880 dòng log mỗi ngày.
		if msg := err.Error(); msg != w.problem {
			w.problem = msg
			log.WarnContext(ctx, "tls files are unusable, keeping the certificate in use", logging.KeyError, err)
		}
		if w.since.IsZero() {
			w.since = time.Now()
		}
		return
	}
	if w.problem != "" {
		log.InfoContext(ctx, "tls files are usable again")
		w.problem, w.since = "", time.Time{}
	}
	if next != nil {
		w.live.Store(next)
		log.InfoContext(ctx, "tls certificate reloaded", logging.KeyNotAfter, next.leaf.NotAfter)
	}
}

// Run đọc lại tệp mỗi 30 giây tới khi ctx bị huỷ. Chặn; người gọi chạy nó trong goroutine của mình.
func (w *Watcher) Run(ctx context.Context, log *slog.Logger) {
	ticker := time.NewTicker(reloadEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.reload(ctx, log)
		}
	}
}

// Leaf trả chứng chỉ máy chủ đang đưa. Người gọi không được sửa nó.
func (w *Watcher) Leaf() *x509.Certificate { return w.live.Load().leaf }

// Status trả tình trạng lúc này.
func (w *Watcher) Status() Status {
	w.mu.Lock()
	defer w.mu.Unlock()
	return Status{NotAfter: w.live.Load().leaf.NotAfter, Problem: w.problem, ProblemSince: w.since}
}

// HTTP trả cấu hình TLS cho một cổng HTTP (web, REST, cửa nhận): như hàm HTTP, không đòi chứng chỉ client, và hỏi bản
// đang dùng ở mỗi lần bắt tay.
func (w *Watcher) HTTP() *tls.Config {
	return w.asking(func(s *keyset) *tls.Config { return s.http })
}

// Server trả cấu hình TLS cho cổng syslog: như hàm Server, đòi chứng chỉ client khi Files có ClientCA, và hỏi bản đang
// dùng ở mỗi lần bắt tay.
func (w *Watcher) Server() *tls.Config {
	return w.asking(func(s *keyset) *tls.Config { return s.server })
}

// asking dựng cấu hình ngoài mà listener giữ suốt đời: mỗi lần bắt tay, crypto/tls gọi GetConfigForClient và dùng cấu
// hình của thế hệ đang sống. Khoá vé phiên là của cấu hình ngoài, nên client nối tiếp được phiên qua một lần đổi; chứng
// chỉ client của phiên đó vẫn được crypto/tls kiểm lại theo CA của thế hệ mới.
func (w *Watcher) asking(pick func(*keyset) *tls.Config) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return pick(w.live.Load()), nil
		},
	}
}
