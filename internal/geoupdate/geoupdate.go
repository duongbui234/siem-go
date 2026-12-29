// Package geoupdate tải hai tệp GeoIP của DB-IP Lite mỗi tháng (LLD 11d mục 6.2). Người dùng nó là normalizer, chạy Run
// theo lịch khi enrich.geoip.download bật, và lệnh `siemctl content update geoip`, gọi Update một lượt. Gói chỉ xin cả
// tệp theo tên tháng: không địa chỉ nào trong log rời máy. Nó không nạp tệp vào bộ tra: enrich.Store thấy tệp đổi trên
// đĩa rồi tự đổi, nên lệnh chạy tay và tiến trình đang chạy không cần nói chuyện với nhau.
package geoupdate

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/enrich"
	"github.com/duongbui234/siem-go/internal/enrich/mmdb"
	"github.com/duongbui234/siem-go/internal/platform/atomicfile"
	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Timeout là hạn một lần tải, từ lúc phân giải tên tới khi đọc xong. Người gọi đặt nó cho client truyền vào Config: hạn
// mặc định 20 giây của egress không đủ cho một tệp vài chục MB trên đường chậm.
const Timeout = 10 * time.Minute

const (
	// maxBytes là trần của một tệp, cả lúc nén lẫn sau khi giải nén. Bằng trần mà bộ đọc MMDB nhận.
	maxBytes = 512 << 20
	// checkEvery là nhịp xét khi lượt trước không hỏng. Đã có bản của tháng này thì một lượt không gọi mạng.
	checkEvery = 6 * time.Hour
	// retryFirst, retryMost: lượt hỏng thì thử lại sau 5 phút, rồi gấp đôi dần tới 24 giờ.
	retryFirst = 5 * time.Minute
	retryMost  = 24 * time.Hour
	// staleTemp: tệp tạm cũ hơn thế này là của một tiến trình đã chết giữa lúc tải, xoá được.
	staleTemp = time.Hour
	// monthLayout là cách viết tháng trong tên tệp của DB-IP và trong tệp .edition.
	monthLayout = "2006-01"
	// editionSuffix là đuôi của tệp ghi tháng đã tải, cạnh tệp dữ liệu.
	editionSuffix = ".edition"
)

// errNotFound là nguồn trả 404: bản của tháng đó chưa có.
var errNotFound = errors.New("not published")

// Outcome là kết quả một lượt cho một tệp.
type Outcome string

// Các kết quả. Trừ Current, giá trị của chúng là nhãn result của siem_geoip_downloads_total.
const (
	Current      Outcome = "current"       // đã là bản của tháng này, không gọi mạng
	Updated      Outcome = "updated"       // đã tải và đặt bản mới
	NotPublished Outcome = "not_published" // nguồn chưa có bản tháng này, bản đang có vẫn dùng
	Failed       Outcome = "failed"        // lỗi; tệp cũ nguyên vẹn
)

// File là một tệp mà siem-go quản: loại nào, nằm ở đâu.
type File struct {
	Kind enrich.Kind
	Path string
}

// Result là kết quả một lượt cho một tệp.
type Result struct {
	File    File
	Outcome Outcome
	Month   string // tháng dữ liệu của tệp trên đĩa sau lượt này; rỗng khi chưa có tệp dùng được
	Err     error  // chỉ khi Failed
}

// Doer là phần của một HTTP client mà gói cần. Bản chạy thật truyền *egress.Client, để việc tải theo đúng luật của mọi
// lời gọi ra ngoài: không theo chuyển hướng, không proxy, không nối vào địa chỉ nội bộ (T-37).
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Config là những gì Updater cần. Log và HTTP bắt buộc; Metrics được nil.
type Config struct {
	URL     string // gốc, ví dụ https://download.db-ip.com/free
	Files   []File
	HTTP    Doer
	Log     *slog.Logger
	Metrics *Metrics
}

// Updater tải tệp. Một Updater chỉ dùng từ một goroutine: Run, hoặc những lời gọi Update nối nhau.
type Updater struct {
	url     string
	files   []File
	http    Doer
	log     *slog.Logger
	metrics *Metrics

	limit int64            // maxBytes; bài thử đặt nhỏ lại
	now   func() time.Time // time.Now; bài thử đặt ngày cố định
	seen  map[string]probe // metadata của tệp đã đọc, theo đường dẫn
}

// probe là kết quả đã đọc của một tệp trên đĩa, giữ để không đọc lại 120 MB mỗi 6 giờ khi tệp không đổi.
type probe struct {
	info fs.FileInfo
	meta mmdb.Metadata
	ok   bool // đọc được và đúng loại
}

// local là tệp dùng được đang nằm trên đĩa.
type local struct {
	month string
	meta  mmdb.Metadata
}

// New tạo Updater; chưa gọi mạng.
func New(cfg Config) *Updater {
	return &Updater{
		url: strings.TrimRight(cfg.URL, "/"), files: cfg.Files, http: cfg.HTTP, log: cfg.Log, metrics: cfg.Metrics,
		limit: maxBytes, now: time.Now, seen: map[string]probe{},
	}
}

// Run làm một lượt ngay, rồi mỗi 6 giờ, tới khi ctx huỷ. Lượt có tệp hỏng thì lượt sau đến sớm hơn và giãn dần. Chặn;
// người gọi chạy nó trong goroutine riêng. ctx huỷ giữa lúc tải thì tệp tạm bị xoá rồi hàm trả về.
func (u *Updater) Run(ctx context.Context) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		results := u.Update(ctx, false)
		if slices.ContainsFunc(results, func(r Result) bool { return r.Outcome == Failed }) {
			failures++
		} else {
			failures = 0
		}
		timer.Reset(wait(failures))
	}
}

// wait là quãng chờ tới lượt sau, theo số lượt hỏng liên tiếp.
func wait(failures int) time.Duration {
	if failures == 0 {
		return checkEvery
	}
	d := retryFirst
	for i := 1; i < failures && d < retryMost; i++ {
		d *= 2
	}
	return min(d, retryMost)
}

// Update làm một lượt cho mọi tệp và trả kết quả từng tệp; tệp này hỏng không giữ tệp kia. force bỏ qua việc "đã là tháng
// này" và xin lại, vẫn qua mọi phép kiểm. Chặn tới khi tải xong hay ctx huỷ.
func (u *Updater) Update(ctx context.Context, force bool) []Result {
	now := u.now().UTC()
	out := make([]Result, 0, len(u.files))
	for _, f := range u.files {
		r := u.update(ctx, f, force, now)
		u.record(ctx, r)
		out = append(out, r)
	}
	return out
}

// record đếm và ghi log một kết quả. Lỗi do chính việc tắt tiến trình thì không tính là tải hỏng.
func (u *Updater) record(ctx context.Context, r Result) {
	if r.Outcome == Current || (r.Outcome == Failed && ctx.Err() != nil) {
		return
	}
	u.metrics.count(r.File.Kind, r.Outcome)
	switch r.Outcome {
	case Updated:
		u.log.InfoContext(ctx, "geoip database downloaded", logging.KeyGeoIP, r.File.Kind, logging.KeyPath, r.File.Path)
	case NotPublished:
		u.log.DebugContext(ctx, "this month's geoip database is not published yet", logging.KeyGeoIP, r.File.Kind)
	case Failed:
		u.log.WarnContext(ctx, "geoip database was not downloaded; the file on disk is unchanged",
			logging.KeyGeoIP, r.File.Kind, logging.KeyPath, r.File.Path, logging.KeyError, r.Err)
	case Current:
	}
}

// update lo một tệp: quyết định có cần tải không, tải bản tháng này, và khi chưa có tệp nào thì lùi một tháng nếu bản
// tháng này chưa phát hành.
func (u *Updater) update(ctx context.Context, f File, force bool, now time.Time) Result {
	res := Result{File: f}
	have := u.local(f)
	if have != nil {
		res.Month = have.month
	}
	month := now.Format(monthLayout)
	// So chuỗi "2006-01" là so theo thời gian.
	if !force && have != nil && have.month >= month {
		res.Outcome = Current
		return res
	}
	err := u.download(ctx, f, month, have)
	if errors.Is(err, errNotFound) {
		if have != nil {
			res.Outcome = NotPublished
			return res
		}
		// Ngày 1 rồi trừ một tháng: trừ thẳng từ ngày 31 sẽ tràn sang tháng sau.
		month = time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -1, 0).Format(monthLayout)
		if err = u.download(ctx, f, month, nil); errors.Is(err, errNotFound) {
			err = errors.New("the source has neither this month's file nor last month's: check enrich.geoip.url")
		}
	}
	if err != nil {
		res.Outcome, res.Err = Failed, err
		return res
	}
	res.Outcome, res.Month = Updated, month
	return res
}

// local đọc tệp đang có; nil khi không có tệp dùng được, kể cả khi .edition còn đó: tệp bị cắt cụt thì phải tải lại chứ
// không chờ tới tháng sau. Tháng lấy từ .edition, vì DB-IP có thể dựng bản của một tháng vào cuối tháng trước; không có
// thì lấy tháng dựng trong metadata.
func (u *Updater) local(f File) *local {
	info, err := os.Stat(f.Path)
	if err != nil {
		return nil
	}
	p, ok := u.seen[f.Path]
	if !ok || !enrich.Unchanged(p.info, info) {
		p = probe{info: info}
		if r, err := mmdb.Open(f.Path); err == nil && enrich.CheckType(f.Kind, r.Metadata().DatabaseType) == nil {
			p.meta, p.ok = r.Metadata(), true
		}
		u.seen[f.Path] = p
	}
	if !p.ok {
		return nil
	}
	have := &local{month: p.meta.Built.UTC().Format(monthLayout), meta: p.meta}
	if data, err := os.ReadFile(f.Path + editionSuffix); err == nil {
		month := strings.TrimSpace(string(data))
		if _, err := time.Parse(monthLayout, month); err == nil {
			have.month = month
		}
	}
	return have
}

// remoteName là tên tệp của DB-IP cho một loại và một tháng.
func remoteName(kind enrich.Kind, month string) string {
	return "dbip-" + string(kind) + "-lite-" + month + ".mmdb.gz"
}

// download xin bản month của f, giải nén vào tệp tạm, kiểm rồi mới đổi tên đè lên tệp cũ. Mọi lỗi để tệp cũ nguyên. Lỗi
// chỉ nêu tên tệp, không nêu URL: URL của một máy chủ riêng có thể mang bí mật trong đường dẫn.
func (u *Updater) download(ctx context.Context, f File, month string, have *local) error {
	name := remoteName(f.Kind, month)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.url+"/"+name, http.NoBody)
	if err != nil {
		return fmt.Errorf("download %s: enrich.geoip.url is not a valid address", name)
	}
	req.Header.Set("User-Agent", "siem-go")
	// Không để Go tự giải nén: thứ cần đọc là chính tệp .gz.
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := u.http.Do(req)
	if err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("download %s: unexpected status %d", name, resp.StatusCode)
	case resp.ContentLength > u.limit:
		return fmt.Errorf("download %s: the file is larger than %d bytes", name, u.limit)
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o750); err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	removeStale(f.Path, u.now())
	err = atomicfile.WriteFrom(f.Path, 0o644, func(tmp *os.File) error {
		return u.unpack(tmp, http.MaxBytesReader(nil, resp.Body, u.limit), f.Kind, have)
	})
	if err != nil {
		return fmt.Errorf("download %s: %w", name, err)
	}
	// Ghi tháng sau khi tệp đã vào chỗ. Sập giữa hai bước thì tháng lấy từ metadata, cùng lắm tải lại một lần.
	if err := atomicfile.Write(f.Path+editionSuffix, []byte(month+"\n"), 0o644); err != nil {
		u.log.WarnContext(ctx, "the month of the geoip database was not recorded", logging.KeyGeoIP, f.Kind, logging.KeyError, err)
	}
	return nil
}

// unpack giải nén src vào tmp rồi kiểm tệp vừa ghi: đọc được, đúng loại, không co quá nửa so với bản đang có. gzip cụt
// hay sai tổng kiểm là lỗi, vì io.Copy đọc tới hết luồng.
func (u *Updater) unpack(tmp *os.File, src io.Reader, kind enrich.Kind, have *local) error {
	zr, err := gzip.NewReader(src)
	if err != nil {
		return fmt.Errorf("not a gzip file: %w", err)
	}
	// Đọc dư một byte để phân biệt "vừa đúng trần" với "quá trần": một tệp nén nhỏ có thể bung ra rất lớn.
	n, err := io.Copy(tmp, io.LimitReader(zr, u.limit+1))
	if err != nil {
		return fmt.Errorf("decompress: %w", err)
	}
	if n > u.limit {
		return fmt.Errorf("the decompressed file is larger than %d bytes", u.limit)
	}
	r, err := mmdb.Open(tmp.Name())
	if err != nil {
		return err
	}
	meta := r.Metadata()
	if err := enrich.CheckType(kind, meta.DatabaseType); err != nil {
		return err
	}
	if have != nil && enrich.Shrunk(meta, have.meta) {
		return fmt.Errorf("the downloaded file has %d search tree nodes, the current one has %d", meta.NodeCount, have.meta.NodeCount)
	}
	return nil
}

// removeStale xoá tệp tạm cũ của path do một lần tải bị giết giữa chừng để lại; mỗi cái có thể vài trăm MB. Chỉ xoá tệp
// cũ hơn một giờ, để không đụng vào lần tải đang chạy của `siemctl content update geoip`. Xoá không được thì thôi.
func removeStale(path string, now time.Time) {
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		return
	}
	prefix := filepath.Base(path) + "."
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > staleTemp {
			_ = os.Remove(filepath.Join(filepath.Dir(path), e.Name()))
		}
	}
}
