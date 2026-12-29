package snapshot_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/snapshot"
)

// Seam: snapshot.Holder với một Loader giả (LLD 03 mục 3.3). Mọi bài có thời gian chạy trong
// testing/synctest: 5 giây giữa hai lượt, hạn 4 giây, 60 giây đọc trọn và tuổi đều theo đồng hồ giả.
// Đường tới PostgreSQL thử ở gói source.

var (
	installA = uuid.MustParse("7a1e4c52-3b9d-4f6a-9c0e-5d2b8f1a6e34")
	installB = uuid.MustParse("3f0a9d1e-5b2c-4e7a-9d14-6c8b2a0f7e53")
)

// table là kiểu dữ liệu giả: hai phần, như nguồn và danh tính.
type table struct {
	Sources    []string `json:"sources"`
	Identities []string `json:"identities"`
}

// sizes khai trần nhỏ để thử được cả ca vượt trần.
func sizes(t table) []snapshot.Size {
	return []snapshot.Size{
		{Name: "sources", N: len(t.Sources), Max: 100},
		{Name: "identities", N: len(t.Identities), Max: 200},
	}
}

// rows dựng một bảng có s nguồn và i danh tính.
func rows(s, i int) table {
	t := table{Sources: make([]string, s), Identities: make([]string, i)}
	for k := range s {
		t.Sources[k] = "s"
	}
	for k := range i {
		t.Identities[k] = "i"
	}
	return t
}

// fakeLoader là nơi bền giả. Bài thử đổi nội dung của nó giữa các lượt.
type fakeLoader struct {
	mu    sync.Mutex
	meta  snapshot.Meta
	value table
	err   error         // khác nil: mọi lời gọi lỗi, như PostgreSQL chết
	hang  bool          // mọi lời gọi chờ tới khi ctx hết hạn, như PostgreSQL treo
	gate  chan struct{} // khác nil: Load chờ kênh này trước khi trả
	loads int
}

// set đổi bảng và phiên bản mà lượt đọc kế tiếp thấy.
func (f *fakeLoader) set(version int64, value table) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.meta.Version, f.value = version, value
}

// with chạy fn khi đang giữ khoá.
func (f *fakeLoader) with(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

// loadCount trả số lần Load đã được gọi.
func (f *fakeLoader) loadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.loads
}

// Meta trả phiên bản hiện tại.
func (f *fakeLoader) Meta(ctx context.Context) (snapshot.Meta, error) {
	f.mu.Lock()
	meta, err, hang := f.meta, f.err, f.hang
	f.mu.Unlock()
	if hang {
		<-ctx.Done()
		return snapshot.Meta{}, ctx.Err()
	}
	return meta, err
}

// Load trả bảng và phiên bản đọc cùng lúc.
func (f *fakeLoader) Load(ctx context.Context) (table, snapshot.Meta, error) {
	f.mu.Lock()
	f.loads++
	value, meta, err, gate := f.value, f.meta, f.err, f.gate
	f.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return table{}, snapshot.Meta{}, ctx.Err()
		}
	}
	return value, meta, err
}

// newLoader trả Loader giả của bản cài A, bảng 40 nguồn và 56 danh tính ở phiên bản 811.
func newLoader() *fakeLoader {
	return &fakeLoader{meta: snapshot.Meta{Install: installA, Version: 811}, value: rows(40, 56)}
}

// holder dựng một Holder trên dir, kèm registry để đọc số đo.
func holder(t *testing.T, dir string, install uuid.UUID, l *fakeLoader) (*snapshot.Holder[table], *prometheus.Registry, error) {
	t.Helper()
	reg := prometheus.NewRegistry()
	h, err := snapshot.New(snapshot.Config[table]{Name: "sources", Dir: dir, Install: install, Loader: l, Sizes: sizes},
		slog.New(slog.DiscardHandler), reg)
	return h, reg, err
}

// run chạy h.Run tới khi bài (hay bong bóng synctest) xong, và chờ lượt đầu kết thúc.
func run(t *testing.T, h *snapshot.Holder[table]) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- h.Run(ctx) }()
	synctest.Wait()
	var once sync.Once
	var err error
	stop = func() error {
		once.Do(func() {
			cancel()
			err = <-done
		})
		return err
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

// started dựng và chạy một Holder đã đọc được bảng của l.
func started(t *testing.T, l *fakeLoader) (*snapshot.Holder[table], *prometheus.Registry) {
	t.Helper()
	h, reg, err := holder(t, t.TempDir(), installA, l)
	if err != nil {
		t.Fatal(err)
	}
	run(t, h)
	return h, reg
}

// next chờ tới sau lượt đọc kế tiếp.
func next() {
	time.Sleep(5 * time.Second)
	synctest.Wait()
}

// wantRows kiểm bản đang giữ có đúng s nguồn và i danh tính.
func wantRows(t *testing.T, h *snapshot.Holder[table], s, i int) {
	t.Helper()
	v, _, ok := h.Get()
	if !ok {
		t.Fatalf("chưa có bản chụp, muốn %d nguồn và %d danh tính", s, i)
	}
	if len(v.Sources) != s || len(v.Identities) != i {
		t.Fatalf("đang giữ %d nguồn %d danh tính, muốn %d và %d", len(v.Sources), len(v.Identities), s, i)
	}
}

// age trả tuổi của bản đang giữ.
func age(t *testing.T, h *snapshot.Holder[table]) time.Duration {
	t.Helper()
	_, a, ok := h.Get()
	if !ok {
		t.Fatal("chưa có bản chụp")
	}
	return a
}

// metric trả giá trị của số đo name có nhãn reason (rỗng: không xét), 0 khi chưa có chuỗi số nào.
func metric(t *testing.T, reg *prometheus.Registry, name, reason string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			match := reason == ""
			for _, l := range m.GetLabel() {
				match = match || (l.GetName() == "reason" && l.GetValue() == reason)
			}
			if match {
				return m.GetCounter().GetValue() + m.GetGauge().GetValue()
			}
		}
	}
	return 0
}

// TestSnapshot_ReloadsOnNewVersion: lượt đầu đọc cả bảng; phiên bản không đổi thì lượt sau chỉ xác
// nhận (không đọc lại, tuổi về 0); phiên bản đổi thì bảng mới có hiệu lực ở lượt kế tiếp.
func TestSnapshot_ReloadsOnNewVersion(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		h, reg := started(t, l)
		wantRows(t, h, 40, 56)
		if !h.Ready() || age(t, h) != 0 {
			t.Fatalf("Ready = %v, tuổi = %v", h.Ready(), age(t, h))
		}
		time.Sleep(3 * time.Second)
		if got := age(t, h); got != 3*time.Second {
			t.Errorf("tuổi = %v, muốn 3s", got)
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if l.loadCount() != 1 || age(t, h) != 0 {
			t.Errorf("phiên bản không đổi: %d lần đọc, tuổi %v; muốn 1 lần và tuổi 0", l.loadCount(), age(t, h))
		}
		l.set(812, rows(41, 57))
		next()
		wantRows(t, h, 41, 57)
		if got := metric(t, reg, "siem_snapshot_version", ""); got != 812 {
			t.Errorf("siem_snapshot_version = %v, muốn 812", got)
		}
	})
}

// TestSnapshot_VersionGoesBack: số phiên bản lùi (khôi phục PostgreSQL từ bản sao lưu) vẫn là "khác",
// nên bảng được đọc lại.
func TestSnapshot_VersionGoesBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		h, _ := started(t, l)
		l.set(3, rows(38, 50))
		next()
		wantRows(t, h, 38, 50)
	})
}

// TestSnapshot_FullReadEvery60s: sửa tay trong psql không tăng số phiên bản, nên cứ 60 giây bảng được
// đọc trọn một lần.
func TestSnapshot_FullReadEvery60s(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		h, _ := started(t, l)
		l.set(811, rows(39, 56)) // cùng phiên bản
		time.Sleep(55 * time.Second)
		synctest.Wait()
		wantRows(t, h, 40, 56)
		next()
		wantRows(t, h, 39, 56)
	})
}

// TestSnapshot_EmptyTable_T33: bảng rỗng không bao giờ được nhận, kể cả khi người vận hành đã xác
// nhận; bản đang giữ còn nguyên, và tuổi của nó vẫn tăng.
func TestSnapshot_EmptyTable_T33(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		empty table
	}{
		{name: "không nguồn", empty: rows(0, 56)},
		{name: "không danh tính", empty: rows(40, 0)},
		{name: "không gì cả", empty: rows(0, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLoader()
				h, reg := started(t, l)
				l.set(812, tc.empty)
				l.with(func() { l.meta.Confirmed = 812 })
				next()
				next()
				wantRows(t, h, 40, 56)
				if got := age(t, h); got != 10*time.Second {
					t.Errorf("tuổi = %v, muốn 10s: bản bị từ chối không làm mới tuổi", got)
				}
				if metric(t, reg, "siem_snapshot_rejected_total", "empty") == 0 {
					t.Error("siem_snapshot_rejected_total{reason=empty} = 0")
				}
			})
		})
	}
}

// TestSnapshot_NeverHadOne: bản cài chưa có nguồn nào thì không có bản chụp và chưa sẵn sàng; có
// nguồn và token rồi thì lượt kế tiếp nhận.
func TestSnapshot_NeverHadOne(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		l.set(0, rows(0, 0))
		h, _ := started(t, l)
		if _, _, ok := h.Get(); ok || h.Ready() {
			t.Fatal("bảng rỗng mà đã có bản chụp")
		}
		l.set(2, rows(1, 1))
		next()
		wantRows(t, h, 1, 1)
		if !h.Ready() {
			t.Error("đã có bản mà chưa Ready")
		}
	})
}

// TestSnapshot_ShrinkNeedsConfirm_T33: một phần còn dưới một nửa bản đang giữ thì bị từ chối, tới khi
// confirmed bằng đúng phiên bản đó. Còn đúng một nửa thì được nhận.
func TestSnapshot_ShrinkNeedsConfirm_T33(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		next     table
		rejected bool
	}{
		{name: "nguồn còn đúng một nửa", next: rows(20, 56)},
		{name: "nguồn còn dưới một nửa", next: rows(19, 56), rejected: true},
		{name: "danh tính còn đúng một nửa", next: rows(40, 28)},
		{name: "danh tính còn dưới một nửa", next: rows(40, 27), rejected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				l := newLoader()
				h, reg := started(t, l)
				l.set(812, tc.next)
				l.with(func() { l.meta.Confirmed = 811 }) // xác nhận của phiên bản khác không tính
				next()
				if !tc.rejected {
					wantRows(t, h, len(tc.next.Sources), len(tc.next.Identities))
					return
				}
				wantRows(t, h, 40, 56)
				if metric(t, reg, "siem_snapshot_rejected_total", "shrunk") == 0 {
					t.Error("siem_snapshot_rejected_total{reason=shrunk} = 0")
				}
				l.with(func() { l.meta.Confirmed = 812 })
				next()
				wantRows(t, h, len(tc.next.Sources), len(tc.next.Identities))
			})
		})
	}
}

// TestSnapshot_TooLarge: bảng vượt trần bị từ chối, kể cả khi là bản đầu tiên.
func TestSnapshot_TooLarge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		l.set(811, rows(101, 56))
		h, reg := started(t, l)
		if _, _, ok := h.Get(); ok {
			t.Fatal("nhận bảng vượt trần")
		}
		if metric(t, reg, "siem_snapshot_rejected_total", "too_large") == 0 {
			t.Error("siem_snapshot_rejected_total{reason=too_large} = 0")
		}
	})
}

// TestSnapshot_StartWithPostgresDown_INV15: tiến trình khởi động lại khi PostgreSQL chết vẫn có bản
// chụp đọc từ đĩa, với tuổi tính từ lần cuối PostgreSQL xác nhận nó.
func TestSnapshot_StartWithPostgresDown_INV15(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		first, _, err := holder(t, dir, installA, newLoader())
		if err != nil {
			t.Fatal(err)
		}
		stop := run(t, first)
		if err := stop(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		time.Sleep(10 * time.Second)

		down := &fakeLoader{err: errors.New("connection refused")}
		h, reg, err := holder(t, dir, installA, down)
		if err != nil {
			t.Fatal(err)
		}
		wantRows(t, h, 40, 56) // có ngay, trước khi chạy
		if got := age(t, h); got != 10*time.Second || !h.Ready() {
			t.Errorf("tuổi = %v, Ready = %v; muốn 10s và true", got, h.Ready())
		}
		run(t, h)
		next()
		wantRows(t, h, 40, 56)
		if got := age(t, h); got != 15*time.Second {
			t.Errorf("tuổi = %v, muốn 15s", got)
		}
		if metric(t, reg, "siem_snapshot_refresh_errors_total", "") == 0 {
			t.Error("siem_snapshot_refresh_errors_total = 0")
		}
	})
}

// TestSnapshot_FileFormat: tệp đúng dạng đã ghi ở LLD: dòng đầu là "siem-snapshot 1 <sha256 phần
// sau>", phần sau là JSON; quyền 0600. Tệp được ghi lại ở mỗi lần đọc trọn.
func TestSnapshot_FileFormat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		h, _, err := holder(t, dir, installA, newLoader())
		if err != nil {
			t.Fatal(err)
		}
		run(t, h)
		path := filepath.Join(dir, "sources.snapshot")
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("quyền %v, muốn 0600", info.Mode().Perm())
		}
		head, body, _ := strings.Cut(readFile(t, path), "\n")
		sum := sha256.Sum256([]byte(body))
		if want := "siem-snapshot 1 " + hex.EncodeToString(sum[:]); head != want {
			t.Errorf("dòng đầu = %q, muốn %q", head, want)
		}
		for _, field := range []string{`"install":"` + installA.String() + `"`, `"version":811`, `"checked_at":"`, `"table":{`} {
			if !strings.Contains(body, field) {
				t.Errorf("thân tệp thiếu %s", field)
			}
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Second)
		synctest.Wait()
		if _, err := os.Stat(path); err != nil {
			t.Errorf("sau 60 giây tệp không được ghi lại: %v", err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Errorf("thư mục có %d tệp, muốn 1: tệp tạm bị bỏ lại", len(entries))
		}
	})
}

// readFile đọc cả tệp thành chuỗi.
func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: tệp do chính bài test sinh ra
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// snapshotFile dựng nội dung tệp đúng dạng với thân body.
func snapshotFile(body string) string {
	sum := sha256.Sum256([]byte(body))
	return "siem-snapshot 1 " + hex.EncodeToString(sum[:]) + "\n" + body
}

// validBody là thân của một tệp tốt: bản cài A, phiên bản 7, một nguồn, một danh tính.
const validBody = `{"install":"7a1e4c52-3b9d-4f6a-9c0e-5d2b8f1a6e34","version":7,` +
	`"checked_at":"2000-01-01T00:00:00Z","table":{"sources":["a"],"identities":["b"]}}`

// TestSnapshot_CorruptFile_T33: tệp hỏng bị bỏ qua, không dùng nửa vời, không làm tiến trình chết; lượt
// đọc được PostgreSQL ghi đè nó bằng tệp tốt.
func TestSnapshot_CorruptFile_T33(t *testing.T) {
	t.Parallel()
	good := snapshotFile(validBody)
	for _, tc := range []struct{ name, content string }{
		{name: "rỗng", content: ""},
		{name: "một byte thân bị đổi", content: strings.Replace(good, `["a"]`, `["x"]`, 1)},
		{name: "bị cắt cụt", content: good[:len(good)-5]},
		{name: "dạng tệp khác", content: strings.Replace(good, "siem-snapshot 1 ", "siem-snapshot 2 ", 1)},
		{name: "mã băm khớp nhưng thân không phải JSON", content: snapshotFile("{not json")},
		{name: "bảng rỗng", content: snapshotFile(strings.Replace(validBody, `["a"]`, `[]`, 1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "sources.snapshot")
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				h, _, err := holder(t, dir, installA, newLoader())
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				if _, _, ok := h.Get(); ok {
					t.Fatal("dùng tệp hỏng")
				}
				run(t, h)
				wantRows(t, h, 40, 56)
				again, _, err := holder(t, dir, installA, &fakeLoader{err: errors.New("down")})
				if err != nil {
					t.Fatal(err)
				}
				wantRows(t, again, 40, 56)
			})
		})
	}
}

// TestSnapshot_FutureCheckedAt: checked_at ở tương lai (đồng hồ bị chỉnh lùi) thì bản đó coi là rất cũ
// chứ không phải vừa mới xác nhận.
func TestSnapshot_FutureCheckedAt(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		body := strings.Replace(validBody, "2000-01-01", "2100-01-01", 1)
		if err := os.WriteFile(filepath.Join(dir, "sources.snapshot"), []byte(snapshotFile(body)), 0o600); err != nil {
			t.Fatal(err)
		}
		h, _, err := holder(t, dir, installA, newLoader())
		if err != nil {
			t.Fatal(err)
		}
		if got := age(t, h); got < 365*24*time.Hour {
			t.Errorf("tuổi = %v, muốn rất lớn", got)
		}
	})
}

// TestSnapshot_OtherInstall: tệp hay PostgreSQL của bản cài khác là cấu hình sai: tiến trình dừng ngay
// lúc khởi động và lỗi nêu cả hai mã. Về sau mới lệch thì giữ bản đang có và báo động.
func TestSnapshot_OtherInstall(t *testing.T) {
	t.Parallel()
	names := func(t *testing.T, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), installA.String()) || !strings.Contains(err.Error(), installB.String()) {
			t.Errorf("lỗi = %v, muốn nêu cả hai mã", err)
		}
	}
	t.Run("tệp", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "sources.snapshot"), []byte(snapshotFile(validBody)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, _, err := holder(t, dir, installB, newLoader())
		names(t, err)
	})
	t.Run("câu trả lời đầu tiên", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			h, _, err := holder(t, t.TempDir(), installB, newLoader())
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- h.Run(t.Context()) }()
			select {
			case err := <-done:
				names(t, err)
			case <-time.After(time.Minute):
				t.Fatal("Run không trả về")
			}
		})
	})
	t.Run("về sau", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			l := newLoader()
			h, reg := started(t, l)
			l.set(812, rows(41, 57))
			l.with(func() { l.meta.Install = installB })
			next()
			wantRows(t, h, 40, 56)
			if metric(t, reg, "siem_snapshot_rejected_total", "install") == 0 {
				t.Error("siem_snapshot_rejected_total{reason=install} = 0")
			}
		})
	})
}

// TestSnapshot_DiskError: không ghi được đĩa thì vẫn phục vụ bằng bản trong bộ nhớ, nhưng báo chưa
// sẵn sàng và đếm lỗi; ghi lại được thì sẵn sàng.
func TestSnapshot_DiskError(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		// Một thư mục nằm đúng chỗ tệp thì không đổi tên đè lên được, kể cả khi chạy bằng root.
		block := filepath.Join(dir, "sources.snapshot")
		if err := os.Mkdir(block, 0o700); err != nil {
			t.Fatal(err)
		}
		l := newLoader()
		h, reg, err := holder(t, dir, installA, l)
		if err != nil {
			t.Fatal(err)
		}
		run(t, h)
		wantRows(t, h, 40, 56)
		if h.Ready() || metric(t, reg, "siem_snapshot_disk_errors_total", "") == 0 {
			t.Errorf("Ready = %v với đĩa hỏng", h.Ready())
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 1 {
			t.Errorf("thư mục có %d mục, muốn 1: tệp tạm bị bỏ lại", len(entries))
		}
		if err := os.Remove(block); err != nil {
			t.Fatal(err)
		}
		l.set(812, rows(40, 56))
		next()
		if !h.Ready() {
			t.Error("đĩa đã ghi được mà vẫn chưa Ready")
		}
	})
}

// TestSnapshot_SlowPostgres: PostgreSQL treo thì một lượt bị cắt sau 4 giây, giữ bản cũ, và lượt sau
// chạy như thường.
func TestSnapshot_SlowPostgres(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		h, reg := started(t, l)
		l.with(func() { l.hang = true })
		time.Sleep(9 * time.Second) // lượt bắt đầu ở giây 5 bị cắt ở giây 9
		synctest.Wait()
		if got := metric(t, reg, "siem_snapshot_refresh_errors_total", ""); got != 1 {
			t.Errorf("số lượt lỗi = %v, muốn 1", got)
		}
		l.with(func() { l.hang = false })
		l.set(812, rows(41, 57))
		next()
		wantRows(t, h, 41, 57)
	})
}

// TestSnapshot_Refresh: Refresh chờ một lượt đọc trọn bắt đầu SAU lời gọi, kể cả khi phiên bản không
// đổi; mọi người đang chờ được gộp vào một lượt; lỗi của lượt đó được trả về.
func TestSnapshot_Refresh(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		gate := make(chan struct{})
		l.gate = gate
		h, _ := started(t, l) // lượt đầu đang đứng trong Load
		const waiters = 5
		done := make(chan error, waiters)
		for range waiters {
			go func() { done <- h.Refresh(t.Context()) }()
		}
		synctest.Wait()
		gate <- struct{}{} // lượt đầu xong; nó bắt đầu trước lời gọi nên chưa ai được trả lời
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("Refresh trả về (%v) sau lượt bắt đầu trước lời gọi", err)
		default:
		}
		gate <- struct{}{}
		synctest.Wait()
		for range waiters {
			if err := <-done; err != nil {
				t.Fatalf("Refresh: %v", err)
			}
		}
		if got := l.loadCount(); got != 2 {
			t.Errorf("%d lần đọc, muốn 2: năm lời gọi gộp một lượt", got)
		}

		l.with(func() { l.gate, l.err = nil, errors.New("connection refused") })
		if err := h.Refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "connection refused") {
			t.Errorf("Refresh khi PostgreSQL chết = %v", err)
		}
	})
}

// TestSnapshot_RefreshStops: Refresh không treo khi ctx của người gọi huỷ, hay khi Run đã dừng.
func TestSnapshot_RefreshStops(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		l.gate = make(chan struct{})
		h, _, err := holder(t, t.TempDir(), installA, l)
		if err != nil {
			t.Fatal(err)
		}
		stop := run(t, h)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := h.Refresh(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Refresh = %v, muốn hết hạn", err)
		}
		waiting := make(chan error, 1)
		go func() { waiting <- h.Refresh(t.Context()) }()
		synctest.Wait()
		if err := stop(); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if err := <-waiting; err == nil {
			t.Error("Refresh đang chờ trả nil khi Run dừng")
		}
		if err := h.Refresh(t.Context()); err == nil {
			t.Error("Refresh sau khi Run dừng trả nil")
		}
	})
}

// Loaded đóng đúng một lần, lúc có bản đầu tiên: từ PostgreSQL, hay ngay trong New khi đọc được tệp
// trên đĩa. Bên dùng (normalizer) chờ nó trước khi làm việc.
func TestSnapshot_Loaded(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		loaded := func(h *snapshot.Holder[table]) bool {
			select {
			case <-h.Loaded():
				return true
			default:
				return false
			}
		}
		dir := t.TempDir()
		l := newLoader()
		l.err = errors.New("connection refused")
		h, _, err := holder(t, dir, installA, l)
		if err != nil {
			t.Fatal(err)
		}
		stop := run(t, h)
		if loaded(h) {
			t.Fatal("Loaded đã đóng khi PostgreSQL còn chết")
		}
		l.with(func() { l.err = nil })
		next()
		if !loaded(h) {
			t.Fatal("Loaded chưa đóng sau lượt đọc được")
		}
		l.set(812, rows(41, 57))
		next() // thay bản đang giữ không được đóng lại kênh đã đóng
		wantRows(t, h, 41, 57)
		if err := stop(); err != nil {
			t.Fatal(err)
		}

		restarted, _, err := holder(t, dir, installA, l)
		if err != nil {
			t.Fatal(err)
		}
		if !loaded(restarted) {
			t.Error("Loaded chưa đóng dù New đã đọc được bản trên đĩa")
		}
	})
}

// FuzzSnapshotFile: tệp trên đĩa có nội dung bất kỳ thì New không panic, và nếu có bản chụp thì đó là
// bản qua được phép kiểm: cả hai phần đều khác rỗng.
func FuzzSnapshotFile(f *testing.F) {
	f.Add([]byte(snapshotFile(validBody)))
	f.Add([]byte(snapshotFile(`{"table":null}`)))
	f.Add([]byte(snapshotFile(`null`)))
	f.Add([]byte("siem-snapshot 1 \n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, content []byte) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "sources.snapshot"), content, 0o600); err != nil {
			t.Fatal(err)
		}
		h, _, err := holder(t, dir, installA, newLoader())
		if err != nil {
			return // tệp nêu bản cài khác
		}
		if v, _, ok := h.Get(); ok && (len(v.Sources) == 0 || len(v.Identities) == 0) {
			t.Errorf("nhận bảng rỗng từ tệp %q", content)
		}
	})
}

// TestSnapshot_MayBeEmpty: phần khai MayBeEmpty được nhận khi không có dòng nào, ngay từ lượt đầu; nhưng đang có rồi mà
// mất sạch thì vẫn là bản nhỏ đi quá nửa, bị từ chối tới khi được xác nhận (T-33).
func TestSnapshot_MayBeEmpty(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newLoader()
		l.set(1, rows(0, 1))
		optional := func(v table) []snapshot.Size {
			return []snapshot.Size{{Name: "sources", N: len(v.Sources), Max: 100, MayBeEmpty: true}}
		}
		h, err := snapshot.New(snapshot.Config[table]{Name: "parsers", Dir: t.TempDir(), Install: installA, Loader: l, Sizes: optional},
			slog.New(slog.DiscardHandler), prometheus.NewRegistry())
		if err != nil {
			t.Fatal(err)
		}
		run(t, h)
		wantRows(t, h, 0, 1)
		l.set(2, rows(3, 1))
		next()
		wantRows(t, h, 3, 1)
		l.set(3, rows(0, 1))
		next()
		wantRows(t, h, 3, 1)
		l.with(func() { l.meta.Confirmed = 3 })
		next()
		wantRows(t, h, 0, 1)
	})
}
