package live

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// errDown là câu trả lời của PostgreSQL giả khi nó đang chết.
var errDown = errors.New("postgres is down")

// fakePostgres là siem.instances trong bộ nhớ, có giờ riêng (shift lệch so với đồng hồ của bài). Nó theo đúng ngữ nghĩa của
// các câu SQL trong postgres.go; các câu thật thì TestLive_Postgres thử.
type fakePostgres struct {
	mu    sync.Mutex
	rows  map[fakeKey]fakeRow
	down  bool
	shift time.Duration
}

type fakeKey struct {
	id     uuid.UUID
	target string
}

type fakeRow struct {
	name string
	seen time.Time
}

// set đổi trạng thái của PostgreSQL giả dưới khoá.
func (p *fakePostgres) set(change func(*fakePostgres)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

// line là đường từ một tiến trình tới fakePostgres. before chạy trước mỗi nhịp, để một tiến trình đứng hình hay treo; nil là
// không có gì; đặt qua set. cut là đường đã đứt hẳn: nhịp không ghi được nữa, và lần xoá lúc tắt cũng không tới nơi.
type line struct {
	*fakePostgres
	before func(ctx context.Context) error
	cut    atomic.Bool
}

// beat cài board.
func (l *line) beat(ctx context.Context, me row, replace bool) (time.Time, [targets]int, error) {
	l.mu.Lock()
	before := l.before
	l.mu.Unlock()
	if before != nil {
		if err := before(ctx); err != nil {
			return time.Time{}, [targets]int{}, err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down || l.cut.Load() {
		return time.Time{}, [targets]int{}, errDown
	}
	now := time.Now().Add(l.shift)
	if replace {
		maps.DeleteFunc(l.rows, func(k fakeKey, r fakeRow) bool { return r.name == me.name && k.id != me.id })
	}
	for _, t := range me.targets {
		l.rows[fakeKey{me.id, t}] = fakeRow{me.name, now}
	}
	maps.DeleteFunc(l.rows, func(_ fakeKey, r fakeRow) bool { return now.Sub(r.seen).Abs() > keptRows })
	var counts [targets]int
	for k, r := range l.rows {
		if now.Sub(r.seen).Abs() <= expiry {
			counts[index(Target(k.target))]++
		}
	}
	return now, counts, nil
}

// leave cài board.
func (l *line) leave(_ context.Context, id uuid.UUID) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down || l.cut.Load() {
		return errDown
	}
	maps.DeleteFunc(l.rows, func(k fakeKey, _ fakeRow) bool { return k.id == id })
	return nil
}

// proc là một tiến trình đang đếm trong bài.
type proc struct {
	*Counter
	line *line
	logs *bytes.Buffer
	kill func()        // dừng như SIGKILL: không xoá dòng của mình
	done chan struct{} // đóng khi Run đã về
}

// start bật một tiến trình với targets đã cho, đọc và ghi tệp trong dir. Chỉ gọi trong synctest; lúc bài xong thì mọi tiến
// trình còn lại bị giết.
func start(t *testing.T, pg *fakePostgres, dir, name string, ts ...Target) *proc {
	t.Helper()
	p := &proc{line: &line{fakePostgres: pg}, logs: &bytes.Buffer{}, done: make(chan struct{})}
	var err error
	p.Counter, err = newCounter(Config{Install: testInstall, Dir: dir, ID: uuid.New(), Name: name, Targets: ts},
		p.line, slog.New(slog.NewTextHandler(p.logs, nil)), prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	p.kill = func() {
		p.line.cut.Store(true)
		cancel()
		<-p.done
	}
	go func() {
		defer close(p.done)
		_ = p.Run(ctx)
	}()
	t.Cleanup(cancel)
	return p
}

var testInstall = uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")

// threeIngests dựng ba ingest bật cách nhau 1 giây và chờ tới khi cả ba đã đếm liền mạch đủ lâu để được phép giảm.
func threeIngests(t *testing.T) (*fakePostgres, []*proc) {
	t.Helper()
	pg := &fakePostgres{rows: map[fakeKey]fakeRow{}}
	var ps []*proc
	for _, name := range []string{"a", "b", "c"} {
		ps = append(ps, start(t, pg, "", name, Ingest))
		time.Sleep(time.Second)
	}
	time.Sleep(30 * time.Second)
	synctest.Wait()
	for _, p := range ps {
		if n := p.Live(Ingest); n != 3 {
			t.Fatalf("lúc đầu đếm %d, muốn 3", n)
		}
	}
	return pg, ps
}

// stays đòi mọi tiến trình đếm đúng want suốt quãng d, xem mỗi 100 ms.
func stays(t *testing.T, ps []*proc, want int, d time.Duration) {
	t.Helper()
	for begin := time.Now(); time.Since(begin) < d; time.Sleep(100 * time.Millisecond) {
		synctest.Wait()
		for i, p := range ps {
			if n := p.Live(Ingest); n != want {
				t.Fatalf("sau %s bản %d đếm %d, muốn %d suốt %s", time.Since(begin), i, n, want, d)
			}
		}
	}
}

// reaches trả lúc mọi tiến trình đã đếm want; quá limit thì bài hỏng.
func reaches(t *testing.T, ps []*proc, want int, limit time.Duration) time.Duration {
	t.Helper()
	begin := time.Now()
	for {
		synctest.Wait()
		ok := true
		for _, p := range ps {
			ok = ok && p.Live(Ingest) == want
		}
		if ok {
			return time.Since(begin)
		}
		if time.Since(begin) > limit {
			t.Fatalf("sau %s vẫn chưa đếm %d", limit, want)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// metric đọc một số đo của c, như Prometheus hỏi.
func metric(t *testing.T, reg *prometheus.Registry, name, target string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		for _, m := range f.GetMetric() {
			if f.GetName() == name && labelled(m, target) {
				return m.GetGauge().GetValue()
			}
		}
	}
	t.Fatalf("không có số đo %s{target=%q}", name, target)
	return 0
}

// labelled báo m mang nhãn target, hay không mang nhãn nào khi target rỗng.
func labelled(m *dto.Metric, target string) bool {
	if target == "" {
		return len(m.GetLabel()) == 0
	}
	return len(m.GetLabel()) == 1 && m.GetLabel()[0].GetValue() == target
}

// TestLiveCount_PostgresOutageKeepsLast: PostgreSQL nghỉ 60 giây thì cả ba bản giữ nguyên số 3, và chỉ log một dòng lúc mất, một
// dòng lúc có lại.
func TestLiveCount_PostgresOutageKeepsLast(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg, ps := threeIngests(t)
		pg.set(func(p *fakePostgres) { p.down = true })
		stays(t, ps, 3, time.Minute)
		pg.set(func(p *fakePostgres) { p.down = false })
		stays(t, ps, 3, time.Minute)
		for i, p := range ps {
			if lost, back := strings.Count(p.logs.String(), "cannot count running"), strings.Count(p.logs.String(), "counting running instances again"); lost != 1 || back != 1 {
				t.Errorf("bản %d log %d dòng lúc mất, %d dòng lúc có lại, muốn 1 và 1:\n%s", i, lost, back, p.logs)
			}
		}
	})
}

// TestLiveCount_NoDropRightAfterRecovery: mọi chuyện làm các nhịp trong bảng cùng cũ đi một lúc, nên bản nào đọc trước cũng
// chỉ thấy chính mình. Số không lúc nào được xuống dưới 3.
func TestLiveCount_NoDropRightAfterRecovery(t *testing.T) {
	t.Parallel()
	shift := func(d time.Duration) func(*fakePostgres, []*proc) {
		return func(pg *fakePostgres, _ []*proc) {
			time.Sleep(time.Hour) // chuỗi đọc dài hơn quãng lùi: chỉ so với đầu chuỗi thì không thấy giờ đã lùi
			pg.set(func(p *fakePostgres) { p.shift = d })
		}
	}
	for name, trouble := range map[string]func(*fakePostgres, []*proc){
		"PostgreSQL chết 60 giây rồi sống lại": func(pg *fakePostgres, _ []*proc) {
			pg.set(func(p *fakePostgres) { p.down = true })
			time.Sleep(time.Minute)
			pg.set(func(p *fakePostgres) { p.down = false })
		},
		"giờ PostgreSQL nhảy tới 10 phút": shift(10 * time.Minute),
		"giờ PostgreSQL lùi 10 phút":      shift(-10 * time.Minute),
		// Máy ngủ: mọi tiến trình dừng ngay trước một nhịp rồi chạy tiếp như không có gì. Không nhịp nào báo lỗi.
		"cả ba tiến trình đứng hình 60 giây": func(_ *fakePostgres, ps []*proc) {
			wake := time.Now().Add(time.Minute)
			for _, p := range ps {
				p.line.set(func(*fakePostgres) {
					p.line.before = func(context.Context) error {
						time.Sleep(time.Until(wake)) // không nghe ctx, như một tiến trình đã dừng
						return nil
					}
				})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				pg, ps := threeIngests(t)
				trouble(pg, ps)
				stays(t, ps, 3, 3*time.Minute)
			})
		})
	}
}

// TestTally_ShrinksOnlyAfterUnbrokenReads đi từng nhịp qua thuật toán: nhịp hỏng hay khoảng hở nào, dù chỉ một, cũng bắt đầu lại
// 15 giây chờ. Hai cột cuối là số đếm được và số đang dùng sau nhịp đó.
func TestTally_ShrinksOnlyAfterUnbrokenReads(t *testing.T) {
	t.Parallel()
	base := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	tally := tally{n: [targets]int{3, 1, 1}}
	for _, step := range []struct {
		at          int // giây, giờ PostgreSQL
		fail        bool
		count, want int
	}{
		{at: 0, count: 2, want: 3}, // chuỗi bắt đầu từ nhịp này
		{at: 5, count: 2, want: 3},
		{at: 10, count: 2, want: 3},
		{at: 15, count: 2, want: 2}, // đủ 15 giây
		{at: 20, count: 0, want: 1}, // không bao giờ dưới 1
		{at: 25, count: 3, want: 3}, // tăng thì ngay
		{at: 30, fail: true, want: 3},
		{at: 35, count: 1, want: 3}, // chỉ hở 10 giây, nhưng nhịp giữa đã hỏng: chuỗi mới
		{at: 45, count: 1, want: 3},
		{at: 50, count: 1, want: 1},
		{at: 55, count: 3, want: 3},
		{at: 67, count: 1, want: 1}, // hở đúng 12 giây: còn liền mạch
		{at: 70, count: 3, want: 3},
		{at: 83, count: 1, want: 3}, // hở 13 giây: đứt
		{at: 82, count: 1, want: 3}, // giờ lùi: đứt
		{at: 92, count: 1, want: 3},
		{at: 97, count: 1, want: 1},
	} {
		if step.fail {
			tally.fail()
		} else {
			tally.observe(base.Add(time.Duration(step.at)*time.Second), [targets]int{step.count, 1, 1})
		}
		if tally.n[0] != step.want {
			t.Errorf("giây %d: đếm được %d (hỏng: %v), đang dùng %d, muốn %d", step.at, step.count, step.fail, tally.n[0], step.want)
		}
	}
}

// TestLiveCount_DeathDuringOutage: một bản chết đúng lúc PostgreSQL cũng chết. Hai bản kia giữ 3 cho tới khi đọc được liền mạch
// 15 giây, rồi mới xuống 2.
func TestLiveCount_DeathDuringOutage(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg, ps := threeIngests(t)
		pg.set(func(p *fakePostgres) { p.down = true })
		ps[2].kill()
		stays(t, ps[:2], 3, time.Minute)
		pg.set(func(p *fakePostgres) { p.down = false })
		stays(t, ps[:2], 3, 15*time.Second)
		if took := reaches(t, ps[:2], 2, 10*time.Second); took > 5100*time.Millisecond {
			t.Errorf("xuống 2 sau %s kể từ giây thứ 15, muốn trong một nhịp", took)
		}
	})
}

// TestLiveCount_GrowsAtOnceShrinksLate: thêm một bản thì mọi bản thấy trong một nhịp; một bản bị giết thì sau 15 tới 20 giây;
// một bản tắt êm thì trong một nhịp.
func TestLiveCount_GrowsAtOnceShrinksLate(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg, ps := threeIngests(t)
		ps = append(ps, start(t, pg, "", "d", Ingest))
		if took := reaches(t, ps, 4, 10*time.Second); took > 5100*time.Millisecond {
			t.Errorf("thấy bản mới sau %s, muốn trong 5 giây", took)
		}
		time.Sleep(20 * time.Second) // để bản mới cũng đã đọc đủ lâu

		ps[3].kill()
		stays(t, ps[:3], 4, 10*time.Second) // nhịp cuối của nó cũ nhất 5 giây, nên trong 10 giây tới nó vẫn được đếm
		if took := 10*time.Second + reaches(t, ps[:3], 3, 15*time.Second); took > 20100*time.Millisecond {
			t.Errorf("thấy bản bị giết sau %s, muốn trong 20 giây", took)
		}

		ps[2].Leave()
		ps[2].Leave() // gọi lại thì không sao
		if took := reaches(t, ps[:2], 2, 10*time.Second); took > 5100*time.Millisecond {
			t.Errorf("thấy bản tắt êm sau %s, muốn trong 5 giây", took)
		}
		<-ps[2].done
		if n := ps[2].Live(Ingest); n != 3 {
			t.Errorf("bản đang tắt đếm %d, muốn giữ số cuối là 3", n)
		}
	})
}

// TestLiveCount_RestartSameName: bản có tên cố định bị giết rồi bật lại ngay không bị đếm hai lần.
func TestLiveCount_RestartSameName(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg, ps := threeIngests(t)
		ps[2].kill()
		time.Sleep(time.Second)
		ps[2] = start(t, pg, "", "c", Ingest)
		reaches(t, ps, 3, 0)
		stays(t, ps, 3, time.Minute)
	})
}

// TestLiveCount_TwoAliveSameName: hai tiến trình lỡ đặt trùng SIEM_INSTANCE. Bản bật sau xoá dòng của bản kia đúng một lần, rồi
// bản kia ghi lại ở nhịp sau: chúng không xoá nhau mãi, không thì cả hai cùng đếm thiếu một.
func TestLiveCount_TwoAliveSameName(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg := &fakePostgres{rows: map[fakeKey]fakeRow{}}
		ps := []*proc{start(t, pg, "", "trung", Ingest)}
		time.Sleep(time.Second)
		ps = append(ps, start(t, pg, "", "trung", Ingest))
		reaches(t, ps, 2, 10*time.Second)
		stays(t, ps, 2, time.Minute)
	})
}

// TestLiveCount_AllTargetsInOneProcess: -target=all là một bản của mỗi loại, nên kiểu một máy có đúng những số cố định trước
// kia: ingest.raw một bên ghi, events.norm hai.
func TestLiveCount_AllTargetsInOneProcess(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg := &fakePostgres{rows: map[fakeKey]fakeRow{}}
		p := start(t, pg, t.TempDir(), "a", Ingest, Normalizer, Jobs)
		for range 30 {
			synctest.Wait()
			if one, two := p.Live(Ingest), p.Live(Normalizer, Jobs); one != 1 || two != 2 {
				t.Fatalf("Live(ingest) = %d, Live(normalizer, jobs) = %d, muốn 1 và 2", one, two)
			}
			time.Sleep(time.Second)
		}
	})
}

// TestLiveCount_LeaveCutsHungBeat: PostgreSQL treo giữa một nhịp thì Leave không đợi hết hạn 4 giây của nhịp đó, không thì dòng
// bị xoá muộn hơn cả lúc tiến trình thoát. Nhịp bị cắt không được log là PostgreSQL chết.
func TestLiveCount_LeaveCutsHungBeat(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg, ps := threeIngests(t)
		pg.set(func(*fakePostgres) {
			ps[0].line.before = func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
		})
		time.Sleep(5100 * time.Millisecond) // đang kẹt trong một nhịp, chưa tới hạn của nó
		synctest.Wait()
		begin := time.Now()
		ps[0].Leave()
		<-ps[0].done
		if took := time.Since(begin); took > leaveTimeout {
			t.Errorf("Run về sau %s, muốn trong %s", took, leaveTimeout)
		}
		if strings.Contains(ps[0].logs.String(), "cannot count") {
			t.Errorf("nhịp bị cắt lúc tắt được log là hỏng:\n%s", ps[0].logs)
		}
		pg.set(func(p *fakePostgres) {
			if len(p.rows) != 2 {
				t.Errorf("còn %d dòng, muốn 2: bản đang tắt chưa xoá dòng của nó", len(p.rows))
			}
		})
	})
}

// TestLiveCount_StartsFromFile: PostgreSQL chết lúc khởi động thì dùng số của lần chạy trước; chưa có tệp thì là 1. Đọc được
// PostgreSQL thì số cũ sai cũng được sửa, sau 15 giây.
func TestLiveCount_StartsFromFile(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg, _ := threeIngests(t)
		dir := t.TempDir()
		first := start(t, pg, dir, "d", Ingest)
		reaches(t, []*proc{first}, 4, 0)
		first.kill()

		pg.set(func(p *fakePostgres) { p.down = true })
		again, fresh := start(t, pg, dir, "d", Ingest), start(t, pg, t.TempDir(), "e", Ingest)
		stays(t, []*proc{again}, 4, 30*time.Second)
		stays(t, []*proc{fresh}, 1, 30*time.Second)
		fresh.kill()

		pg.set(func(p *fakePostgres) { p.down, p.rows = false, map[fakeKey]fakeRow{} })
		again.Leave() // còn đúng ba bản kia; bản mới đọc lại tệp 4
		<-again.done
		last := start(t, pg, dir, "f", Normalizer)
		if n := last.Live(Ingest); n != 4 {
			t.Errorf("đọc từ tệp được %d, muốn 4", n)
		}
		reaches(t, []*proc{last}, 3, 21*time.Second)
	})
}

// TestLiveFile_BadFileMeansOne: tệp không dùng được thì bỏ cả tệp, mọi số là 1, và nói vì sao. Tệp vắng thì không có gì để nói.
func TestLiveFile_BadFileMeansOne(t *testing.T) {
	t.Parallel()
	good := [targets]int{3, 2, 4}
	for name, tc := range map[string]struct {
		file string // rỗng là không có tệp
		want [targets]int
		warn bool
	}{
		"dùng được": {file: `{"version":1,"install":"6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10","counts":{"ingest":3,"normalizer":2,"jobs":4},"saved_at":"2027-01-02T09:01:05Z"}`, want: good},
		"vắng":      {want: alone()},
		"cụt":       {file: `{"version":1,"inst`, want: alone(), warn: true},
		"bản khác":  {file: `{"version":2,"install":"6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10","counts":{"ingest":3,"normalizer":2,"jobs":4}}`, want: alone(), warn: true},
		"của bản cài khác": {
			file: `{"version":1,"install":"00000000-0d4b-4c7a-9b1e-2f5a8c3d7e10","counts":{"ingest":3,"normalizer":2,"jobs":4}}`, want: alone(), warn: true,
		},
		"số 0":         {file: `{"version":1,"install":"6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10","counts":{"ingest":3,"normalizer":0,"jobs":4}}`, want: alone(), warn: true},
		"số quá lớn":   {file: `{"version":1,"install":"6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10","counts":{"ingest":1001,"normalizer":2,"jobs":4}}`, want: alone(), warn: true},
		"thiếu target": {file: `{"version":1,"install":"6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10","counts":{"ingest":3}}`, want: alone(), warn: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(dir, fileName), []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var logs bytes.Buffer
			reg := prometheus.NewRegistry()
			c, err := newCounter(Config{Install: testInstall, Dir: dir, Name: "a", Targets: []Target{Ingest}}, &line{}, slog.New(slog.NewTextHandler(&logs, nil)), reg)
			if err != nil {
				t.Fatal(err)
			}
			for i, target := range order {
				if got := c.Live(target); got != tc.want[i] {
					t.Errorf("Live(%s) = %d, muốn %d", target, got, tc.want[i])
				}
				if got := metric(t, reg, "siem_live_instances", string(target)); got != float64(tc.want[i]) {
					t.Errorf("siem_live_instances{%s} = %v, muốn %d", target, got, tc.want[i])
				}
			}
			if warned := strings.Contains(logs.String(), "level=WARN"); warned != tc.warn {
				t.Errorf("log cảnh báo = %v, muốn %v: %s", warned, tc.warn, logs.String())
			}
		})
	}
}

// TestLiveFile_RoundTrip: ghi rồi đọc lại được đúng số, tệp chỉ chủ của nó đọc được, và dir không ghi được thì là lỗi chứ không
// phải im lặng.
func TestLiveFile_RoundTrip(t *testing.T) {
	t.Parallel()
	dir, want := t.TempDir(), [targets]int{3, 2, 1000}
	if err := saveCounts(dir, testInstall, want); err != nil {
		t.Fatal(err)
	}
	if got, err := loadCounts(dir, testInstall); err != nil || got != want {
		t.Errorf("đọc lại được %v, %v; muốn %v", got, err, want)
	}
	if info, err := os.Stat(filepath.Join(dir, fileName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("tệp: %v, %v; muốn quyền 0600", info, err)
	}
	if err := saveCounts(filepath.Join(dir, "vang"), testInstall, want); err == nil {
		t.Error("ghi vào thư mục không có mà không báo lỗi")
	}
}

// TestLive_ReadAge: siem_live_read_age_seconds lớn dần khi PostgreSQL không trả lời và về gần 0 sau một nhịp thành công.
func TestLive_ReadAge(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		pg := &fakePostgres{rows: map[fakeKey]fakeRow{}, down: true}
		reg := prometheus.NewRegistry()
		c, err := newCounter(Config{Name: "a", ID: uuid.New(), Targets: []Target{Jobs}}, &line{fakePostgres: pg}, slog.New(slog.DiscardHandler), reg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() { _ = c.Run(ctx) }()
		time.Sleep(61 * time.Second)
		if age := metric(t, reg, "siem_live_read_age_seconds", ""); age != 61 {
			t.Errorf("chưa đọc được lần nào sau 61 giây mà tuổi là %v", age)
		}
		pg.set(func(p *fakePostgres) { p.down = false })
		time.Sleep(5 * time.Second) // nhịp ở giây 65 thành công
		if age := metric(t, reg, "siem_live_read_age_seconds", ""); age != 1 {
			t.Errorf("một giây sau nhịp thành công mà tuổi là %v", age)
		}
	})
}

// TestNew_BadConfig: thiếu tên, không target nào, hay target không được đếm là lỗi của chương trình và phải lộ lúc khởi động.
func TestNew_BadConfig(t *testing.T) {
	t.Parallel()
	for name, cfg := range map[string]Config{
		"không tên":    {Targets: []Target{Ingest}},
		"không target": {Name: "a"},
		"target lạ":    {Name: "a", Targets: []Target{"api"}},
	} {
		if _, err := New(cfg, nil, slog.New(slog.DiscardHandler), prometheus.NewRegistry()); err == nil {
			t.Errorf("%s: New không báo lỗi", name)
		}
	}
}

// BenchmarkLive: cửa nhận hỏi con số này ở mỗi yêu cầu, và Fill hỏi khi đang giữ khoá, nên nó phải rẻ và không cấp phát.
func BenchmarkLive(b *testing.B) {
	c, err := newCounter(Config{Name: "a", Targets: []Target{Ingest}}, &line{}, slog.New(slog.DiscardHandler), prometheus.NewRegistry())
	if err != nil {
		b.Fatal(err)
	}
	if n := testing.AllocsPerRun(1000, func() { _ = c.Live(Normalizer, Jobs) }); n != 0 {
		b.Fatalf("Live cấp phát %v lần", n)
	}
	b.ReportAllocs()
	for b.Loop() {
		_ = c.Live(Normalizer, Jobs)
	}
}
