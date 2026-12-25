package recovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// Seam: phần quyết định của bài khôi phục thử, không cần container nào. Kho đối tượng là một map trong bộ nhớ.

// shelfStore là một archive.Store giữ mọi thứ trong bộ nhớ, mỗi tên một phiên bản.
type shelfStore map[string][]byte

// Check cài archive.Store.
func (shelfStore) Check(context.Context) error { return nil }

// Put cài archive.Store.
func (s shelfStore) Put(_ context.Context, key string, f io.ReadSeeker, _ int64) (string, error) {
	raw, err := io.ReadAll(f)
	s[key] = raw
	return "v1", err
}

// Get cài archive.Store.
func (s shelfStore) Get(_ context.Context, key, _ string) (io.ReadCloser, error) {
	raw, ok := s[key]
	if !ok {
		return nil, fmt.Errorf("không có %s", key)
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// Versions cài archive.Store.
func (s shelfStore) Versions(_ context.Context, prefix string) iter.Seq2[s3x.Version, error] {
	return func(yield func(s3x.Version, error) bool) {
		for _, key := range slices.Sorted(maps.Keys(s)) {
			if strings.HasPrefix(key, prefix) && !yield(s3x.Version{Key: key, ID: "v1", Latest: true}, nil) {
				return
			}
		}
	}
}

// today là lúc bắt đầu lượt trong các bài ở đây.
var today = time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)

// theTopic là mã topic của mọi tệp trong bài.
var theTopic = uuid.MustParse("0b9d6c1e-4a2f-4c11-9e55-730d128abb01")

// span là [from, to).
func span(from, to int64) offsets.Range { return offsets.Range{From: from, To: to} }

// file dựng một tệp đủ dòng của partition p, nhận từ daysAgo ngày trước, cỡ bytes.
func file(p int32, r offsets.Range, daysAgo int, bytes int64) archive.File {
	at := today.AddDate(0, 0, -daysAgo).Add(-time.Hour)
	f := archive.File{Key: fmt.Sprintf("events/dt=%s/p=%d/0b9d6c1e-%d-%d.parquet.age", at.Format(time.DateOnly), p, r.From, r.To)}
	f.Version, f.TopicID, f.Partition, f.Range, f.Rows, f.EventIDs = 1, theTopic, p, r, r.Len(), r.Len()
	f.Excused, f.MaxIngestTime, f.Bytes = []archive.Excuse{}, at, bytes
	return f
}

// shelve đặt bản kê của files lên một kho mới, và trả kèm danh sách mà PostgreSQL ghi nhận.
func shelve(t *testing.T, files ...archive.File) (shelfStore, []archive.RecordedFile) {
	t.Helper()
	s := shelfStore{}
	recorded := make([]archive.RecordedFile, 0, len(files))
	for _, f := range files {
		raw, err := json.Marshal(f.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		s[strings.TrimSuffix(f.Key, ".parquet.age")+".json"] = raw
		recorded = append(recorded, archive.RecordedFile{Key: f.Key})
	}
	return s, recorded
}

// ranges viết gọn những tệp đã chọn, để so trong một dòng.
func ranges(files []archive.File) string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, fmt.Sprintf("p%d[%d,%d)", f.Partition, f.From, f.To))
	}
	return strings.Join(out, " ")
}

// TestVerify_ChoosesFiles_F18: bảy ngày gần nhất được lấy hết, cộng đúng một ngày cũ. Quá trần thì bỏ phần cũ nhất của bảy ngày, không bỏ
// ngày cũ, và nói rõ đã bỏ bao nhiêu.
func TestVerify_ChoosesFiles_F18(t *testing.T) {
	t.Parallel()
	files := []archive.File{
		file(0, span(0, 10), 60, 100), file(0, span(10, 20), 30, 100),
		file(0, span(20, 30), 7, 100), file(0, span(30, 40), 1, 100), file(0, span(40, 50), 0, 100),
		file(1, span(0, 5), 2, 100),
	}
	store, recorded := shelve(t, files...)
	for _, tt := range []struct {
		name          string
		max           int64
		pick          int
		want, oldDay  string
		skipped       int
		shownByString bool
	}{
		{name: "đủ chỗ, ngày cũ nhất", max: 1000, want: "p0[0,10) p0[40,50) p0[30,40) p1[0,5) p0[20,30)", oldDay: "2026-10-26"},
		{name: "đủ chỗ, ngày cũ kia", max: 1000, pick: 1, want: "p0[10,20) p0[40,50) p0[30,40) p1[0,5) p0[20,30)", oldDay: "2026-11-25"},
		{name: "quá trần", max: 350, want: "p0[0,10) p0[40,50) p0[30,40)", oldDay: "2026-10-26", skipped: 2, shownByString: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := Verdict{At: today}
			got, err := chooseFiles(t.Context(), VerifyConfig{
				Store: store, MaxBytes: tt.max, Say: func(string, ...any) {},
				Pick: func(n int) int {
					if n != 2 {
						t.Errorf("chọn trong %d ngày cũ, muốn 2", n)
					}
					return tt.pick
				},
			}, recorded, &v)
			if err != nil {
				t.Fatal(err)
			}
			if ranges(got) != tt.want || v.OldDay != tt.oldDay || v.Skipped != tt.skipped {
				t.Errorf("chọn %s, ngày cũ %s, bỏ %d\nmuốn %s, %s, %d", ranges(got), v.OldDay, v.Skipped, tt.want, tt.oldDay, tt.skipped)
			}
			if strings.Contains(v.String(), "BỎ KHÔNG THỬ 2 tệp") != tt.shownByString {
				t.Errorf("câu in ra: %s", v)
			}
		})
	}
	if _, err := chooseFiles(t.Context(), VerifyConfig{Store: shelfStore{}, Say: func(string, ...any) {}}, nil, &Verdict{At: today}); !atStep(err, StepRanges, "") {
		t.Errorf("bản lưu trống: %v, muốn không đạt ở bước 2", err)
	}
}

// TestVerify_BigOldDayLeavesRoom_F18: một ngày cũ to bằng cả trần không được chiếm hết chỗ: những phút cuối vẫn phải được thử. Các ngày
// gần nhỏ thì ngày cũ được dùng phần chúng để lại.
func TestVerify_BigOldDayLeavesRoom_F18(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		recent int64 // cỡ mỗi tệp trong hai tệp của ngày gần
		want   string
	}{
		{"ngày gần cũng to", 300, "p0[0,10) p0[50,60) p0[40,50)"},
		{"ngày gần nhỏ", 50, "p0[0,10) p0[10,20) p0[20,30) p0[50,60) p0[40,50)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			files := []archive.File{
				file(0, span(0, 10), 40, 300), file(0, span(10, 20), 40, 300), file(0, span(20, 30), 40, 300),
				file(0, span(40, 50), 1, tt.recent), file(0, span(50, 60), 0, tt.recent),
			}
			store, recorded := shelve(t, files...)
			got, err := chooseFiles(t.Context(), VerifyConfig{Store: store, MaxBytes: 1000, Say: func(string, ...any) {}}, recorded, &Verdict{At: today})
			if err != nil || ranges(got) != tt.want {
				t.Errorf("chọn %s (%v), muốn %s", ranges(got), err, tt.want)
			}
		})
	}
}

// TestVerify_FileLimit_F18: trần theo số tệp chia như trần theo dung lượng: ngày cũ được một phần ba, còn lại là những tệp mới nhất. Và chỉ những ngày được hỏi
// mới bị đọc: tệp của ngày thứ tư nằm ngoài khoảng ba ngày, nên nó thành ngày cũ.
func TestVerify_FileLimit_F18(t *testing.T) {
	t.Parallel()
	files := []archive.File{
		file(0, span(0, 10), 4, 1), file(0, span(10, 20), 4, 1), file(0, span(20, 30), 4, 1),
		file(0, span(30, 40), 2, 1), file(0, span(40, 50), 1, 1), file(0, span(50, 60), 0, 1),
	}
	store, recorded := shelve(t, files...)
	for _, tt := range []struct {
		name    string
		most    int
		want    string
		skipped int
	}{
		{"không giới hạn", 0, "p0[0,10) p0[10,20) p0[20,30) p0[50,60) p0[40,50) p0[30,40)", 0},
		{"ba tệp", 3, "p0[0,10) p0[50,60) p0[40,50)", 3},
		{"đủ cho mọi tệp gần, thừa một", 4, "p0[0,10) p0[50,60) p0[40,50) p0[30,40)", 2},
	} {
		v := Verdict{At: today}
		got, err := chooseFiles(t.Context(), VerifyConfig{Store: store, MaxBytes: 1000, RecentDays: 3, MaxFiles: tt.most, Say: func(string, ...any) {}}, recorded, &v)
		if err != nil || ranges(got) != tt.want || v.Skipped != tt.skipped {
			t.Errorf("%s: chọn %s, bỏ %d (%v); muốn %s, bỏ %d", tt.name, ranges(got), v.Skipped, err, tt.want, tt.skipped)
		}
	}
}

// atStep cho biết err có phải kết luận ở đúng bước step, về một tệp có tên chứa name không.
func atStep(err error, step int, name string) bool {
	e, ok := errors.AsType[*StepError](err)
	return ok && e.Step == step && strings.Contains(e.File, name)
}

// TestVerify_Continuous_F18: chỗ hở, chỗ chồng và tệp thiếu dòng đều bị thấy, và nêu đúng tệp; phần thiếu có lý do thì không.
func TestVerify_Continuous_F18(t *testing.T) {
	t.Parallel()
	short := func(r offsets.Range, rows int64, excused ...offsets.Range) archive.File {
		f := file(0, r, 0, 1)
		f.Rows = rows
		for _, e := range excused {
			f.Excused = append(f.Excused, archive.Excuse{Range: e, Reason: reconcile.DeadLetter})
		}
		return f
	}
	for _, tt := range []struct {
		name   string
		files  []archive.File
		others []archive.File // những tệp PostgreSQL ghi nhận ở ngày khác
		bad    string         // một phần tên tệp phải bị nêu; rỗng là đạt
	}{
		{name: "liền nhau, không theo thứ tự", files: []archive.File{file(0, span(10, 20), 0, 1), file(0, span(0, 10), 1, 1), file(1, span(5, 9), 0, 1)}},
		{name: "hở", files: []archive.File{file(0, span(0, 10), 0, 1), file(0, span(11, 20), 0, 1)}, bad: "-11-20."},
		{name: "chồng", files: []archive.File{file(0, span(0, 10), 0, 1), file(0, span(9, 20), 0, 1)}, bad: "-9-20."},
		{name: "thiếu dòng không lý do", files: []archive.File{short(span(0, 10), 9)}, bad: "-0-10."},
		{name: "thiếu dòng có lý do", files: []archive.File{short(span(0, 10), 7, span(2, 5))}},
		{name: "có lý do mà dòng vẫn có", files: []archive.File{short(span(0, 10), 10, span(2, 5))}},
		{name: "hai lý do chồng nhau chỉ tính một lần", files: []archive.File{short(span(0, 10), 6, span(2, 5), span(3, 5))}, bad: "-0-10."},
		{name: "lý do nằm ngoài dải", files: []archive.File{short(span(0, 10), 8, span(9, 20))}, bad: "-0-10."},
		{name: "nhiều dòng hơn dải", files: []archive.File{short(span(0, 10), 11)}, bad: "-0-10."},
		{name: "chỗ hở nằm trọn ở ngày khác", files: []archive.File{file(0, span(0, 10), 9, 1), file(0, span(20, 30), 9, 1)}, others: []archive.File{file(0, span(10, 20), 3, 1)}},
		{name: "ngày khác chỉ phủ một phần chỗ hở", files: []archive.File{file(0, span(0, 10), 9, 1), file(0, span(20, 30), 9, 1)}, others: []archive.File{file(0, span(10, 19), 3, 1)}, bad: "-20-30."},
		{name: "ngày khác của partition khác", files: []archive.File{file(0, span(0, 10), 9, 1), file(0, span(20, 30), 9, 1)}, others: []archive.File{file(1, span(10, 20), 3, 1)}, bad: "-20-30."},
		{name: "chồng thì không ngày nào cứu", files: []archive.File{file(0, span(0, 10), 9, 1), file(0, span(9, 20), 9, 1)}, others: []archive.File{file(0, span(0, 20), 3, 1)}, bad: "-9-20."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, recorded := shelve(t, tt.others...)
			err := continuous(tt.files, elsewhere(recorded, func(time.Time) bool { return false }))
			if tt.bad == "" && err != nil || tt.bad != "" && !atStep(err, StepRanges, tt.bad) {
				t.Errorf("lỗi %v, muốn nêu tệp %q", err, tt.bad)
			}
		})
	}
}

// eventsFunc là một EventStore chỉ có Load.
type eventsFunc func(r io.Reader) error

// Load cài EventStore.
func (f eventsFunc) Load(_ context.Context, r io.Reader) error { return f(r) }

// Count cài EventStore.
func (eventsFunc) Count(context.Context, [16]byte, int32, offsets.Range) (rows, ids int64, err error) {
	return 0, 0, nil
}

// Close cài EventStore.
func (eventsFunc) Close() error { return nil }

// TestVerify_BlamesTheRightStep_F18: tệp hỏng thì cả bên đọc lẫn kho cùng báo lỗi, và người vận hành phải thấy bước 3, không phải bước 4.
// Kho từ chối giữa chừng thì ngược lại, và bên đọc không được treo.
func TestVerify_BlamesTheRightStep_F18(t *testing.T) {
	t.Parallel()
	key, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	// Tệp dài hơn nhiều khối 64 KB của age: hỏng ở cuối thì kho đã nhận gần hết trước khi biết.
	content := bytes.Repeat([]byte("0123456789abcdef"), 40_000)
	var sealed bytes.Buffer
	w, err := age.Encrypt(&sealed, key.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f := file(0, span(0, 10), 0, int64(sealed.Len()))
	f.SHA256Plain, f.SHA256Stored = archive.Digest(sha256.Sum256(content)), archive.Digest(sha256.Sum256(sealed.Bytes()))
	damaged := bytes.Clone(sealed.Bytes())
	damaged[len(damaged)-100] ^= 1

	all := eventsFunc(func(r io.Reader) error { _, err := io.Copy(io.Discard, r); return err })
	for _, tt := range []struct {
		name   string
		stored []byte
		events EventStore
		step   int // 0 là đạt
	}{
		{"tệp lành", sealed.Bytes(), all, 0},
		{"sai một bit gần cuối", damaged, all, StepFiles},
		{"cụt đuôi", sealed.Bytes()[:sealed.Len()/2], all, StepFiles},
		{"dài thêm một byte", append(bytes.Clone(sealed.Bytes()), 0), all, StepFiles},
		{"kho từ chối ngay", sealed.Bytes(), eventsFunc(func(io.Reader) error { return errors.New("kho đầy") }), StepEvents},
		{"kho đóng ống như net/http", sealed.Bytes(), eventsFunc(func(r io.Reader) error {
			_, _ = io.CopyN(io.Discard, r, 1000)
			return errors.Join(r.(io.Closer).Close(), errors.New("kho đầy"))
		}), StepEvents},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := loadFile(t.Context(), VerifyConfig{Store: shelfStore{f.Key: tt.stored}, Key: key}, tt.events, f)
			if tt.step == 0 && err != nil || tt.step != 0 && !atStep(err, tt.step, f.Key) {
				t.Errorf("lỗi %v, muốn bước %d", err, tt.step)
			}
			if tt.step == StepFiles && !errors.Is(err, archive.ErrDamaged) {
				t.Errorf("lỗi %v không phải ErrDamaged", err)
			}
		})
	}
}

// TestVerify_NoRoom: đĩa không đủ chỗ thì không dựng gì cả, và kết quả là "không chạy" chứ không phải đạt hay không đạt.
func TestVerify_NoRoom(t *testing.T) {
	t.Parallel()
	var calls []string
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls = append(calls, args[0]+" "+strings.Join(args[max(0, len(args)-5):], " "))
		return []byte("/\n"), nil
	}
	_, err := Verify(t.Context(), VerifyConfig{Sandbox: Sandbox{Run: run}, MinFree: 1 << 62})
	if !errors.Is(err, ErrNotRun) {
		t.Errorf("lỗi %v, muốn ErrNotRun", err)
	}
	for _, c := range calls {
		if !strings.Contains(c, "down") && !strings.HasPrefix(c, "info") {
			t.Errorf("đã chạy docker %s", c)
		}
	}
}

// TestVerifyProblems: báo gấp khi quá tám ngày chưa có lần đạt, tính cả lần chưa bao giờ đạt.
func TestVerifyProblems(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for _, tt := range []struct {
		name string
		age  time.Duration
		want int
	}{{"vừa đạt", 0, 0}, {"bảy ngày rưỡi", 7*day + 12*time.Hour, 0}, {"tám ngày", 8 * day, 1}, {"một tháng", 30 * day, 1}} {
		got := VerifyProblems(lease.Status{Age: tt.age}, true)
		if len(got) != tt.want || tt.want == 1 && (!got[0].Urgent || got[0].Key != "restore-verify-late") {
			t.Errorf("%s: %+v, muốn %d sự cố gấp restore-verify-late", tt.name, got, tt.want)
		}
	}
}
