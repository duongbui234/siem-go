package recovery

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/offsets"
)

// Tệp này là bài khôi phục thử hằng tuần (LLD 05 mục 3.16, F-18): dựng lại cả hai kho từ bản lưu ở một chỗ tạm, rồi so với bản kê. Sao
// lưu chưa khôi phục thử thì không tính là có.

// VerifyJobName là dòng của việc khôi phục thử trong siem.job_state.
const VerifyJobName = "restore-verify"

const (
	verifyEvery = 7 * 24 * time.Hour
	// verifyLate là hạn phải có một lần đạt: một tuần, cộng một ngày cho máy tắt đúng giờ hẹn.
	verifyLate = 8 * 24 * time.Hour
	// recentDays là số ngày gần nhất được kiểm hết; thêm một ngày cũ hơn, lấy ngẫu nhiên.
	recentDays = 7
	// cleanTimeout là hạn dọn chỗ tạm. Riêng, vì lúc phải dọn thường là lúc hạn của cả lượt vừa hết.
	cleanTimeout = 2 * time.Minute
)

// Các bước của một lượt, đánh số như LLD 05 mục 3.16.
const (
	StepPostgres = 1 // dựng lại PostgreSQL
	StepRanges   = 2 // các dải của bản kê nối nhau
	StepFiles    = 3 // tải, băm, giải mã, băm
	StepEvents   = 4 // nạp vào kho trống, đếm lại
	StepRecorded = 5 // mọi tệp PostgreSQL ghi nhận đều có trên kho đối tượng
)

// stepNames là cách nói từng bước với người vận hành.
var stepNames = map[int]string{
	StepPostgres: "dựng lại PostgreSQL",
	StepRanges:   "các dải của bản kê nối nhau",
	StepFiles:    "tải về, băm, giải mã, băm lại",
	StepEvents:   "nạp vào kho trống rồi đếm lại",
	StepRecorded: "mọi tệp đã ghi nhận còn trên kho đối tượng",
}

// StepError là kết luận "không đạt" ở một bước. Lỗi khác, ví dụ kho đối tượng không trả lời, cũng là không đạt nhưng không nói gì về dữ
// liệu đã lưu.
type StepError struct {
	Step int
	File string // tệp của bản lưu; rỗng khi lỗi không thuộc về một tệp
	Err  error
}

// Error nêu bước, tệp và lý do.
func (e *StepError) Error() string {
	where, why := fmt.Sprintf("bước %d, %s: ", e.Step, stepNames[e.Step]), e.Err.Error()
	if e.File != "" && !strings.HasPrefix(why, e.File) { // gói archive tự nêu tên tệp ở nhiều câu lỗi
		where += e.File + ": "
	}
	return where + why
}

// Unwrap trả lý do.
func (e *StepError) Unwrap() error { return e.Err }

// ErrNotRun là lỗi khi chưa kiểm được gì vì máy không đủ điều kiện. Nó không phải "đạt" và cũng không phải "không đạt".
var ErrNotRun = &notRun{"not_run"}

// notRun mang loại lỗi mà lease ghi vào job_state.
type notRun struct{ kind string }

// Error trả câu cho người đọc.
func (e *notRun) Error() string { return "khôi phục thử không chạy" }

// Kind là loại lỗi ghi vào job_state.last_error.
func (e *notRun) Kind() string { return e.kind }

// EventStore là kho sự kiện trống vừa dựng ở chỗ tạm.
type EventStore interface {
	// Load nạp một tệp Parquet; r lỗi giữa chừng thì không dòng nào được ghi.
	Load(ctx context.Context, r io.Reader) error
	// Count đếm những gì kho có trong một dải: số offset và số event_id khác nhau.
	Count(ctx context.Context, topicID [16]byte, partition int32, r offsets.Range) (rows, eventIDs int64, err error)
	Close() error
}

// VerifyConfig là những gì một lượt cần. Mọi trường bắt buộc, trừ khi nói khác.
type VerifyConfig struct {
	Install uuid.UUID
	Key     age.Identity
	Store   archive.Store // bằng khoá chỉ đọc
	Sandbox Sandbox
	// OpenEvents áp lược đồ thật lên ClickHouse trống ở addr (native) và url (HTTP) rồi mở nó. Người ghép nằm ở siemctl.
	OpenEvents func(ctx context.Context, addr, url string, password logging.Secret) (EventStore, error)
	// MinFree là chỗ trống Docker phải còn trước khi dựng gì; thiếu thì trả ErrNotRun. Đĩa cạn thì Kafka của bản đang chạy ngừng nhận.
	MinFree uint64
	// MaxBytes là tổng cỡ tệp được tải trong một lượt; quá thì bỏ bớt tệp cũ và nói rõ đã bỏ gì.
	MaxBytes int64
	// Pick chọn một số trong [0, n); nil là ngẫu nhiên. Chỉ test đặt.
	Pick func(n int) int
	// Say nhận từng câu báo tiến độ; nil là im lặng.
	Say func(format string, args ...any)
}

// Verdict là kết quả một lượt, lưu trong job_state.
type Verdict struct {
	At      time.Time     `json:"at"`
	Took    time.Duration `json:"took_ns"`
	Files   int           `json:"files"` // số tệp đã tải, giải mã và nạp
	Rows    int64         `json:"rows"`
	Bytes   int64         `json:"bytes"`
	OldDay  string        `json:"old_day,omitempty"` // ngày cũ đã lấy ngẫu nhiên
	Skipped int           `json:"skipped,omitempty"` // số tệp trong khoảng mà không tải, vì quá MaxBytes
	SkipGB  float64       `json:"skipped_gb,omitempty"`
	// Mất máy trong lúc chạy lượt này thì mất không quá ngần ấy phút cuối ở mỗi kho. Của PostgreSQL thì tính từ giao dịch cuối, nên máy
	// vắng log thì con số lớn hơn phần mất thật. Của sự kiện thì tính từ giờ mà mọi partition đều đã xuất tới; zero là chưa biết.
	PostgresLoss time.Duration `json:"postgres_loss_ns"`
	EventsLoss   time.Duration `json:"events_loss_ns,omitempty"`
}

// Verify chạy một lượt khôi phục thử. Lỗi *StepError là không đạt ở một bước; ErrNotRun là không chạy được. Chỗ tạm được dọn trước khi
// hàm về, kể cả khi ctx đã huỷ, và của một lần chết trước thì được dọn trước khi bắt đầu.
//
// Lượt này không ghi gì vào hệ đang chạy và không cầm khoá nào ghi được: kho đối tượng vào bằng khoá chỉ đọc, hai kho tạm có mật khẩu
// riêng.
func Verify(ctx context.Context, cfg VerifyConfig) (v Verdict, err error) {
	v.At = time.Now()
	defer func() { v.Took = time.Since(v.At) }()
	if cfg.Say == nil {
		cfg.Say = func(string, ...any) {}
	}
	if err := cfg.Sandbox.Clean(ctx); err != nil {
		return v, err
	}
	defer func() {
		// WithoutCancel: Ctrl-C hay hết hạn thì ctx đã huỷ, và lệnh dọn chạy bằng nó sẽ chết ngay. Nhưng vẫn phải có hạn riêng.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanTimeout)
		defer cancel()
		err = errors.Join(err, cfg.Sandbox.Clean(cctx))
	}()

	// Đo sau khi dọn: chỗ tạm mà lần chết trước để lại có thể chính là thứ làm đầy đĩa.
	free, err := cfg.Sandbox.Free(ctx)
	if err != nil {
		return v, err
	}
	if free < cfg.MinFree {
		return v, fmt.Errorf("%w: đĩa của Docker còn %.1f GB trống, cần %.0f GB", ErrNotRun, float64(free)/1e9, float64(cfg.MinFree)/1e9)
	}

	recorded, err := verifyPostgres(ctx, cfg, &v)
	if err != nil {
		return v, err
	}
	files, err := chooseFiles(ctx, cfg, recorded, &v)
	if err != nil {
		return v, err
	}
	if err := verifyEvents(ctx, cfg, files, &v); err != nil {
		return v, err
	}
	cfg.Say("Bước 5: so %d tệp mà PostgreSQL ghi nhận với kho đối tượng", len(recorded))
	audit, err := archive.Compare(ctx, cfg.Store, recorded)
	if err != nil {
		return v, err
	}
	if bad := audit.Missing + audit.Tampered; bad > 0 {
		f := audit.Findings[0]
		return v, &StepError{Step: StepRecorded, File: f.Key, Err: fmt.Errorf("%s (%d tệp lệch)", f.Why, bad)}
	}
	return v, nil
}

// verifyPostgres là bước 1: dựng lại PostgreSQL tới bản ghi cuối đã ra khỏi máy, đòi đúng bản cài, và trả những tệp mà nó ghi nhận.
func verifyPostgres(ctx context.Context, cfg VerifyConfig, v *Verdict) ([]archive.RecordedFile, error) {
	cfg.Say("Bước 1: dựng lại PostgreSQL ở chỗ tạm")
	fail := func(err error) ([]archive.RecordedFile, error) {
		return nil, &StepError{Step: StepPostgres, Err: err}
	}
	if err := cfg.Sandbox.RestorePostgres(ctx, time.Time{}); err != nil {
		return fail(err)
	}
	restored := time.Now()
	id, err := cfg.Sandbox.SQL(ctx, "SELECT install_id FROM siem.install")
	if err != nil {
		return fail(err)
	}
	if id != cfg.Install.String() {
		return fail(fmt.Errorf("bản sao lưu là của bản cài %q, không phải %s", id, cfg.Install))
	}
	// Giao dịch cuối cùng được phát lại: mọi thứ ghi sau lúc đó sẽ mất.
	last, err := cfg.Sandbox.SQL(ctx, "SELECT to_char(pg_last_xact_replay_timestamp() AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')")
	if err != nil {
		return fail(err)
	}
	if last == "" {
		return fail(errors.New("không có WAL nào sau bản đầy đủ: PostgreSQL chỉ quay về được lúc sao lưu"))
	}
	at, err := time.Parse(time.RFC3339Nano, last)
	if err != nil {
		return fail(err)
	}
	// So với lúc phát lại xong, không phải lúc bắt đầu: bản thật vẫn đẩy WAL trong khi bản tạm đang dựng, và nó lấy cả những đoạn đó.
	v.PostgresLoss = restored.Sub(at)

	// Giờ mà việc xuất nói mọi partition đều đã tới. Nhìn tệp mới nhất thì sai: một partition kẹt cả tuần vẫn bị che bởi partition khác.
	reached, err := cfg.Sandbox.SQL(ctx, "SELECT detail->'report'->>'exported_to' FROM siem.job_state WHERE job = '"+archive.JobName+"'")
	if err != nil {
		return fail(err)
	}
	if to, err := time.Parse(time.RFC3339Nano, reached); err == nil && !to.IsZero() {
		v.EventsLoss = restored.Sub(to)
	}

	raw, err := cfg.Sandbox.SQL(ctx, `SELECT coalesce(json_agg(json_build_object('key', key, 'version', version_id, 'bytes', bytes) ORDER BY key), '[]')
FROM siem.archive_files WHERE uploaded_at > now() - interval '364 days'`)
	if err != nil {
		return fail(err)
	}
	var rows []struct {
		Key     string `json:"key"`
		Version string `json:"version"`
		Bytes   int64  `json:"bytes"`
	}
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return fail(fmt.Errorf("đọc archive_files: %w", err))
	}
	out := make([]archive.RecordedFile, len(rows))
	for i, r := range rows {
		out[i] = archive.RecordedFile{Key: r.Key, VersionID: r.Version, Bytes: r.Bytes}
	}
	return out, nil
}

// chooseFiles là bước 2: đọc bản kê của các ngày gần nhất và một ngày cũ, đòi các dải nối nhau, rồi chọn những tệp sẽ tải. Bản kê lấy từ
// kho đối tượng chứ không từ PostgreSQL: mất cả PostgreSQL thì vẫn phải dựng lại được.
func chooseFiles(ctx context.Context, cfg VerifyConfig, recorded []archive.RecordedFile, v *Verdict) ([]archive.File, error) {
	cfg.Say("Bước 2: đọc bản kê %d ngày gần nhất", recentDays)
	today := v.At.UTC().Truncate(24 * time.Hour)
	oldest := today.AddDate(0, 0, -recentDays)
	var recent []archive.File
	for d := oldest; !d.After(today.AddDate(0, 0, 1)); d = d.AddDate(0, 0, 1) {
		files, err := archive.Day(ctx, cfg.Store, d)
		if err != nil {
			return nil, stepOf(StepRanges, "", err)
		}
		recent = append(recent, files...)
	}
	if len(recent) == 0 {
		return nil, &StepError{Step: StepRanges, Err: fmt.Errorf("không có tệp nào trong %d ngày gần nhất: việc xuất đã ngừng?", recentDays)}
	}
	if err := continuous(recent); err != nil {
		return nil, err
	}

	// Một ngày cũ, lấy ngẫu nhiên trong những ngày PostgreSQL ghi nhận: tệp nằm yên một năm cũng phải còn đọc được.
	var old []archive.File
	if days := oldDays(recorded, oldest); len(days) > 0 {
		pick := cfg.Pick
		if pick == nil {
			pick = randomIndex
		}
		day := days[pick(len(days))]
		v.OldDay = day.Format(time.DateOnly)
		var err error
		if old, err = archive.Day(ctx, cfg.Store, day); err != nil {
			return nil, stepOf(StepRanges, "", err)
		}
		if err := continuous(old); err != nil {
			return nil, err
		}
	}
	// Ngày cũ trước, rồi tệp mới tới tệp cũ: vượt trần thì bỏ phần giữa, chứ không bỏ mất ngày cũ hay những phút cuối.
	slices.SortFunc(recent, func(a, b archive.File) int { return b.MaxIngestTime.Compare(a.MaxIngestTime) })
	var chosen []archive.File
	left := cfg.MaxBytes
	for _, f := range append(old, recent...) {
		if f.Bytes > left {
			v.Skipped++
			v.SkipGB += float64(f.Bytes) / 1e9
			continue
		}
		left -= f.Bytes
		chosen = append(chosen, f)
	}
	return chosen, nil
}

// randomIndex chọn một số trong [0, n). math/rand bị cấm trong mã sản phẩm (depguard), và ở đây chậm hơn vài micro giây thì không sao.
func randomIndex(n int) int {
	i, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0 // từ Go 1.24 crypto/rand không trả lỗi nữa
	}
	return int(i.Int64())
}

// oldDays trả những ngày trước before mà PostgreSQL ghi nhận có tệp, mỗi ngày một lần, cũ trước.
func oldDays(files []archive.RecordedFile, before time.Time) []time.Time {
	var out []time.Time
	for _, f := range files {
		if d := archive.DayOf(f.Key); !d.IsZero() && d.Before(before) {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, time.Time.Compare)
	return slices.CompactFunc(out, time.Time.Equal)
}

// continuous đòi các dải của mỗi partition nối nhau, không hở không chồng, và mỗi tệp đủ dòng, trừ phần thiếu có lý do. Tệp đầu tiên của
// mỗi partition không có gì đứng trước để so.
func continuous(files []archive.File) error {
	type owner struct {
		topicID   uuid.UUID
		partition int32
	}
	byOwner := map[owner][]archive.File{}
	for _, f := range files {
		o := owner{f.TopicID, f.Partition}
		byOwner[o] = append(byOwner[o], f)
	}
	for o, fs := range byOwner {
		slices.SortFunc(fs, func(a, b archive.File) int { return cmp.Compare(a.From, b.From) })
		for i, f := range fs {
			excused := offsets.Set{}
			for _, e := range f.Excused {
				excused = offsets.NewSet(append(slices.Clone(excused.Ranges()), e.Range)...)
			}
			if f.Rows < f.Len()-excused.Within(f.Range).Len() || f.Rows > f.Len() {
				return &StepError{Step: StepRanges, File: f.Key, Err: fmt.Errorf("bản kê có %d dòng cho dải %s, phần thiếu có lý do là %d", f.Rows, f.Range, excused.Len())}
			}
			if i > 0 && fs[i-1].To != f.From {
				return &StepError{Step: StepRanges, File: f.Key, Err: fmt.Errorf("partition %d: tệp trước tới %d, tệp này bắt đầu ở %d", o.partition, fs[i-1].To, f.From)}
			}
		}
	}
	return nil
}

// verifyEvents là bước 3 và 4: tải từng tệp, kiểm hai băm, nạp thẳng vào ClickHouse trống có lược đồ thật, rồi đếm lại dải đó.
func verifyEvents(ctx context.Context, cfg VerifyConfig, files []archive.File, v *Verdict) (err error) {
	cfg.Say("Bước 3 và 4: tải %d tệp, giải mã, nạp vào ClickHouse trống", len(files))
	addr, url, password, err := cfg.Sandbox.StartClickHouse(ctx)
	if err != nil {
		return stepOf(StepEvents, "", err)
	}
	events, err := cfg.OpenEvents(ctx, addr, url, password)
	if err != nil {
		return stepOf(StepEvents, "", fmt.Errorf("áp lược đồ lên kho trống: %w", err))
	}
	defer func() { err = errors.Join(err, events.Close()) }()
	for i, f := range files {
		if err := loadFile(ctx, cfg, events, f); err != nil {
			return err
		}
		rows, ids, err := events.Count(ctx, f.TopicID, f.Partition, f.Range)
		if err != nil {
			return stepOf(StepEvents, f.Key, err)
		}
		if rows != f.Rows || ids != f.EventIDs {
			return &StepError{Step: StepEvents, File: f.Key, Err: fmt.Errorf("kho dựng lại có %d dòng, %d event_id; bản kê ghi %d và %d", rows, ids, f.Rows, f.EventIDs)}
		}
		v.Files++
		v.Rows += f.Rows
		v.Bytes += f.Bytes
		if (i+1)%100 == 0 {
			cfg.Say("  %d trên %d tệp", i+1, len(files))
		}
	}
	return nil
}

// loadFile nối thẳng kho đối tượng vào kho sự kiện tạm. Bản rõ không bao giờ chạm đĩa của máy ngoài chỗ tạm.
//
// Hai đầu của ống chạy cùng lúc: Open ghi vào pw trên goroutine riêng, Load đọc từ pr. Bên nào hỏng cũng phải đóng ống bằng lỗi của
// mình, không thì bên kia chờ mãi.
func loadFile(ctx context.Context, cfg VerifyConfig, events EventStore, f archive.File) error {
	errStopped := errors.New("the event store stopped reading")
	pr, pw := io.Pipe()
	opened := make(chan error, 1)
	go func() {
		err := archive.Open(ctx, cfg.Store, f, cfg.Key, pw)
		_ = pw.CloseWithError(err) // nil là EOF: hết tệp, và hai băm đã khớp
		opened <- err
	}()
	loadErr := events.Load(ctx, pr)
	_ = pr.CloseWithError(errStopped) // luôn trả nil
	// Tệp hỏng thì cả hai bên cùng lỗi, và nguyên nhân là bên đọc. Chỉ khi bên đọc dừng vì ống đã đóng thì nguyên nhân mới là kho: ống do
	// ta đóng, hay do net/http đóng khi máy chủ trả lời sớm.
	if err := <-opened; err != nil && !errors.Is(err, errStopped) && !errors.Is(err, io.ErrClosedPipe) {
		return stepOf(StepFiles, f.Key, err)
	}
	if loadErr != nil {
		return stepOf(StepEvents, f.Key, loadErr)
	}
	return nil
}

// stepOf gắn bước và tên tệp vào err; err đã có bước thì giữ nguyên.
func stepOf(step int, file string, err error) error {
	if _, ok := errors.AsType[*StepError](err); ok {
		return err
	}
	return &StepError{Step: step, File: file, Err: err}
}

// RecordVerify ghi kết quả một lượt; runErr khác nil là không đạt hay không chạy, và lần đạt gần nhất vẫn được giữ.
func RecordVerify(ctx context.Context, db lease.DB, v Verdict, runErr error) error {
	return lease.Record(ctx, db, VerifyJobName, verifyEvery, lease.Outcome{Report: v}, runErr)
}

// ReadVerify lấy lần đạt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có lần nào.
func ReadVerify(s lease.Status) (v Verdict, ok bool) {
	if s.LastOK.IsZero() || len(s.Report) == 0 || json.Unmarshal(s.Report, &v) != nil {
		return Verdict{}, false
	}
	return v, true
}

// VerifyProblems báo khi đã từng chạy khôi phục thử mà quá 8 ngày chưa có lần đạt. Age tính từ lần đạt gần nhất, hay từ lần chạy đầu tiên
// khi chưa lần nào đạt.
func VerifyProblems(s lease.Status) []lease.Problem {
	if s.Age < verifyLate {
		return nil
	}
	return []lease.Problem{{
		Key: "restore-verify-late", Urgent: true,
		Text: fmt.Sprintf("đã %d ngày chưa có lần khôi phục thử nào đạt; chưa khôi phục thử thì chưa biết bản sao lưu dùng được không", int(s.Age.Hours()/24)),
	}}
}

// String in kết quả một lượt đạt cho người vận hành.
func (v Verdict) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "ĐẠT lúc %s, chạy %s: %d tệp, %d sự kiện, %.1f MB", v.At.UTC().Format(time.RFC3339), v.Took.Round(time.Second), v.Files, v.Rows, float64(v.Bytes)/1e6)
	if v.OldDay != "" {
		b.WriteString(", gồm ngày cũ " + v.OldDay)
	}
	events := "chưa biết bao nhiêu"
	if v.EventsLoss > 0 {
		events = "không quá " + v.EventsLoss.Round(time.Second).String()
	}
	fmt.Fprintf(&b, "\nMất máy lúc đó thì mất không quá %s cuối của PostgreSQL, và %s cuối của sự kiện", v.PostgresLoss.Round(time.Second), events)
	if v.Skipped > 0 {
		fmt.Fprintf(&b, "\nBỎ KHÔNG THỬ %d tệp, %.1f GB, vì quá trần của một lượt", v.Skipped, v.SkipGB)
	}
	return b.String()
}
