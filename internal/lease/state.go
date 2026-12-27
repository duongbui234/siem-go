package lease

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Tệp này là mọi câu SQL lên bảng siem.job_state (LLD 05 mục 4.1). Đồng hồ là của PostgreSQL (now()),
// nên hai bản jobs lệch giờ máy vẫn hiểu một quyền hết hạn như nhau.

// ErrUnknownJob là lỗi khi chưa bản jobs nào từng đăng ký việc được hỏi.
var ErrUnknownJob = errors.New("unknown background job")

// DB là phần của *pgxpool.Pool (hay *pgx.Conn) mà gói này dùng.
type DB interface {
	Begin(ctx context.Context) (pgx.Tx, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const (
	registerJob = `INSERT INTO siem.job_state AS s (job, period) VALUES ($1, $2)
ON CONFLICT (job) DO UPDATE SET period = excluded.period WHERE s.period <> excluded.period`

	// Chỉ bỏ hạn, giữ started_at: lần nhận sau thấy dấu "đang chạy" và đếm một lần sập, đúng như khi
	// quyền tự hết hạn.
	expireOwnedJobs = `UPDATE siem.job_state SET lease_until = now()
WHERE lease_owner = $1 AND job = ANY($2) AND lease_until > now()`

	// Nhận quyền chạy một việc tới hạn. started_at còn đó nghĩa là lần trước sập: phải chờ đủ
	// $3[số lần sập đã đếm] mới được chạy lại, và lần nhận này đếm thêm một. SKIP LOCKED: dòng đang bị
	// chủ của nó khoá trong Held.Tx thì coi như chưa nhận được, thay vì đứng chờ.
	//
	// Giờ hẹn không bao giờ xa hơn một chu kỳ (NewRunner giữ Retry <= Period). Xa hơn thế là đồng hồ máy vừa bị chỉnh lùi, và chờ nó thì cả jobs đứng im bằng đúng quãng lùi: máy cài song song Windows bật lên đi trước
	// bảy giờ rồi mới được chỉnh, là bảy giờ không ai canh gì. Lần sập ở tương lai cũng vậy.
	acquireJob = `UPDATE siem.job_state AS j
SET lease_owner = $2, lease_until = now() + interval '30 seconds', lease_epoch = j.lease_epoch + 1, started_at = now(),
    crashes = j.crashes + (j.started_at IS NOT NULL)::int,
    last_error = CASE WHEN j.started_at IS NOT NULL THEN 'crash' ELSE j.last_error END
FROM (SELECT job FROM siem.job_state
      WHERE job = $1 AND (next_run_at <= now() OR next_run_at > now() + period + interval '1 minute') AND (lease_until IS NULL OR lease_until < now())
        AND (started_at IS NULL OR started_at > now() OR started_at + ($3::interval[])[least(crashes + 1, cardinality($3::interval[]))] <= now())
      FOR UPDATE SKIP LOCKED) AS due
WHERE j.job = due.job
RETURNING j.lease_epoch, j.crashes, old.started_at IS NOT NULL, j.request::text`

	renewJob = `UPDATE siem.job_state SET lease_until = now() + interval '30 seconds'
WHERE job = $1 AND lease_epoch = $2 AND lease_owner = $3`

	// FOR UPDATE giữ dòng tới hết giao dịch, nên không bản nào nhận được quyền giữa lúc kiểm và COMMIT.
	holdJob = `SELECT FROM siem.job_state WHERE job = $1 AND lease_epoch = $2 AND lease_owner IS NOT NULL FOR UPDATE`

	// Ba câu nhả quyền. $3 là yêu cầu mà lần chạy đã nhận: siemctl đặt một yêu cầu KHÁC trong lúc việc
	// đang chạy thì yêu cầu đó phải còn lại và được chạy ngay, chứ không bị xoá cùng cái cũ. JSON đi vào
	// dưới dạng text: ở chế độ exec của pgx, []byte được gửi như bytea và PostgreSQL từ chối cả câu.
	finishJob = `UPDATE siem.job_state
SET last_ok_at = now(), last_error = NULL, detail = $5::text::jsonb, crashes = 0, started_at = NULL, lease_owner = NULL, lease_until = NULL,
    next_run_at = CASE WHEN request IS NOT DISTINCT FROM $3::text::jsonb THEN now() + $4::interval ELSE now() END,
    request = CASE WHEN request IS NOT DISTINCT FROM $3::text::jsonb THEN NULL ELSE request END
WHERE job = $1 AND lease_epoch = $2`
	// Không tốt thì giữ cả yêu cầu cũ để lần sau làm lại. $5 NULL: giữ lỗi đang ghi (bị ngắt vì tắt).
	failJob = `UPDATE siem.job_state
SET last_error = coalesce($5, last_error), started_at = NULL, lease_owner = NULL, lease_until = NULL,
    next_run_at = CASE WHEN request IS NOT DISTINCT FROM $3::text::jsonb THEN now() + $4::interval ELSE now() END
WHERE job = $1 AND lease_epoch = $2`
	// Panic: giữ started_at, để lần nhận sau đếm và lùi đúng như khi cả tiến trình chết.
	crashJob = `UPDATE siem.job_state SET last_error = $3, lease_owner = NULL, lease_until = NULL
WHERE job = $1 AND lease_epoch = $2`

	// clock_timestamp làm hai yêu cầu cùng nội dung vẫn khác nhau, để câu nhả quyền phân biệt được.
	askJob = `UPDATE siem.job_state
SET request = $2::text::jsonb || jsonb_build_object('asked_at', clock_timestamp()), next_run_at = least(next_run_at, now())
WHERE job = $1
RETURNING request->>'asked_at', lease_epoch`

	// Hai câu cho việc chạy ngoài jobs. Lượt lỗi không đụng last_ok_at lẫn detail: báo cáo tốt gần nhất vẫn còn đó.
	recordOK = `INSERT INTO siem.job_state AS s (job, period, next_run_at, last_ok_at, detail) VALUES ($1, $2, now() + $2::interval, now(), $3::text::jsonb)
ON CONFLICT (job) DO UPDATE SET period = excluded.period, next_run_at = excluded.next_run_at, last_ok_at = excluded.last_ok_at, detail = excluded.detail, last_error = NULL`
	recordFailed = `INSERT INTO siem.job_state AS s (job, period, next_run_at, last_error) VALUES ($1, $2, now() + $2::interval, $3)
ON CONFLICT (job) DO UPDATE SET period = excluded.period, last_error = excluded.last_error`

	allStatus = `SELECT job, period, coalesce(lease_until > now(), false), lease_epoch, crashes, last_ok_at,
    now() - coalesce(last_ok_at, registered_at), last_error, detail, coalesce(request->>'asked_at', '')
FROM siem.job_state`
	jobStatus = allStatus + ` WHERE job = $1`
)

// grant là một lần được cấp quyền chạy.
type grant struct {
	epoch   int64
	crashes int     // số lần sập liên tiếp, gồm cả lần vừa thấy
	crashed bool    // lần chạy trước dừng giữa chừng
	request *string // yêu cầu do siemctl đặt, dạng JSON; nil là không có
}

// backoffs là bảng lùi mà acquireJob dùng, lấy từ Backoff để hai nơi không lệch nhau: phần tử thứ n
// (đếm từ 1) là thời gian chờ sau lần sập thứ n liên tiếp, phần tử cuối dùng cho mọi lần sau.
func backoffs() []time.Duration {
	return []time.Duration{Backoff(1), Backoff(2), Backoff(3), Backoff(4)}
}

// acquire thử nhận quyền chạy việc job cho owner; ok = false khi chưa tới hạn, bản khác đang giữ, hay
// đang trong thời gian lùi.
func acquire(ctx context.Context, db DB, job, owner string) (g grant, ok bool, err error) {
	err = db.QueryRow(ctx, acquireJob, job, owner, backoffs()).Scan(&g.epoch, &g.crashes, &g.crashed, &g.request)
	if errors.Is(err, pgx.ErrNoRows) {
		return grant{}, false, nil
	}
	if err != nil {
		return grant{}, false, fmt.Errorf("acquire job %s: %w", job, err)
	}
	return g, true, nil
}

// Held là quyền đang giữ của một lần chạy, đưa cho hàm Run của việc.
type Held struct {
	// Request là yêu cầu người vận hành đặt bằng Ask, kèm khoá asked_at; nil khi việc chạy theo lịch.
	// Lần chạy tốt thì yêu cầu được xoá, lần lỗi thì lần sau nhận lại đúng nó.
	Request json.RawMessage

	db    DB
	job   string
	epoch int64
}

// Epoch là số thứ tự của lần chạy này: mỗi lần nhận quyền, ở bất cứ bản jobs nào, tăng đúng một. Lần chạy trước của chính
// mình tốt và mang số liền trước thì không ai khác, và không lần lỗi nào, chen vào giữa.
func (h *Held) Epoch() int64 { return h.epoch }

// Tx chạy f trong một giao dịch mà câu đầu tiên khoá dòng việc và so thế hệ (INV-14). Mọi lần ghi trạng
// thái của việc phải đi qua đây: bản khác đã nhận quyền thì trả ErrLost và không ghi gì; đã qua câu đó
// thì không bản nào nhận được quyền trước khi giao dịch này xong. f trả lỗi thì huỷ hết.
//
// f phải ngắn, vài giây trở lại: dòng việc đang bị khoá nên không gia hạn được quyền trong lúc f chạy.
func (h *Held) Tx(ctx context.Context, f func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, h.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, holdJob, h.job, h.epoch)
		if err != nil {
			return fmt.Errorf("check lease of job %s: %w", h.job, err)
		}
		if tag.RowsAffected() == 0 {
			return ErrLost
		}
		return f(tx)
	})
}

// Nhịp và hạn của Do.
const (
	pollEvery = 500 * time.Millisecond
	// pickupWithin là hạn để một bản jobs nhận yêu cầu: nhịp của vòng việc nền là 5 giây, và một lượt đang
	// chạy dở của chính việc đó phải xong trước.
	pickupWithin = 30 * time.Second
)

// ErrRunFailed là lỗi khi lượt chạy theo yêu cầu kết thúc bằng lỗi. Yêu cầu vẫn còn đó và jobs sẽ thử lại.
var ErrRunFailed = errors.New("background job run failed")

// ErrReplaced là lỗi khi một yêu cầu đặt sau đã thay yêu cầu đang chờ. Không biết yêu cầu này đã được làm hay chưa: đọc trạng thái, hay
// đặt lại.
var ErrReplaced = errors.New("another request took the place of this one")

// ErrNotPickedUp là lỗi khi không bản jobs nào nhận yêu cầu. Yêu cầu vẫn còn đó.
var ErrNotPickedUp = errors.New("no jobs process picked up the request")

// Pending là một yêu cầu đã đặt bằng Submit, đủ để chờ lượt chạy nhận nó.
type Pending struct {
	job, asked string // asked là giờ đặt, nhận ra đúng yêu cầu này
	epoch      int64  // thế hệ quyền lúc đặt, nên lượt nào mang số lớn hơn là lượt đã thấy yêu cầu
}

// Submit đặt một yêu cầu như Ask và trả thứ để chờ nó. Tách khỏi phần chờ để người gọi đặt yêu cầu trong một
// giao dịch của mình (siemctl ghi kiểm toán cùng giao dịch đó), COMMIT, rồi mới Wait: bản jobs chỉ thấy yêu cầu
// sau COMMIT, nên chờ trong giao dịch là chờ mãi.
func Submit(ctx context.Context, db DB, job string, request any) (Pending, error) {
	asked, epoch, err := ask(ctx, db, job, request)
	if err != nil {
		return Pending{}, err
	}
	return Pending{job: job, asked: asked, epoch: epoch}, nil
}

// Do đặt một yêu cầu rồi chờ lượt chạy nhận nó xong, và trả trạng thái sau lượt đó (Submit rồi Wait).
func Do(ctx context.Context, db DB, job string, request any) (Status, error) {
	p, err := Submit(ctx, db, job, request)
	if err != nil {
		return Status{}, err
	}
	return p.Wait(ctx, db)
}

// Wait chờ lượt chạy nhận yêu cầu p xong, và trả trạng thái sau lượt đó. Cho lệnh quản trị "làm ngay".
// Không có hạn cho chính lượt chạy, vì đọc bù nhiều thì mất nhiều phút: người gọi muốn thôi chờ thì huỷ ctx,
// và lượt đó vẫn chạy tiếp trong jobs.
func (p Pending) Wait(ctx context.Context, db DB) (Status, error) {
	job := p.job
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for idle := time.Duration(0); ; idle += pollEvery {
		s, err := readMoment(ctx, db, job)
		if err != nil {
			return Status{}, err
		}
		switch {
		case s.asked == "": // chỉ một lượt tốt mới xoá yêu cầu
			return s.Status, nil
		case s.asked != p.asked: // người khác vừa đặt; báo cáo đang có không phải của yêu cầu này
			return s.Status, fmt.Errorf("%w: job %s", ErrReplaced, job)
		case s.Running:
			idle = 0
		case s.epoch > p.epoch && s.LastError != "": // lượt đang chạy dở lúc đặt mang epoch cũ, không tính
			return s.Status, fmt.Errorf("%w: job %s: %s", ErrRunFailed, job, s.LastError)
		case idle >= pickupWithin:
			return s.Status, fmt.Errorf("%w of job %s within %s", ErrNotPickedUp, job, pickupWithin)
		}
		select {
		case <-ctx.Done():
			return s.Status, fmt.Errorf("wait for job %s: %w", job, ctx.Err())
		case <-tick.C:
		}
	}
}

// Ask đặt một yêu cầu cho việc job và hẹn nó chạy ngay ở nhịp kế, thường trong 5 giây. request được mã
// hoá thành một đối tượng JSON. siemctl gọi hàm này thay vì tự làm việc, để nó không phải cầm mật khẩu
// của Kafka hay của kho. Yêu cầu đặt sau thay yêu cầu đang chờ. Việc chưa từng đăng ký: ErrUnknownJob.
func Ask(ctx context.Context, db DB, job string, request any) error {
	_, _, err := ask(ctx, db, job, request)
	return err
}

// ask là thân của Ask và Submit; asked và epoch như ở Pending.
func ask(ctx context.Context, db DB, job string, request any) (asked string, epoch int64, err error) {
	body, err := json.Marshal(request)
	if err != nil {
		return "", 0, fmt.Errorf("encode request for job %s: %w", job, err)
	}
	err = db.QueryRow(ctx, askJob, job, string(body)).Scan(&asked, &epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", 0, fmt.Errorf("%w %s: is the jobs target running?", ErrUnknownJob, job)
	}
	if err != nil {
		return "", 0, fmt.Errorf("ask job %s: %w", job, err)
	}
	return asked, epoch, nil
}

// Record ghi kết quả một lượt của việc chạy NGOÀI vòng việc nền, như sao lưu do systemd gọi, vào cùng bảng: nhờ vậy "việc này
// chạy tốt lần cuối khi nào" chỉ có một chỗ để hỏi. runErr khác nil thì chỉ ghi loại lỗi (T-17) và giữ báo cáo tốt gần nhất.
// Không giữ quyền: người gọi tự bảo đảm mỗi lúc một lượt.
func Record(ctx context.Context, db DB, job string, period time.Duration, out Outcome, runErr error) error {
	sql, arg := recordFailed, ""
	if runErr != nil {
		arg = kindOf(runErr)
	} else {
		body, err := json.Marshal(detail{Report: out.Report, Problems: out.Problems})
		if err != nil {
			return fmt.Errorf("encode report of job %s: %w", job, err)
		}
		sql, arg = recordOK, string(body)
	}
	if _, err := db.Exec(ctx, sql, job, period, arg); err != nil {
		return fmt.Errorf("record job %s: %w", job, err)
	}
	return nil
}

// Problem là một sự cố đang đúng mà một việc thấy. Key ổn định qua các lần chạy, để gói monitor
// biết sự cố nào là mới và sự cố nào đã hết; nó phải khớp ràng buộc issue_key của siem.health_issues. Text cho người đọc và không chứa nội dung log (T-17).
type Problem struct {
	Key    string `json:"key"`
	Urgent bool   `json:"urgent"`
	Text   string `json:"text"`
}

// detail là thứ lưu trong cột cùng tên: báo cáo riêng của việc, và các sự cố.
type detail struct {
	Report   any       `json:"report,omitempty"`
	Problems []Problem `json:"problems,omitempty"`
}

// Status là trạng thái một việc như người vận hành cần thấy.
type Status struct {
	Period  time.Duration
	Running bool      // có bản jobs đang giữ quyền
	Crashes int       // số lần sập liên tiếp
	LastOK  time.Time // zero: chưa lần nào chạy tốt
	// Age là đã bao lâu từ lần chạy tốt, hay từ lúc việc được đăng ký nếu chưa có lần nào, theo đồng hồ
	// của PostgreSQL. So nó với Period là biết việc có quá hạn không.
	Age       time.Duration
	LastError string    // loại lỗi của lần chạy cuối; rỗng khi lần cuối tốt
	Problems  []Problem // sự cố mà lần chạy tốt gần nhất thấy
	Report    json.RawMessage
}

// moment là Status cùng hai số mà chỉ Do cần, để biết lượt vừa xong có phải lượt nó đang chờ không.
type moment struct {
	Status

	epoch int64  // số lần việc này được nhận
	asked string // giờ đặt của yêu cầu đang chờ; rỗng là không có
}

// ReadStatus đọc trạng thái của việc job; chưa từng đăng ký thì trả ErrUnknownJob.
func ReadStatus(ctx context.Context, db DB, job string) (Status, error) {
	m, err := readMoment(ctx, db, job)
	return m.Status, err
}

// ReadAll đọc trạng thái của mọi việc từng đăng ký, theo tên, trong một câu hỏi: các con số là của cùng một lúc.
func ReadAll(ctx context.Context, db DB) (map[string]Status, error) {
	rows, err := db.Query(ctx, allStatus)
	if err != nil {
		return nil, fmt.Errorf("read status of all jobs: %w", err)
	}
	defer rows.Close()
	out := map[string]Status{}
	for rows.Next() {
		job, m, err := scanMoment(rows)
		if err != nil {
			return nil, fmt.Errorf("read status of all jobs: %w", err)
		}
		out[job] = m.Status
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read status of all jobs: %w", err)
	}
	return out, nil
}

// readMoment là thân của ReadStatus; lỗi thì trả giá trị zero.
func readMoment(ctx context.Context, db DB, job string) (moment, error) {
	_, m, err := scanMoment(db.QueryRow(ctx, jobStatus, job))
	if errors.Is(err, pgx.ErrNoRows) {
		return moment{}, fmt.Errorf("%w %s", ErrUnknownJob, job)
	}
	if err != nil {
		return moment{}, fmt.Errorf("read status of job %s: %w", job, err)
	}
	return m, nil
}

// scanMoment đọc một dòng của allStatus hay jobStatus; lỗi thì trả giá trị zero.
func scanMoment(row pgx.Row) (job string, m moment, err error) {
	var (
		lastOK    *time.Time
		lastError *string
		raw       []byte
	)
	if err := row.Scan(&job, &m.Period, &m.Running, &m.epoch, &m.Crashes, &lastOK, &m.Age, &lastError, &raw, &m.asked); err != nil {
		return "", moment{}, err
	}
	if lastOK != nil {
		m.LastOK = *lastOK
	}
	if lastError != nil {
		m.LastError = *lastError
	}
	stored := struct {
		Report   json.RawMessage `json:"report"`
		Problems []Problem       `json:"problems"`
	}{}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return "", moment{}, fmt.Errorf("decode detail of job %s: %w", job, err)
	}
	m.Report, m.Problems = stored.Report, stored.Problems
	return job, m, nil
}

// ReportOf lấy báo cáo của lượt tốt gần nhất, dạng T, ra khỏi trạng thái một việc. ok = false khi chưa có lượt nào tốt, hay báo cáo do một
// bản khác ghi mà bản này không đọc được: cả hai đều là "chưa biết", không phải lỗi.
func ReportOf[T any](s Status) (rep T, ok bool) {
	var none T
	if s.LastOK.IsZero() || len(s.Report) == 0 || json.Unmarshal(s.Report, &rep) != nil {
		return none, false
	}
	return rep, true
}

// DumpSQL trả cả bảng dưới dạng một đối tượng JSON, cho nơi chỉ có psql: bài khôi phục thử hỏi một PostgreSQL vừa dựng lại, không mở cổng
// nào. Đọc bằng ParseDump.
const DumpSQL = `SELECT coalesce(json_object_agg(job, json_build_object('last_ok_at', last_ok_at, 'report', detail->'report')), '{}') FROM siem.job_state`

// ParseDump đọc kết quả của DumpSQL: trạng thái theo tên việc, chỉ có giờ của lượt tốt gần nhất và báo cáo của nó.
func ParseDump(text string) (map[string]Status, error) {
	var rows map[string]struct {
		LastOK *time.Time      `json:"last_ok_at"`
		Report json.RawMessage `json:"report"`
	}
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		return nil, fmt.Errorf("read dumped job state: %w", err)
	}
	out := make(map[string]Status, len(rows))
	for job, r := range rows {
		s := Status{Report: r.Report}
		if r.LastOK != nil {
			s.LastOK = *r.LastOK
		}
		out[job] = s
	}
	return out, nil
}
