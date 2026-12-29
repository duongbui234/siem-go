package audit

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// Việc chép nhật ký kiểm toán ra khỏi PostgreSQL (LLD 10 mục 3.13). Nó đi theo một mốc trên bảng chỉ thêm: đọc phần sau
// mốc, kiểm phần đó nối tiếp mốc, đưa đi, chờ bên nhận nói đã bền, rồi mới dời mốc. Chết ở đâu giữa chừng thì lượt sau
// chép lại đúng những dòng đó, và chúng mang đúng mã cũ (INV-11). Gói này chỉ làm một bước; lịch chạy, quyền giữa nhiều
// bản và số đo là của bên gọi (app bọc Step thành một lease.Job).

// ExportJobName là tên việc trong siem.job_state.
const ExportJobName = "audit-export"

// ExportEvery là chu kỳ chạy việc chép, và cũng là lúc thử lại khi bên nhận không nhận.
const ExportEvery = 15 * time.Second

const (
	exportRows = 500
	// exportBytes chặn một lượt theo cỡ: một dòng mang được 64 KiB detail, và mỗi dòng nằm vài lần trong sự kiện của nó.
	exportBytes = 4 << 20
	// exportWithin là hạn chờ bên nhận. Quá hạn thì mốc đứng yên và lượt sau thử lại, thay vì giữ việc này treo mãi.
	exportWithin = 20 * time.Second
	// exportLate là tuổi của dòng cũ nhất chưa chép mà từ đó thành sự cố.
	exportLate = 5 * time.Minute
)

// Khoá của ba sự cố mà việc này mở.
const (
	issueRewritten = "audit-rewritten"    // dòng ở mốc không còn như lúc chép
	issueBroken    = "audit-chain-broken" // phần sau mốc không nối tiếp
	issueLate      = "audit-copy-late"    // bên nhận không nhận; monitor chép lại khoá này để che nó khi Kafka đã là một sự cố
)

// ExportConfig là những gì việc chép cần. Mọi trường bắt buộc.
type ExportConfig struct {
	DB Querier // đăng nhập bằng siem_app; chỉ đọc, mọi lần ghi đi qua giao dịch bên gọi đưa vào Step
	// Write đưa các dòng, đã xếp theo số thứ tự, ra bản sao. Trả nil CHỈ KHI mọi dòng đã bền ở bên nhận. Phải về khi ctx
	// hết hạn. Gọi lại với cùng dòng thì không được thành dòng khác ở bản sao.
	Write func(ctx context.Context, rows []Record) error
	// Restored được gọi trong giao dịch dời mốc, cho mỗi lời khai khôi phục vừa chép ra. Nó kể lời khai ra các kênh, kể
	// cả lời khai ai đó viết thẳng vào bảng mà không qua siemctl (T-66). Phải bỏ qua lời khai đã kể (Restoration.ID).
	Restored func(ctx context.Context, tx pgx.Tx, r Restoration, by string) error
	// Place nói bản sao cuối cùng nằm ở đâu, để báo cáo kể lại. Phải về nhanh.
	Place func(ctx context.Context) Place
	Log   *slog.Logger
}

// Place là nơi bản sao kiểm toán cuối cùng nằm lại, sau khi đã qua Kafka và kho sự kiện, vốn có thể ở chính máy này.
type Place string

// Các nơi mà ExportConfig.Place trả.
const (
	PlaceUnknown   Place = ""
	PlaceNone      Place = "none"      // chưa khai bản lưu: bản sao không rời khỏi máy
	PlaceSameHost  Place = "same-host" // bản lưu nằm ở chính máy này
	PlaceElsewhere Place = "elsewhere"
)

// ExportReport là báo cáo của một lượt chép, nằm trong siem.job_state cho trang sức khoẻ và số đo.
type ExportReport struct {
	Seq     int64     `json:"seq"`               // đã chép tới dòng này; 0 là chưa dòng nào
	Waiting int64     `json:"waiting"`           // số dòng sau mốc
	Oldest  time.Time `json:"oldest,omitzero"`   // giờ của dòng cũ nhất chưa chép, khi lượt này không đưa đi được
	Stopped bool      `json:"stopped,omitempty"` // dừng vì nhật ký gãy hay bị viết lại, không phải vì bên nhận
	Place   Place     `json:"place,omitempty"`
}

// ExportStep là kết quả của một bước chép.
type ExportStep struct {
	Report   ExportReport
	Problems []ExportProblem // sự cố đang đúng lúc này; rỗng nghĩa là mọi sự cố cũ đã hết
	Again    bool            // còn dòng chờ và bước sau làm tiếp được ngay
}

// ExportProblem là một sự cố mà bước chép thấy. Cùng ba trường với lease.Problem, để bên gọi đổi kiểu là xong.
type ExportProblem struct {
	Key    string
	Urgent bool
	Text   string
}

// Exporter chép nhật ký kiểm toán, mỗi lần gọi Step một đoạn. Không giữ trạng thái nào giữa hai bước: mọi thứ nằm ở mốc.
type Exporter struct{ cfg ExportConfig }

// NewExporter dựng bộ chép trên cfg.
func NewExporter(cfg ExportConfig) Exporter { return Exporter{cfg} }

// selectMark đọc mốc, băm của dòng đang nằm ở mốc, số thứ tự lớn nhất và giờ hiện tại, trong một ảnh chụp. Chưa có mốc
// thì cột đầu là 0; dòng ở mốc không còn thì băm là NULL.
const selectMark = `SELECT coalesce(m.seq, 0), m.hash, a.hash, coalesce((SELECT max(seq) FROM siem.audit_log), 0), clock_timestamp()
FROM (SELECT 1) AS one LEFT JOIN siem.audit_export AS m ON true LEFT JOIN siem.audit_log AS a ON a.seq = m.seq`

const moveMark = `INSERT INTO siem.audit_export (seq, hash) VALUES ($1, $2)
ON CONFLICT (only_row) DO UPDATE SET seq = excluded.seq, hash = excluded.hash, exported_at = now()`

// Step làm một bước: tối đa exportRows dòng, rồi Again khi còn.
//
// inTx chạy f trong một giao dịch, và chỉ commit khi bên gọi còn quyền làm việc này (lease.Held.Tx): một bản đã mất quyền
// thì không dời được mốc (INV-14).
//
// Bên nhận không nhận thì đó vẫn là một bước tốt, với báo cáo nói còn bao nhiêu dòng: trả lỗi thì số trên trang sức khoẻ
// và sự cố "trễ" đứng ở lượt tốt cuối, tức nói "không trễ" đúng lúc đang trễ (INV-06). Lỗi chỉ dành cho PostgreSQL, cho
// quyền đã mất và cho ctx đã hết.
func (e Exporter) Step(ctx context.Context, inTx func(context.Context, func(pgx.Tx) error) error) (ExportStep, error) {
	var (
		at                   Mark
		markHash, storedHere []byte
		head                 int64
		now                  time.Time
	)
	rows, err := e.cfg.DB.Query(ctx, selectMark)
	if err != nil {
		return ExportStep{}, fmt.Errorf("read the audit export mark: %w", err)
	}
	if _, err := pgx.ForEachRow(rows, []any{&at.Seq, &markHash, &storedHere, &head, &now}, func() error { return nil }); err != nil {
		return ExportStep{}, fmt.Errorf("read the audit export mark: %w", err)
	}
	rep := ExportReport{Seq: at.Seq, Waiting: max(head-at.Seq, 0), Place: e.cfg.Place(ctx)}
	if at.Seq > 0 {
		at.Hash = storedHash(markHash)
		if storedHere == nil || storedHash(storedHere) != at.Hash {
			rep.Stopped = true
			return ExportStep{Report: rep, Problems: []ExportProblem{{Key: issueRewritten, Urgent: true, Text: fmt.Sprintf(
				"nhật ký kiểm toán bị lùi hay bị viết lại: dòng %d đã chép ra bản sao không còn như cũ trong PostgreSQL, nên việc chép "+
					"đã dừng. Chạy siemctl audit verify; nếu chính bạn vừa khôi phục từ bản sao lưu thì khai bằng siemctl audit restored", at.Seq)}}}, nil
		}
	}

	fresh, broken, err := readAfter(ctx, e.cfg.DB, at, exportRows, exportBytes)
	if err != nil {
		return ExportStep{}, err
	}
	var out ExportStep
	if len(fresh) > 0 {
		wctx, cancel := context.WithTimeout(ctx, exportWithin)
		err := e.cfg.Write(wctx, fresh)
		cancel()
		switch {
		case err != nil && ctx.Err() != nil: // đang tắt, hay mất quyền
			return ExportStep{}, ctx.Err()
		case err != nil:
			e.cfg.Log.WarnContext(ctx, "could not copy the audit log out of PostgreSQL, retrying",
				logging.KeyError, err, logging.KeyCount, rep.Waiting, logging.KeyRetryIn, ExportEvery)
			rep.Oldest = fresh[0].At
			if now.Sub(rep.Oldest) > exportLate {
				out.Problems = append(out.Problems, ExportProblem{Key: issueLate, Text: fmt.Sprintf(
					"bản sao kiểm toán trễ: các dòng từ số %d chưa chép ra được vì Kafka không nhận, nên bản duy nhất của chúng đang nằm "+
						"trong PostgreSQL", fresh[0].Seq)})
			}
			out.Report = rep
			return out, nil
		}
		last := fresh[len(fresh)-1]
		if err := inTx(ctx, func(tx pgx.Tx) error { return e.move(ctx, tx, fresh, last) }); err != nil {
			return ExportStep{}, fmt.Errorf("move the audit export mark: %w", err)
		}
		rep.Seq, rep.Waiting = last.Seq, max(head-last.Seq, 0)
	}
	if broken.Seq != 0 {
		rep.Stopped = true
		out.Problems = append(out.Problems, ExportProblem{Key: issueBroken, Urgent: true, Text: fmt.Sprintf(
			"chuỗi kiểm toán gãy ở dòng %d: có người sửa hay xoá dòng trong PostgreSQL. Việc chép dừng ở dòng đứng trước nó. "+
				"Chạy siemctl audit verify", broken.Seq)})
	}
	out.Report, out.Again = rep, !rep.Stopped && rep.Waiting > 0
	return out, nil
}

// move dời mốc tới last sau khi rows đã bền ở bên nhận, và kể các lời khai khôi phục trong rows.
func (e Exporter) move(ctx context.Context, tx pgx.Tx, rows []Record, last Record) error {
	if _, err := tx.Exec(ctx, moveMark, last.Seq, last.Hash[:]); err != nil {
		return err
	}
	for _, r := range rows {
		if d, ok := restorationOf(r.Row); ok {
			if err := e.cfg.Restored(ctx, tx, d, r.Actor); err != nil {
				return fmt.Errorf("tell about the declared restore in row %d: %w", r.Seq, err)
			}
		}
	}
	return nil
}

// rejoinMark đặt mốc về dòng $1, hay về trước dòng đầu tiên khi $1 là 0. Chỉ chạm mốc đang trỏ vào một dòng không còn:
// mốc còn đúng mà bị kéo lùi thì chỉ tốn công chép lại.
const rejoinMark = `UPDATE siem.audit_export AS m
SET seq = coalesce(a.seq, 0), hash = coalesce(a.hash, decode(repeat('00', 32), 'hex')), exported_at = now()
FROM (SELECT 1) AS one LEFT JOIN siem.audit_log AS a ON a.seq = $1
WHERE m.seq > 0 AND NOT EXISTS (SELECT FROM siem.audit_log AS k WHERE k.seq = m.seq AND k.hash = m.hash)`

// Rejoin cho việc chép đi tiếp sau khi một lần khôi phục đã được khai: mốc trỏ vào dòng không còn thì về lại chỗ bảng và
// bản sao tách nhau. Khôi phục cả database thì mốc đã lùi theo bảng và Rejoin không làm gì. Gọi trong giao dịch ghi lời
// khai; cần quyền quản trị.
func Rejoin(ctx context.Context, tx pgx.Tx, r Restoration) error {
	if _, err := tx.Exec(ctx, rejoinMark, r.AfterSeq); err != nil {
		return fmt.Errorf("move the audit export mark back: %w", err)
	}
	return nil
}
