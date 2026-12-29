package detect

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Bản chụp luật tức thời cho matcher (LLD 12 mục 3.3, ADR-0023). matcher không đi qua jobs: nó tự đọc bảng luật, chỉ đọc,
// và giữ bản chụp trên đĩa nên khớp tiếp được khi PostgreSQL chết.

// MaxRealtimeRules là số luật tức thời đang bật nhiều nhất (LLD 12 mục 6). Đo bằng BenchmarkSet_Match trên
// i7-12700H: 1.000 luật kiểu "chứa, đuôi là" không giới hạn lớp tốn khoảng 60 micro giây mỗi sự kiện trên một nhân.
const MaxRealtimeRules = 2000

// MaxRuleRows là số dòng bảng luật nhiều nhất mà bản chụp chấp nhận: trần của luật theo lịch cộng trần luật tức thời kể
// cả nháp và tạm dừng. Bản đọc được nhiều hơn thế là bảng đã phình ngoài mọi đường ghi.
const MaxRuleRows = maxRules + 2*MaxRealtimeRules

// RealtimeTable là bản chụp mà matcher giữ: luật tức thời đang bật (ghi nhận hay cảnh báo), mỗi luật ở phiên bản đang
// chạy, và số dòng của cả bảng luật. Đi xuống đĩa dưới dạng JSON.
type RealtimeTable struct {
	Rules []Stored `json:"rules"`
	// Total là số dòng của cả bảng luật, mọi loại và mọi chế độ. Bản chụp dùng nó làm cỡ để phát hiện bảng teo: không
	// đường nào xoá dòng, nên nó chỉ tăng. Đếm Rules thì tắt nửa số luật (việc bình thường) trông như mất dữ liệu.
	Total int `json:"total"`
}

// RuleRevision nói bảng luật đang ở bản nào, và thuộc bản cài nào.
type RuleRevision struct {
	Install   uuid.UUID
	Version   int64 // trigger tăng ở mỗi lần ghi siem.rules
	Confirmed int64 // phiên bản người vận hành đã xác nhận là cố ý
}

// ReadDB là phần của *pgxpool.Pool mà việc đọc bản chụp dùng.
type ReadDB interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

const (
	// Đọc mã bản cài cùng số phiên bản trong một câu, nên hai giá trị cùng một thời điểm.
	ruleRevisionQuery = `SELECT (SELECT install_id::text FROM siem.install), version, confirmed
	FROM siem.config_versions WHERE kind = 'rules'`
	// Cùng cột với selectRules, để scanStored đọc được.
	realtimeRules = selectRules + ` AND r.realtime AND r.mode IN ('record', 'alert') ORDER BY r.rule_id LIMIT $1`
	countAllRules = `SELECT count(*) FROM siem.rules`
)

// ReadRuleRevision là câu hỏi rẻ mà bản chụp đặt mỗi 5 giây: bảng luật đã đổi chưa. Một câu SELECT.
func ReadRuleRevision(ctx context.Context, db ReadDB) (RuleRevision, error) {
	return readRuleRevision(ctx, db)
}

// readRuleRevision chạy ruleRevisionQuery trên q, là pool hay giao dịch đang đọc bảng.
func readRuleRevision(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
},
) (RuleRevision, error) {
	var install *string // NULL khi chưa có dòng nào ở siem.install
	var rev RuleRevision
	err := q.QueryRow(ctx, ruleRevisionQuery).Scan(&install, &rev.Version, &rev.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return RuleRevision{}, errors.New("siem.config_versions has no row for rules: run `siemctl migrate up`")
	}
	if err != nil {
		return RuleRevision{}, err
	}
	if install == nil {
		return RuleRevision{}, errors.New("this database has no install id: run `siemctl migrate up`")
	}
	if rev.Install, err = uuid.Parse(*install); err != nil {
		return RuleRevision{}, fmt.Errorf("siem.install holds an unreadable install id: %w", err)
	}
	return rev, nil
}

// ReadRealtimeTable đọc bản chụp cùng phiên bản của nó trong một giao dịch REPEATABLE READ chỉ đọc, nên mọi thứ cùng một
// thời điểm. Đọc nhiều nhất một luật quá MaxRealtimeRules: đủ để người gọi thấy vượt trần mà không nạp một bảng phình
// vô hạn.
func ReadRealtimeTable(ctx context.Context, db ReadDB) (RealtimeTable, RuleRevision, error) {
	var table RealtimeTable
	var rev RuleRevision
	err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			var err error
			if rev, err = readRuleRevision(ctx, tx); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, realtimeRules, MaxRealtimeRules+1)
			if err != nil {
				return err
			}
			if table.Rules, err = pgx.CollectRows(rows, scanStored); err != nil {
				return err
			}
			return tx.QueryRow(ctx, countAllRules).Scan(&table.Total)
		})
	if err != nil {
		return RealtimeTable{}, RuleRevision{}, fmt.Errorf("read realtime rules: %w", err)
	}
	return table, rev, nil
}
