package content

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// File là tệp đang chạy của một parser người dùng.
type File struct {
	Name   string
	Source string
}

// Revision nói bảng parser đang ở bản nào, và thuộc bản cài nào.
type Revision struct {
	Install   uuid.UUID
	Version   int64 // tăng ở mỗi lần ghi
	Confirmed int64 // phiên bản mà người vận hành đã xác nhận là cố ý, cho phép kiểm "bảng teo" của bản chụp
}

// ReadDB là phần của *pgxpool.Pool và *pgx.Conn mà việc đọc bảng dùng.
type ReadDB interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// rowQuerier là phần chung của ReadDB và pgx.Tx mà readRevision cần.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// revisionQuery đọc mã bản cài cùng số phiên bản trong một câu, nên hai giá trị cùng một thời điểm.
const revisionQuery = `SELECT (SELECT install_id::text FROM siem.install), version, confirmed
	FROM siem.config_versions WHERE kind = 'parsers'`

// ReadRevision là câu hỏi rẻ mà bản chụp của normalizer đặt mỗi 5 giây: bảng đã đổi chưa. Một câu SELECT.
func ReadRevision(ctx context.Context, db ReadDB) (Revision, error) { return readRevision(ctx, db) }

// readRevision chạy revisionQuery trên q, là pool hay giao dịch đang đọc bảng.
func readRevision(ctx context.Context, q rowQuerier) (Revision, error) {
	var install *string // NULL khi chưa có dòng nào ở siem.install
	var rev Revision
	err := q.QueryRow(ctx, revisionQuery).Scan(&install, &rev.Version, &rev.Confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return Revision{}, errors.New("siem.config_versions has no row for parsers: run `siemctl migrate up`")
	}
	if err != nil {
		return Revision{}, err
	}
	if install == nil {
		return Revision{}, errors.New("this database has no install id: run `siemctl migrate up`")
	}
	if rev.Install, err = uuid.Parse(*install); err != nil {
		return Revision{}, fmt.Errorf("siem.install holds an unreadable install id: %w", err)
	}
	return rev, nil
}

// ReadFiles đọc mọi tệp đang chạy, xếp theo tên, cùng phiên bản của chúng, trong một giao dịch REPEATABLE READ chỉ đọc
// nên hai thứ cùng một thời điểm. Đọc nhiều nhất một dòng quá MaxParsers: đủ để người gọi thấy vượt trần mà không nạp
// một bảng phình vô hạn.
func ReadFiles(ctx context.Context, db ReadDB) ([]File, Revision, error) {
	var files []File
	var rev Revision
	err := pgx.BeginTxFunc(ctx, db, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			var err error
			if rev, err = readRevision(ctx, tx); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT p.name, v.source FROM siem.parsers AS p
				JOIN siem.parser_versions AS v ON v.name = p.name AND v.revision = p.revision
				ORDER BY p.name LIMIT $1`, MaxParsers+1)
			if err != nil {
				return err
			}
			files, err = pgx.CollectRows(rows, pgx.RowToStructByPos[File])
			return err
		})
	if err != nil {
		return nil, Revision{}, fmt.Errorf("read parsers: %w", err)
	}
	return files, rev, nil
}
