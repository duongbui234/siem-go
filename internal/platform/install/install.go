// Package install là danh tính của một bản cài: mã bản cài và kiểu cài (LLD 02 mục 3.3).
//
// Mã đứng trong mọi định danh và mọi bản ghi, nên hai tiến trình chạy nhầm mã sẽ ghi dữ liệu không
// ai ghép lại được. Vì vậy mã nằm ở ba chỗ (cấu hình, PostgreSQL, kho) và chương trình từ chối chạy
// khi chúng lệch nhau. Gói này giữ kiểu dùng chung và phần đọc ghi PostgreSQL; config dùng nó để
// kiểm cấu hình, siemctl ghi nó lúc cài, api so lại lúc khởi động.
package install

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Profile là kiểu cài: quyết định số bản sao và các bảo đảm mà chương trình đòi (ADR-0030).
type Profile string

// DemoSource là nguồn mà loggen của bản thử gửi vào (cùng tên với bản cài bằng script). Đó không phải nguồn thật.
const DemoSource = "gia-lap"

// Ba kiểu cài.
const (
	// Single là một máy, mỗi thứ một bản: không chịu được mất máy.
	Single Profile = "single"
	// Lab là ba broker trên một máy: cấu hình bền như thật, nhưng vẫn không chịu được mất máy.
	Lab Profile = "lab"
	// Cluster là ba máy.
	Cluster Profile = "cluster"
)

// Valid báo p là một trong ba kiểu cài.
func (p Profile) Valid() bool { return p == Single || p == Lab || p == Cluster }

// Identity là danh tính của một bản cài.
type Identity struct {
	ID      uuid.UUID
	Profile Profile
}

// Verify so danh tính trong cấu hình (i) với danh tính đã ghi trong database (stored). Trả lỗi nêu
// cả hai giá trị của mọi chỗ lệch, để người vận hành biết bên nào sai mà không phải tra database.
func (i Identity) Verify(stored Identity) error {
	var errs []error
	if i.ID != stored.ID {
		errs = append(errs, fmt.Errorf("install.id is %s but this database belongs to install %s", i.ID, stored.ID))
	}
	if i.Profile != stored.Profile {
		errs = append(errs, fmt.Errorf("install.profile is %q but this database was installed as %q", i.Profile, stored.Profile))
	}
	return errors.Join(errs...)
}

// Querier là phần đọc của pgx.Conn và pgxpool.Pool.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Execer là phần ghi của pgx.Conn và pgxpool.Pool.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Load đọc danh tính đã ghi ở bảng siem.install. found = false khi bản cài chưa được ghi: schema,
// bảng hay dòng chưa có, tức database chưa qua `siemctl migrate up`. Lỗi là không đọc được.
func Load(ctx context.Context, q Querier) (i Identity, found bool, err error) {
	// Hỏi trước bảng có chưa: lần cài đầu chưa có schema, và đó không phải lỗi.
	var exists bool
	if err := q.QueryRow(ctx, "SELECT to_regclass('siem.install') IS NOT NULL").Scan(&exists); err != nil {
		return Identity{}, false, fmt.Errorf("check siem.install: %w", err)
	}
	if !exists {
		return Identity{}, false, nil
	}
	var id, profile string
	err = q.QueryRow(ctx, "SELECT install_id::text, profile FROM siem.install").Scan(&id, &profile)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, false, nil
	}
	if err != nil {
		return Identity{}, false, fmt.Errorf("read siem.install: %w", err)
	}
	parsed, err := uuid.Parse(id)
	if err != nil {
		return Identity{}, false, fmt.Errorf("siem.install holds an unreadable install id: %w", err)
	}
	return Identity{ID: parsed, Profile: Profile(profile)}, true, nil
}

// Check đòi database của q là database của bản cài want: đã ghi danh tính và danh tính đó khớp cấu
// hình. Target nào ghi hay đọc PostgreSQL thì gọi nó trước lần đụng đầu tiên, để một DSN trỏ nhầm
// không làm dữ liệu của hai bản cài lẫn vào nhau. Lỗi nối trả nguyên để người gọi phân loại và thử
// lại; hai lỗi còn lại là sai cấu hình, chờ không làm nó khá hơn.
func Check(ctx context.Context, q Querier, want Identity) error {
	stored, found, err := Load(ctx, q)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("this database has no install id: run siemctl migrate up")
	}
	if err := want.Verify(stored); err != nil {
		return fmt.Errorf("install identity does not match the database: %w", err)
	}
	return nil
}

// Save ghi danh tính vào siem.install, chỉ siemctl gọi: role ứng dụng không có quyền ghi bảng này.
// Bảng chỉ có một dòng, nên ghi lần hai là lỗi khoá chính chứ không đè dòng cũ.
func Save(ctx context.Context, e Execer, i Identity) error {
	if _, err := e.Exec(ctx, "INSERT INTO siem.install (install_id, profile) VALUES ($1, $2)", i.ID.String(), string(i.Profile)); err != nil {
		return fmt.Errorf("write siem.install: %w", err)
	}
	return nil
}
