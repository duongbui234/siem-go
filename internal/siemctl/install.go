package siemctl

import (
	"errors"
	"fmt"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
)

// installState là những gì ba nơi giữ mã bản cài đang nói, đọc trước khi migrate sửa bất cứ thứ gì.
// uuid.Nil nghĩa là nơi đó chưa có mã.
type installState struct {
	config   uuid.UUID // install.id trong cấu hình
	postgres uuid.UUID // bảng siem.install
	store    uuid.UUID // bảng install của ClickHouse
	profile  install.Profile
	// storedProfile là kiểu cài PostgreSQL đang giữ; chỉ có nghĩa khi postgres khác Nil.
	storedProfile install.Profile
	// newStore là cờ -new-store: người vận hành xác nhận kho trống là kho mới, không phải nhầm ổ.
	newStore bool
}

// installPlan là việc migrate phải làm với mã bản cài.
type installPlan struct {
	id            uuid.UUID
	writeStore    bool
	writePostgres bool
	printID       bool // cấu hình chưa có mã: phải in dòng để người vận hành chép vào
}

// resolveInstall quyết định theo bảng LLD 02 mục 3.3. Hàm thuần, không đọc ghi gì, nên mọi tổ hợp
// của ba chỗ giữ được kiểm mà không cần database. newID chỉ được gọi khi cả ba đều trống. Trả lỗi
// nêu mọi chỗ lệch một lần; khi lỗi thì migrate không sửa gì.
func resolveInstall(s installState, newID func() (uuid.UUID, error)) (installPlan, error) {
	known := []struct {
		where string
		id    uuid.UUID
	}{{"install.id in the configuration", s.config}, {"PostgreSQL", s.postgres}, {"ClickHouse", s.store}}

	var id uuid.UUID
	var first string
	var errs []error
	for _, k := range known {
		switch {
		case k.id == uuid.Nil:
		case id == uuid.Nil:
			id, first = k.id, k.where
		case k.id != id:
			errs = append(errs, fmt.Errorf("install id mismatch: %s has %s but %s has %s", first, id, k.where, k.id))
		}
	}
	if s.postgres != uuid.Nil && s.profile != s.storedProfile {
		errs = append(errs, fmt.Errorf("install.profile is %q but this installation was created as %q", s.profile, s.storedProfile))
	}
	// Bản cài đã có mà kho không có mã: rất có thể đang nối nhầm kho hay nhầm ổ. Ghi mã vào đó rồi
	// chạy tiếp sẽ che mất dữ liệu cũ, nên phải có người xác nhận.
	if len(errs) == 0 && s.postgres != uuid.Nil && s.store == uuid.Nil && !s.newStore {
		errs = append(errs, fmt.Errorf("PostgreSQL belongs to install %s but the ClickHouse database holds no install id: "+
			"wrong volume or database? if this store is really new, run again with -new-store", s.postgres))
	}
	if len(errs) > 0 {
		return installPlan{}, errors.Join(errs...)
	}
	if id == uuid.Nil {
		var err error
		if id, err = newID(); err != nil {
			return installPlan{}, fmt.Errorf("generate install id: %w", err)
		}
	}
	return installPlan{
		id: id, writeStore: s.store == uuid.Nil, writePostgres: s.postgres == uuid.Nil, printID: s.config == uuid.Nil,
	}, nil
}
