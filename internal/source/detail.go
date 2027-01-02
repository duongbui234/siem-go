package source

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
)

// Tên việc và chi tiết kiểm toán của các thay đổi trên nguồn. siemctl và api (qua app) cùng dùng, nên một việc để lại
// cùng một dòng dù làm ở đâu. Gói này không ghi kiểm toán: bên gọi đưa giao dịch và người làm.
const (
	ActionCreate = "source.create"
	ActionUpdate = "source.update"
	// ActionAcceptFormat là nhận định dạng log hiện tại của một nguồn làm định dạng mới (LLD 11e mục 4.3). Chỉ siemctl làm.
	ActionAcceptFormat = "source.accept_format"
	ActionTokenCreate  = "token.create"
	ActionTokenRevoke  = "token.revoke"
	// ActionAddressAdd, ActionAddressRemove là khai và bỏ khai một dải địa chỉ syslog không mã hoá.
	ActionAddressAdd    = "address.add"
	ActionAddressRemove = "address.remove"
)

// AddressDetail là chi tiết kiểm toán của việc khai hay bỏ khai dải cidr trên cổng ch cho nguồn sourceID.
func AddressDetail(sourceID string, ch Channel, cidr netip.Prefix) map[string]string {
	return map[string]string{"source": sourceID, "channel": string(ch), "cidr": cidr.String()}
}

// CreateDetail là chi tiết kiểm toán của việc tạo nguồn src.
func CreateDetail(src Source) map[string]any {
	return map[string]any{
		"parser": src.Parser, "timezone": src.Timezone, "storage_class": src.StorageClass,
		"silent_after": silentText(src.SilentAfter), "mask_secrets": !src.NoMask,
		"max_bytes_per_second": src.ByteLimit(), "syslog_recycle": !src.NoRecycle,
	}
}

// ChangeDetail là chi tiết kiểm toán của việc sửa nguồn: đúng những trường c đụng tới và giá trị mới.
func ChangeDetail(c Change) map[string]any {
	detail := map[string]any{}
	if c.Parser != nil {
		detail["parser"] = *c.Parser
	}
	if c.Timezone != nil {
		detail["timezone"] = *c.Timezone
	}
	if c.StorageClass != nil {
		detail["storage_class"] = *c.StorageClass
	}
	if c.SilentAfter != nil {
		detail["silent_after"] = silentText(*c.SilentAfter)
	}
	if c.Mask != nil {
		detail["mask_secrets"] = *c.Mask
	}
	if c.MaxBytesPerSecond != nil {
		detail["max_bytes_per_second"] = *c.MaxBytesPerSecond
	}
	if c.Recycle != nil {
		detail["syslog_recycle"] = *c.Recycle
	}
	return detail
}

// TokenDetail là chi tiết kiểm toán của việc cấp token cho nguồn sourceID. Token không bao giờ vào đây.
func TokenDetail(sourceID string) map[string]string { return map[string]string{"source": sourceID} }

// RevokeDetail là chi tiết kiểm toán của việc thu hồi danh tính found.
func RevokeDetail(found Identity) map[string]string {
	return map[string]string{"source": found.SourceID, "revoked_at": found.RevokedAt.UTC().Format(time.RFC3339)}
}

// silentText viết một ngưỡng cho chi tiết kiểm toán; nil, tức không canh, thành nil (null trong JSON).
func silentText(d *time.Duration) any {
	if d == nil {
		return nil
	}
	return d.String()
}

// CountIdentities đếm mọi danh tính của nguồn sourceID, kể cả đã thu hồi. Trang nguồn dùng nó để một form cấp token gửi
// hai lần (tải lại trang) không cấp hai token: gọi trong cùng giao dịch, SAU AddIdentity, khi dòng phiên bản đã khoá.
func (s *Store) CountIdentities(ctx context.Context, sourceID string) (int, error) {
	rows, err := s.db.Query(ctx, "SELECT count(*) FROM siem.source_identities WHERE source_id = $1", sourceID)
	if err != nil {
		return 0, fmt.Errorf("count identities of %q: %w", sourceID, err)
	}
	n, err := pgx.CollectExactlyOneRow(rows, pgx.RowTo[int])
	if err != nil {
		return 0, fmt.Errorf("count identities of %q: %w", sourceID, err)
	}
	return n, nil
}
