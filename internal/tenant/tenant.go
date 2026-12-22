// Package tenant định nghĩa tenant.ID, định danh tenant chỉ tạo được từ danh tính
// đã xác minh (quy-tac-code mục 8, LLD 06-12 mục 2.3).
//
// Tenant sai là sự cố nặng nhất của sản phẩm (F-03). Vì vậy ID là struct có trường
// không xuất: gói khác không thể viết tenant.ID{...} hay chuyển kiểu từ string,
// trình biên dịch chặn, không cần trông vào linter hay sự cẩn thận.
package tenant

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

var (
	// ErrInvalid báo giá trị không phải slug tenant hợp lệ.
	ErrInvalid = errors.New("invalid tenant id")
	// ErrUnverified báo kết nối TLS chưa có chứng chỉ client đã được xác minh theo CA.
	ErrUnverified = errors.New("peer certificate not verified")
	// ErrNoToken báo yêu cầu API không trình token nào.
	ErrNoToken = errors.New("no api token")
)

// slug theo 06-1 mục 3.1: không chứa "|" nên chuỗi ghép của định danh không mơ hồ.
var slug = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

// ID là định danh một tenant. Giá trị zero nghĩa là "chưa có tenant".
type ID struct {
	v string
}

// String trả slug của tenant, dùng khi ghi vào khoá Kafka, cột tenant_id, tham số SQL.
func (id ID) String() string { return id.v }

// IsZero báo ID chưa được gán từ danh tính nào.
func (id ID) IsZero() bool { return id.v == "" }

// FromRecordKey đọc tenant từ khoá Kafka do chính mini-siem ghi, dạng "tenant_id|…"
// hoặc chỉ "tenant_id" (HLD mục 9). Dùng ở consumer (Normalizer, Event Sink, Alert & Case):
// khoá đã được gateway hay dịch vụ trước đó đặt từ danh tính đã xác minh.
// Trả ErrInvalid khi phần tenant không phải slug hợp lệ.
func FromRecordKey(key []byte) (ID, error) {
	head, _, _ := bytes.Cut(key, []byte("|"))
	return parse(string(head))
}

// FromPeerCertificate trả tenant của nguồn đã trình chứng chỉ client trên kết nối TLS cs
// (Ingest Gateway, ADR-0003, T-01). Chỉ chấp nhận kết nối đã xác minh chuỗi chứng chỉ theo
// CA (cs.VerifiedChains khác rỗng): cấu hình TLS lỡ tay không đòi chứng chỉ client thì hàm
// từ chối chứ không tin chứng chỉ chưa kiểm.
//
// lookup tra Registry theo vân tay SHA-256 (hex chữ thường) của chứng chỉ lá và trả slug
// tenant đã đăng ký cho vân tay đó. Tenant chỉ đến từ Registry, không bao giờ từ subject hay
// SAN của chứng chỉ, càng không từ nội dung log. Lỗi của lookup được bọc nguyên để người gọi
// phân biệt "danh tính lạ" với "Registry không trả lời".
func FromPeerCertificate(cs tls.ConnectionState, lookup func(fingerprintSHA256 string) (string, error)) (ID, error) {
	if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
		return ID{}, ErrUnverified
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	slug, err := lookup(hex.EncodeToString(sum[:]))
	if err != nil {
		return ID{}, fmt.Errorf("resolve peer certificate: %w", err)
	}
	return parse(slug)
}

// FromAPIToken trả tenant gắn với token mà client của REST trình trong "Authorization: Bearer"
// (Alert & Case Phase 1, TD-04; FromClaims thay nó khi có IAM ở Phase 4).
//
// lookup nhận SHA-256 (hex chữ thường) của token và trả slug tenant đã đăng ký cho token đó,
// hoặc lỗi khi không token nào khớp. Lỗi của lookup được bọc nguyên. Token rỗng bị từ chối
// trước khi tra, để một mục đăng ký trống không thành token hợp lệ cho mọi người.
func FromAPIToken(token string, lookup func(tokenSHA256 string) (string, error)) (ID, error) {
	if token == "" {
		return ID{}, ErrNoToken
	}
	sum := sha256.Sum256([]byte(token))
	slug, err := lookup(hex.EncodeToString(sum[:]))
	if err != nil {
		return ID{}, fmt.Errorf("resolve api token: %w", err)
	}
	return parse(slug)
}

// parse là chỗ duy nhất tạo ID có giá trị; mọi hàm From… đi qua đây.
func parse(s string) (ID, error) {
	if !slug.MatchString(s) {
		return ID{}, fmt.Errorf("%w: %q", ErrInvalid, s)
	}
	return ID{v: s}, nil
}
