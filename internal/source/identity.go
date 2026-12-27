package source

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Danh tính mạnh của nguồn (LLD 03 mục 3.2): token của HTTP và chứng chỉ client của syslog TLS. Kho
// chỉ giữ SHA-256 của chúng: lộ database không phải là lộ token (T-05).

// Kind là loại danh tính: token của HTTP, chứng chỉ client của syslog TLS.
type Kind string

const (
	// KindToken là token mang trong header Authorization của cửa HTTP.
	KindToken Kind = "token"
	// KindCert là chứng chỉ client của cửa syslog TLS.
	KindCert Kind = "cert"
)

// MaxIdentities là trần số danh tính của một bản cài, đếm cả dòng đã thu hồi (LLD 03 mục 5): bản
// chụp đọc cả chúng.
const MaxIdentities = 50000

// tokenPrefix đứng đầu mọi token: người và công cụ quét bí mật nhận ra một token của siem-go khi nó
// lỡ nằm trong mã hay log.
const tokenPrefix = "sgo_"

// shortLen là số ký tự hex của mã ngắn, và cũng là độ dài ít nhất mà lệnh thu hồi nhận: đủ ngắn để
// đọc cho nhau, đủ dài để không trùng tình cờ trong 50.000 danh tính.
const shortLen = 12

// Identity là một dòng danh tính trong kho. Không có token ở đây: kho không giữ nó.
type Identity struct {
	Kind      Kind      `json:"kind"`
	Sum       Hash      `json:"sha256"` // SHA-256 của token hay của chứng chỉ (DER)
	SourceID  string    `json:"source_id"`
	CreatedAt time.Time `json:"created_at"`
	RevokedAt time.Time `json:"revoked_at,omitzero"` // zero là chưa thu hồi
}

// NewToken sinh token mới: "sgo_" và 32 byte ngẫu nhiên viết bằng base64url, 47 ký tự. 256 bit ngẫu
// nhiên nên không đoán được, và nhờ vậy một lần SHA-256 là đủ để lưu (khác mật khẩu người đặt).
func NewToken() string {
	var b [32]byte
	// crypto/rand.Read không bao giờ trả lỗi: hệ điều hành không cấp được số ngẫu nhiên thì chương
	// trình dừng, không sinh ra token yếu.
	_, _ = rand.Read(b[:])
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// Sum băm token (cả chuỗi, kể cả "sgo_") hay chứng chỉ (DER). Kho chỉ giữ giá trị này.
func Sum(b []byte) [32]byte { return sha256.Sum256(b) }

// ShortID là 12 ký tự hex đầu của mã băm: cách gọi tên một danh tính trong lệnh và trong log. Không
// suy ngược ra token được.
func ShortID(sum [32]byte) string { return hex.EncodeToString(sum[:])[:shortLen] }

// parseID kiểm mã danh tính người dùng gõ (12 tới 64 ký tự hex) và trả nó ở chữ thường. Lỗi ErrBadID.
func parseID(id string) (string, error) {
	prefix := strings.ToLower(id)
	if len(prefix) < shortLen || len(prefix) > 2*sha256.Size || strings.Trim(prefix, "0123456789abcdef") != "" {
		return "", fmt.Errorf("%w %q: want %d to %d hex characters", ErrBadID, id, shortLen, 2*sha256.Size)
	}
	return prefix, nil
}

// AddIdentity gắn danh tính sum loại k cho nguồn id. Lỗi: ErrUnknownSource, ErrExists (mã băm đã có,
// dù thuộc nguồn nào hay loại nào), ErrTooMany, và ErrCommitUnknown khi không biết đã ghi hay chưa.
func (s *Store) AddIdentity(ctx context.Context, k Kind, sum [32]byte, id string) error {
	err := s.write(ctx, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM siem.source_identities").Scan(&n); err != nil {
			return err
		}
		if n >= MaxIdentities {
			return fmt.Errorf("%w: %d identities", ErrTooMany, n)
		}
		_, err := tx.Exec(ctx, "INSERT INTO siem.source_identities (sha256, kind, source_id) VALUES ($1, $2, $3)",
			sum[:], k, id)
		return err
	})
	if err != nil {
		return fmt.Errorf("add %s %s to source %q: %w", k, ShortID(sum), id, constraintError(err))
	}
	return nil
}

// Identities trả mọi danh tính loại k, kể cả đã thu hồi, xếp theo nguồn rồi theo lúc tạo.
func (s *Store) Identities(ctx context.Context, k Kind) ([]Identity, error) {
	rows, err := s.db.Query(ctx, `SELECT sha256, source_id, created_at, revoked_at FROM siem.source_identities
		WHERE kind = $1 ORDER BY source_id, created_at, sha256`, k)
	if err != nil {
		return nil, fmt.Errorf("list %ss: %w", k, err)
	}
	out, err := pgx.CollectRows(rows, scanIdentity(k))
	if err != nil {
		return nil, fmt.Errorf("list %ss: %w", k, err)
	}
	return out, nil
}

// scanIdentity đọc một dòng (sha256, source_id, created_at, revoked_at) của danh tính loại k.
func scanIdentity(k Kind) pgx.RowToFunc[Identity] {
	return func(row pgx.CollectableRow) (Identity, error) {
		id := Identity{Kind: k}
		var sum []byte
		var revoked *time.Time // NULL là chưa thu hồi
		if err := row.Scan(&sum, &id.SourceID, &id.CreatedAt, &revoked); err != nil {
			return Identity{}, err
		}
		// Bảng có CHECK độ dài 32, nên phép đổi từ slice sang mảng không panic.
		id.Sum = Hash(sum)
		if revoked != nil {
			id.RevokedAt = *revoked
		}
		return id, nil
	}
}

// Revoke đặt thời điểm thu hồi cho danh tính loại k có mã băm mở đầu bằng shortID (12 tới 64 ký tự
// hex, hoa thường như nhau). Dòng không bị xoá, và thu hồi lần nữa giữ nguyên thời điểm đầu. revokedNow báo
// lần gọi này có đổi gì không: false là nó đã bị thu hồi từ trước, để người gọi không ghi kiểm toán hai lần.
//
// Lỗi: ErrBadID (mã sai dạng, chưa chạm kho), ErrNotFound, ErrAmbiguous (nhiều danh tính cùng mở đầu
// như vậy, lỗi nêu mã đầy đủ của từng cái, không cái nào bị đụng tới), và ErrCommitUnknown, khi đó
// Identity trả về vẫn nói danh tính nào đang được thu hồi.
func (s *Store) Revoke(ctx context.Context, k Kind, shortID string) (found Identity, revokedNow bool, err error) {
	prefix, err := parseID(shortID)
	if err != nil {
		return Identity{}, false, fmt.Errorf("revoke %s: %w", k, err)
	}
	err = s.write(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT sha256, source_id, created_at, revoked_at FROM siem.source_identities
			WHERE kind = $1 AND starts_with(encode(sha256, 'hex'), $2) ORDER BY sha256`, k, prefix)
		if err != nil {
			return err
		}
		matches, err := pgx.CollectRows(rows, scanIdentity(k))
		if err != nil {
			return err
		}
		switch len(matches) {
		case 0:
			return ErrNotFound
		case 1:
			// write đã khoá dòng phiên bản, nên không lệnh ghi nào chen giữa lúc đọc và lúc sửa.
			found, revokedNow = matches[0], matches[0].RevokedAt.IsZero()
		default:
			full := make([]string, len(matches))
			for i, m := range matches {
				full[i] = hex.EncodeToString(m.Sum[:])
			}
			return fmt.Errorf("%w: give more characters of one of %s", ErrAmbiguous, strings.Join(full, ", "))
		}
		return tx.QueryRow(ctx, `UPDATE siem.source_identities SET revoked_at = coalesce(revoked_at, now())
			WHERE sha256 = $1 RETURNING revoked_at`, found.Sum[:]).Scan(&found.RevokedAt)
	})
	if err != nil {
		err = fmt.Errorf("revoke %s %s: %w", k, shortID, err)
		if errors.Is(err, ErrCommitUnknown) {
			return found, revokedNow, err
		}
		return Identity{}, false, err
	}
	return found, revokedNow, nil
}
